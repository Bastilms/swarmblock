package api

import (
	"net/netip"
	"sync"
	"time"
)

const (
	lockout      = time.Minute     // source address or (name, network) after its budget is spent
	nameLockout  = 5 * time.Minute // name for unknown addresses
	knownTTL     = 30 * 24 * time.Hour
	knownPerUser = 16
)

// buckets is a token bucket per key, plus lockouts per key. Tokens can be given back, so a login that
// succeeded or was refused for another reason does not count.
type buckets[K comparable] struct {
	perSec, burst float64
	level         map[K]bucketState
	locks         map[K]time.Time
	lockFor       time.Duration
}

type bucketState struct {
	tokens float64
	at     time.Time
}

func newBuckets[K comparable](perMinute, burst int, lockFor time.Duration) *buckets[K] {
	return &buckets[K]{
		perSec:  float64(perMinute) / 60,
		burst:   float64(burst),
		level:   map[K]bucketState{},
		locks:   map[K]time.Time{},
		lockFor: lockFor,
	}
}

func (b *buckets[K]) tokensAt(k K, now time.Time) float64 {
	st, ok := b.level[k]
	if !ok {
		return b.burst
	}
	t := st.tokens + now.Sub(st.at).Seconds()*b.perSec
	return min(t, b.burst)
}

// take spends one token and reports whether there was one.
func (b *buckets[K]) take(k K, now time.Time) bool {
	t := b.tokensAt(k, now)
	if t < 1 {
		b.level[k] = bucketState{tokens: t, at: now}
		return false
	}
	b.level[k] = bucketState{tokens: t - 1, at: now}
	return true
}

func (b *buckets[K]) giveBack(k K, now time.Time) {
	if _, ok := b.level[k]; ok {
		b.level[k] = bucketState{tokens: min(b.tokensAt(k, now)+1, b.burst), at: now}
	}
}

func (b *buckets[K]) lock(k K, now time.Time) { b.locks[k] = now.Add(b.lockFor) }

func (b *buckets[K]) locked(k K, now time.Time) bool {
	until, ok := b.locks[k]
	if !ok {
		return false
	}
	if now.Before(until) {
		return true
	}
	delete(b.locks, k)
	return false
}

func (b *buckets[K]) prune(now time.Time) {
	for k := range b.level {
		if b.tokensAt(k, now) >= b.burst {
			delete(b.level, k)
		}
	}
	for k, until := range b.locks {
		if !now.Before(until) {
			delete(b.locks, k)
		}
	}
}

type pairKey struct {
	name string
	net  netip.Addr
}

type knownAddr struct {
	net netip.Addr
	at  time.Time
}

// guard holds the budgets of authentication: per source address, per (name, network) and per name for
// addresses the user has not logged in from. IPv6 is counted per /64.
type guard struct {
	mu       sync.Mutex
	ip       *buckets[netip.Addr]
	pair     *buckets[pairKey]
	name     *buckets[string]
	writeIP  *buckets[netip.Addr]
	writeKey *buckets[string]
	known    map[string][]knownAddr
}

func newGuard(l Limits) *guard {
	return &guard{
		ip:       newBuckets[netip.Addr](l.AuthFailPerMinute, l.AuthFailBurst, lockout),
		pair:     newBuckets[pairKey](l.AuthFailPerMinute, l.AuthFailBurst, lockout),
		name:     newBuckets[string](l.NameFailPerMinute, l.NameFailBurst, nameLockout),
		writeIP:  newBuckets[netip.Addr](l.WritePerMinute, l.WriteBurst, 0),
		writeKey: newBuckets[string](l.WritePerMinute, l.WriteBurst, 0),
		known:    map[string][]knownAddr{},
	}
}

// network is the key of a source address: IPv4 as is, IPv6 as its /64.
func network(ip netip.Addr) netip.Addr {
	if ip.Is4() || ip.Is4In6() {
		return ip.Unmap()
	}
	return netip.PrefixFrom(ip, 64).Masked().Addr()
}

func (g *guard) ipLocked(ip netip.Addr, now time.Time) bool {
	g.mu.Lock()
	defer g.mu.Unlock()
	return g.ip.locked(ip, now)
}

// chargeIP counts a failed authentication; false means the address is now locked.
func (g *guard) chargeIP(ip netip.Addr, now time.Time) bool {
	g.mu.Lock()
	defer g.mu.Unlock()
	if g.ip.take(ip, now) {
		return true
	}
	g.ip.lock(ip, now)
	return false
}

// takeWrite spends one write token for the address and for the principal.
func (g *guard) takeWrite(ip netip.Addr, key string, now time.Time) bool {
	g.mu.Lock()
	defer g.mu.Unlock()
	ipOK := g.writeIP.take(ip, now)
	keyOK := g.writeKey.take(key, now)
	return ipOK && keyOK
}

func (g *guard) isKnown(name string, net netip.Addr, now time.Time) bool {
	for _, k := range g.known[name] {
		if k.net == net && now.Sub(k.at) < knownTTL {
			return true
		}
	}
	return false
}

// loginLocked reports whether a login as name from ip is blocked. The name is "" for invalid names.
func (g *guard) loginLocked(name string, ip netip.Addr, now time.Time) bool {
	g.mu.Lock()
	defer g.mu.Unlock()
	net := network(ip)
	if g.pair.locked(pairKey{name, net}, now) {
		return true
	}
	return name != "" && g.name.locked(name, now) && !g.isKnown(name, net, now)
}

// loginReservation is the budget a login attempt has spent before it is checked.
type loginReservation struct {
	ip      netip.Addr
	pair    pairKey
	name    string
	counted bool // the name budget was spent
}

// reserve counts a login attempt before the password is hashed; false means a budget is spent and the
// block begins now.
func (g *guard) reserve(name string, ip netip.Addr, now time.Time) (loginReservation, bool) {
	g.mu.Lock()
	defer g.mu.Unlock()
	net := network(ip)
	r := loginReservation{ip: ip, pair: pairKey{name, net}, name: name}
	if !g.ip.take(ip, now) {
		g.ip.lock(ip, now)
		return r, false
	}
	if !g.pair.take(r.pair, now) {
		g.pair.lock(r.pair, now)
		return r, false
	}
	if name != "" && !g.isKnown(name, net, now) {
		if !g.name.take(name, now) {
			g.name.lock(name, now)
			return r, false
		}
		r.counted = true
	}
	return r, true
}

// refund gives back the budget of an attempt that was not a failed credential (for example a busy server).
func (g *guard) refund(r loginReservation, now time.Time) {
	g.mu.Lock()
	defer g.mu.Unlock()
	g.ip.giveBack(r.ip, now)
	g.pair.giveBack(r.pair, now)
	if r.counted {
		g.name.giveBack(r.name, now)
	}
}

// succeed gives back the budget of a successful login and remembers the network of the user.
func (g *guard) succeed(r loginReservation, now time.Time) {
	g.refund(r, now)
	if r.name == "" {
		return
	}
	g.mu.Lock()
	defer g.mu.Unlock()
	list := g.known[r.name][:0]
	for _, k := range g.known[r.name] {
		if k.net != r.pair.net && now.Sub(k.at) < knownTTL {
			list = append(list, k)
		}
	}
	list = append(list, knownAddr{net: r.pair.net, at: now})
	if len(list) > knownPerUser {
		list = list[len(list)-knownPerUser:]
	}
	g.known[r.name] = list
}

// prune drops expired budgets and remembered networks.
func (g *guard) prune(now time.Time) {
	g.mu.Lock()
	defer g.mu.Unlock()
	g.ip.prune(now)
	g.pair.prune(now)
	g.name.prune(now)
	g.writeIP.prune(now)
	g.writeKey.prune(now)
	for name, list := range g.known {
		kept := list[:0]
		for _, k := range list {
			if now.Sub(k.at) < knownTTL {
				kept = append(kept, k)
			}
		}
		if len(kept) == 0 {
			delete(g.known, name)
		} else {
			g.known[name] = kept
		}
	}
}
