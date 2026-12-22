package enforce

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"net/netip"
	"slices"
	"strings"
	"time"
)

// nftables objects of this backend: one table with two interval sets with timeouts and one base chain per hook
// (input, and forward for published Docker ports) that drops traffic from the sets. Only own objects are touched.
const (
	nftTable = "swarmblock"
	nftSetV4 = "blocklist_v4"
	nftSetV6 = "blocklist_v6"
)

// M is a JSON object of the nft JSON schema.
type M = map[string]any

// NFT is the nftables backend. It drives the nft binary with JSON on stdin (no shell).
type NFT struct {
	prog string
	run  Exec
}

// NewNFT returns a backend that runs prog (an absolute path).
func NewNFT(prog string, run Exec) *NFT {
	return &NFT{prog: prog, run: run}
}

// Name is the backend name in logs and status.
func (n *NFT) Name() string { return "nftables" }

// nftListing is the output of `nft -j list table`; only the parts used here are decoded.
type nftListing struct {
	Nftables []struct {
		Set   *nftSet   `json:"set"`
		Chain *nftChain `json:"chain"`
		Rule  *nftRule  `json:"rule"`
	} `json:"nftables"`
}

type nftSet struct {
	Table string   `json:"table"`
	Name  string   `json:"name"`
	Flags []string `json:"flags"`
	Elem  []any    `json:"elem"`
}

type nftChain struct {
	Table string `json:"table"`
	Name  string `json:"name"`
	Hook  string `json:"hook"`
}

type nftRule struct {
	Table string           `json:"table"`
	Chain string           `json:"chain"`
	Expr  []map[string]any `json:"expr"`
}

// nftInfra returns the commands that create or repair the own infrastructure. Creating is idempotent: the chains
// are flushed before their rules are added again.
func nftInfra() []M {
	cmds := []M{
		{"add": M{"table": M{"family": "inet", "name": nftTable}}},
		{"add": M{"set": nftSetObj(nftSetV4, "ipv4_addr")}},
		{"add": M{"set": nftSetObj(nftSetV6, "ipv6_addr")}},
	}
	for _, chain := range []string{"input", "forward"} {
		cmds = append(cmds,
			M{"add": M{"chain": M{"family": "inet", "table": nftTable, "name": chain, "type": "filter",
				"hook": chain, "prio": 0, "policy": "accept"}}},
			M{"flush": M{"chain": M{"family": "inet", "table": nftTable, "name": chain}}},
			nftDropRule(chain, "ip", nftSetV4),
			nftDropRule(chain, "ip6", nftSetV6),
		)
	}
	return cmds
}

func nftSetObj(name, typ string) M {
	return M{"family": "inet", "table": nftTable, "name": name, "type": typ, "flags": []string{"interval", "timeout"}}
}

func nftDropRule(chain, proto, set string) M {
	return M{"add": M{"rule": M{"family": "inet", "table": nftTable, "chain": chain, "expr": []M{
		{"match": M{"op": "==", "left": M{"payload": M{"protocol": proto, "field": "saddr"}}, "right": "@" + set}},
		{"drop": nil},
	}}}}
}

// nftInfraOK reports whether the own table has the sets, both chains and both drop rules.
func nftInfraOK(l *nftListing) bool {
	sets, chains, rules := map[string]bool{}, map[string]bool{}, map[string]bool{}
	for _, o := range l.Nftables {
		switch {
		case o.Set != nil && o.Set.Table == nftTable && (o.Set.Name == nftSetV4 || o.Set.Name == nftSetV6):
			if slices.Contains(o.Set.Flags, "interval") && slices.Contains(o.Set.Flags, "timeout") {
				sets[o.Set.Name] = true
			}
		case o.Chain != nil && o.Chain.Table == nftTable && o.Chain.Hook == o.Chain.Name &&
			(o.Chain.Name == "input" || o.Chain.Name == "forward"):
			chains[o.Chain.Name] = true
		case o.Rule != nil && o.Rule.Table == nftTable:
			if set, ok := nftDropMatch(o.Rule); ok {
				rules[o.Rule.Chain+"|"+set] = true
			}
		}
	}
	if !sets[nftSetV4] || !sets[nftSetV6] || !chains["input"] || !chains["forward"] {
		return false
	}
	for _, chain := range []string{"input", "forward"} {
		if !rules[chain+"|"+nftSetV4] || !rules[chain+"|"+nftSetV6] {
			return false
		}
	}
	return true
}

// nftDropMatch returns the set of a rule that matches @set and drops.
func nftDropMatch(r *nftRule) (string, bool) {
	var drop bool
	var set string
	for _, e := range r.Expr {
		if _, ok := e["drop"]; ok {
			drop = true
		}
		if m, ok := e["match"].(map[string]any); ok {
			if right, ok := m["right"].(string); ok && strings.HasPrefix(right, "@") {
				set = right[1:]
			}
		}
	}
	return set, drop && set != ""
}

// nftAddr is the JSON value of one address or prefix; a host is written without length.
func nftAddr(p netip.Prefix) any {
	if p.Bits() == p.Addr().BitLen() {
		return p.Addr().String()
	}
	return M{"prefix": M{"addr": p.Masked().Addr().String(), "len": p.Bits()}}
}

func nftSetFor(p netip.Prefix) string {
	if p.Addr().Is4() {
		return nftSetV4
	}
	return nftSetV6
}

type elemTTL struct {
	net     netip.Prefix
	ttlSecs uint32
}

// elementCommands adds entries with their timeout and deletes prefixes. Deletes come first, per set.
func elementCommands(add []elemTTL, del []netip.Prefix) []M {
	var out []M
	for _, set := range []string{nftSetV4, nftSetV6} {
		var elems []any
		for _, p := range del {
			if nftSetFor(p) == set {
				elems = append(elems, nftAddr(p))
			}
		}
		if len(elems) > 0 {
			out = append(out, M{"delete": M{"element": nftElemObj(set, elems)}})
		}
	}
	for _, set := range []string{nftSetV4, nftSetV6} {
		var elems []any
		for _, a := range add {
			if nftSetFor(a.net) == set {
				elems = append(elems, M{"elem": M{"val": nftAddr(a.net), "timeout": a.ttlSecs}})
			}
		}
		if len(elems) > 0 {
			out = append(out, M{"add": M{"element": nftElemObj(set, elems)}})
		}
	}
	return out
}

func nftElemObj(set string, elems []any) M {
	return M{"family": "inet", "table": nftTable, "name": set, "elem": elems}
}

// presentEntries returns the entries of the own sets. nowMs converts the remaining times of nft into expiry times.
func presentEntries(l *nftListing, nowMs int64) []Entry {
	var out []Entry
	for _, o := range l.Nftables {
		if o.Set == nil || o.Set.Table != nftTable || (o.Set.Name != nftSetV4 && o.Set.Name != nftSetV6) {
			continue
		}
		for _, el := range o.Set.Elem {
			if e, ok := parseNftElem(el, nowMs); ok {
				out = append(out, e)
			}
		}
	}
	return out
}

// parseNftElem reads one set element: an address, a prefix, a range, or an element with timeout and expiry (seconds).
func parseNftElem(el any, nowMs int64) (Entry, bool) {
	switch v := el.(type) {
	case string:
		p, ok := parseNetOrHost(v)
		return Entry{Net: p}, ok
	case map[string]any:
		if pre, ok := v["prefix"].(map[string]any); ok {
			addr, _ := pre["addr"].(string)
			length, _ := pre["len"].(float64)
			a, err := netip.ParseAddr(addr)
			if err != nil || length < 0 || int(length) > a.BitLen() {
				return Entry{}, false
			}
			return Entry{Net: netip.PrefixFrom(a, int(length)).Masked()}, true
		}
		if rng, ok := v["range"].([]any); ok && len(rng) == 2 {
			a, errA := netip.ParseAddr(fmt.Sprint(rng[0]))
			b, errB := netip.ParseAddr(fmt.Sprint(rng[1]))
			if errA != nil || errB != nil {
				return Entry{}, false
			}
			p, ok := rangeToPrefix(a, b)
			return Entry{Net: p}, ok
		}
		if el, ok := v["elem"].(map[string]any); ok {
			e, ok := parseNftElem(el["val"], nowMs)
			if !ok {
				return Entry{}, false
			}
			if secs, ok := el["expires"].(float64); ok {
				e.ExpiresMs = nowMs + int64(secs*1000)
			}
			return e, true
		}
	}
	return Entry{}, false
}

func parseNetOrHost(s string) (netip.Prefix, bool) {
	if p, err := netip.ParsePrefix(s); err == nil {
		return p.Masked(), true
	}
	a, err := netip.ParseAddr(s)
	if err != nil {
		return netip.Prefix{}, false
	}
	return netip.PrefixFrom(a, a.BitLen()), true
}

// rangeToPrefix returns the single prefix that covers exactly the range a..b, if there is one.
func rangeToPrefix(a, b netip.Addr) (netip.Prefix, bool) {
	if a.BitLen() != b.BitLen() {
		return netip.Prefix{}, false
	}
	for bits := a.BitLen(); bits >= 0; bits-- {
		p := netip.PrefixFrom(a, bits).Masked()
		if p.Addr() == a && lastAddr(p) == b {
			return p, true
		}
	}
	return netip.Prefix{}, false
}

// lastAddr is the highest address of p.
func lastAddr(p netip.Prefix) netip.Addr {
	b := p.Addr().AsSlice()
	for i := p.Bits(); i < len(b)*8; i++ {
		b[i/8] |= 0x80 >> (i % 8)
	}
	a, _ := netip.AddrFromSlice(b)
	return a
}

// timeoutSecs is the nft timeout for ttl: at least 1 second, rounded up.
func timeoutSecs(ttl time.Duration) uint32 {
	secs := int64((ttl + time.Second - 1) / time.Second)
	return uint32(min(max(secs, 1), math.MaxUint32))
}

func (n *NFT) apply(ctx context.Context, cmds []M) error {
	if len(cmds) == 0 {
		return nil
	}
	b, err := json.Marshal(M{"nftables": cmds})
	if err != nil {
		return fmt.Errorf("nft: cannot encode ruleset: %w", err)
	}
	_, err = runOK(ctx, n.run, n.prog, []string{"-j", "-f", "-"}, b)
	return err
}

// snapshot reads the own table; nil if it does not exist.
func (n *NFT) snapshot(ctx context.Context) (*nftListing, error) {
	out, err := n.run(ctx, n.prog, []string{"-j", "list", "table", "inet", nftTable}, nil)
	if err != nil {
		return nil, fmt.Errorf("cannot run %s: %w", n.prog, err)
	}
	if out.Code != 0 {
		if strings.Contains(out.Stderr, "No such file or directory") {
			return nil, nil
		}
		return nil, fmt.Errorf("nft: list table failed: %s", strings.TrimSpace(out.Stderr))
	}
	var l nftListing
	if err := json.Unmarshal([]byte(out.Stdout), &l); err != nil {
		return nil, fmt.Errorf("nft: invalid json: %w", err)
	}
	return &l, nil
}

// ensure creates or repairs the infrastructure and returns the table.
func (n *NFT) ensure(ctx context.Context) (*nftListing, error) {
	l, err := n.snapshot(ctx)
	if err != nil {
		return nil, err
	}
	if l != nil && nftInfraOK(l) {
		return l, nil
	}
	if err := n.apply(ctx, nftInfra()); err != nil {
		return nil, err
	}
	l, err = n.snapshot(ctx)
	if err != nil {
		return nil, err
	}
	if l == nil {
		return nil, errors.New("nft: table missing after creation")
	}
	return l, nil
}

// Sync makes the own sets equal to want.
func (n *NFT) Sync(ctx context.Context, want []Entry) error {
	nowMs := time.Now().UnixMilli()
	want = dropContained(want)
	l, err := n.ensure(ctx)
	if err != nil {
		return err
	}
	add, del := diff(presentEntries(l, nowMs), want)
	adds := make([]elemTTL, len(add))
	for i, e := range add {
		adds[i] = elemTTL{net: e.Net, ttlSecs: remainingSecs(e.ExpiresMs, nowMs)}
	}
	return n.apply(ctx, elementCommands(adds, del))
}

// AddTemporary blocks p for ttl unless an entry already covers it; entries inside p are replaced by p.
func (n *NFT) AddTemporary(ctx context.Context, p netip.Prefix, ttl time.Duration) error {
	l, err := n.ensure(ctx)
	if err != nil {
		return err
	}
	var del []netip.Prefix
	for _, c := range presentEntries(l, time.Now().UnixMilli()) {
		if contains(c.Net, p) {
			return nil
		}
		if contains(p, c.Net) {
			del = append(del, c.Net)
		}
	}
	return n.apply(ctx, elementCommands([]elemTTL{{net: p, ttlSecs: timeoutSecs(ttl)}}, del))
}

// Remove deletes the entry p if it is present.
func (n *NFT) Remove(ctx context.Context, p netip.Prefix) error {
	l, err := n.snapshot(ctx)
	if err != nil || l == nil {
		return err
	}
	p = p.Masked()
	for _, c := range presentEntries(l, time.Now().UnixMilli()) {
		if c.Net == p {
			return n.apply(ctx, elementCommands(nil, []netip.Prefix{p}))
		}
	}
	return nil
}

// List returns the entries of the own sets.
func (n *NFT) List(ctx context.Context) ([]Entry, error) {
	l, err := n.snapshot(ctx)
	if err != nil || l == nil {
		return nil, err
	}
	return presentEntries(l, time.Now().UnixMilli()), nil
}

// FlushOwned removes the own table with everything in it.
func (n *NFT) FlushOwned(ctx context.Context) error {
	t := M{"family": "inet", "name": nftTable}
	return n.apply(ctx, []M{{"add": M{"table": t}}, {"delete": M{"table": t}}})
}
