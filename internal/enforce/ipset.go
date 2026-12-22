package enforce

import (
	"bytes"
	"context"
	"fmt"
	"net/netip"
	"strconv"
	"strings"
	"sync"
	"time"
)

// ipset sets of this backend and the DROP rules that match them in INPUT and, if present, DOCKER-USER.
const (
	ipsetV4    = "swarmblock4"
	ipsetV6    = "swarmblock6"
	ipComment  = "swarmblock"
	dockerUser = "DOCKER-USER"
	// ipsetEnsureEvery bounds how often the rules are checked; the check costs several program runs.
	ipsetEnsureEvery = time.Minute
)

// IPSet is the iptables and ipset backend (legacy).
type IPSet struct {
	ipset, iptables, ip6tables string
	maxElem                    uint32
	run                        Exec

	mu         sync.Mutex
	lastEnsure time.Time
}

// NewIPSet returns the backend with the absolute paths of the programs. maxElem limits each set.
func NewIPSet(ipset, iptables, ip6tables string, maxElem uint32, run Exec) *IPSet {
	return &IPSet{ipset: ipset, iptables: iptables, ip6tables: ip6tables, maxElem: maxElem, run: run}
}

// Name is the backend name in logs and status.
func (b *IPSet) Name() string { return "iptables-ipset" }

func ipsetSetFor(p netip.Prefix) string {
	if p.Addr().Is4() {
		return ipsetV4
	}
	return ipsetV6
}

// ruleSpec is the rule without action and chain, shared by -C, -I and -D.
func ipsetRuleSpec(set string) []string {
	return []string{"-m", "set", "--match-set", set, "src", "-m", "comment", "--comment", ipComment, "-j", "DROP"}
}

// restoreScript is the input of `ipset restore -exist`: deletes first, then adds with their timeout.
func restoreScript(add []elemTTL, del []netip.Prefix) []byte {
	var b bytes.Buffer
	for _, p := range del {
		fmt.Fprintf(&b, "del %s %s\n", ipsetSetFor(p), p)
	}
	for _, a := range add {
		fmt.Fprintf(&b, "add %s %s timeout %d\n", ipsetSetFor(a.net), a.net, a.ttlSecs)
	}
	return b.Bytes()
}

// parseSave reads the output of `ipset save <set>`.
func parseSave(text, set string, nowMs int64) []Entry {
	var out []Entry
	for _, line := range strings.Split(text, "\n") {
		f := strings.Fields(line)
		if len(f) < 3 || f[0] != "add" || f[1] != set {
			continue
		}
		p, ok := parseNetOrHost(f[2])
		if !ok {
			continue
		}
		e := Entry{Net: p}
		for i := 3; i+1 < len(f); i++ {
			if f[i] == "timeout" {
				if secs, err := strconv.ParseInt(f[i+1], 10, 64); err == nil {
					e.ExpiresMs = nowMs + secs*1000
				}
			}
		}
		out = append(out, e)
	}
	return out
}

// chains returns the chains that get the rules: INPUT, and DOCKER-USER if it exists.
func (b *IPSet) chains(ctx context.Context, tool string) ([]string, error) {
	out, err := b.run(ctx, tool, []string{"-w", "-S", dockerUser}, nil)
	if err != nil {
		return nil, fmt.Errorf("cannot run %s: %w", tool, err)
	}
	if out.Code == 0 {
		return []string{"INPUT", dockerUser}, nil
	}
	return []string{"INPUT"}, nil
}

// ensure creates the sets and the rules, at most once per ipsetEnsureEvery.
func (b *IPSet) ensure(ctx context.Context) error {
	b.mu.Lock()
	defer b.mu.Unlock()
	if !b.lastEnsure.IsZero() && time.Since(b.lastEnsure) < ipsetEnsureEvery {
		return nil
	}
	for _, s := range []struct {
		name string
		fam  string
	}{{ipsetV4, "inet"}, {ipsetV6, "inet6"}} {
		args := []string{"create", s.name, "hash:net", "family", s.fam, "timeout", "0", "maxelem",
			strconv.FormatUint(uint64(b.maxElem), 10), "-exist"}
		if _, err := runOK(ctx, b.run, b.ipset, args, nil); err != nil {
			return err
		}
	}
	for _, t := range []struct{ tool, set string }{{b.iptables, ipsetV4}, {b.ip6tables, ipsetV6}} {
		chains, err := b.chains(ctx, t.tool)
		if err != nil {
			return err
		}
		spec := ipsetRuleSpec(t.set)
		for _, chain := range chains {
			check := append([]string{"-w", "-C", chain}, spec...)
			if out, err := b.run(ctx, t.tool, check, nil); err != nil {
				return fmt.Errorf("cannot run %s: %w", t.tool, err)
			} else if out.Code != 0 {
				ins := append([]string{"-w", "-I", chain, "1"}, spec...)
				if _, err := runOK(ctx, b.run, t.tool, ins, nil); err != nil {
					return err
				}
			}
		}
	}
	b.lastEnsure = time.Now()
	return nil
}

func (b *IPSet) listAt(ctx context.Context, nowMs int64) ([]Entry, error) {
	var out []Entry
	for _, set := range []string{ipsetV4, ipsetV6} {
		res, err := b.run(ctx, b.ipset, []string{"save", set}, nil)
		if err != nil {
			return nil, fmt.Errorf("cannot run %s: %w", b.ipset, err)
		}
		switch {
		case res.Code == 0:
			out = append(out, parseSave(res.Stdout, set, nowMs)...)
		case !strings.Contains(res.Stderr, "does not exist"):
			return nil, fmt.Errorf("ipset save %s failed: %s", set, strings.TrimSpace(res.Stderr))
		}
	}
	return out, nil
}

func (b *IPSet) restore(ctx context.Context, script []byte) error {
	if len(script) == 0 {
		return nil
	}
	_, err := runOK(ctx, b.run, b.ipset, []string{"restore", "-exist"}, script)
	return err
}

// Sync makes the sets equal to want.
func (b *IPSet) Sync(ctx context.Context, want []Entry) error {
	nowMs := time.Now().UnixMilli()
	if err := b.ensure(ctx); err != nil {
		return err
	}
	cur, err := b.listAt(ctx, nowMs)
	if err != nil {
		return err
	}
	add, del := diff(cur, want)
	adds := make([]elemTTL, len(add))
	for i, e := range add {
		adds[i] = elemTTL{net: e.Net, ttlSecs: remainingSecs(e.ExpiresMs, nowMs)}
	}
	return b.restore(ctx, restoreScript(adds, del))
}

// AddTemporary blocks p for ttl.
func (b *IPSet) AddTemporary(ctx context.Context, p netip.Prefix, ttl time.Duration) error {
	if err := b.ensure(ctx); err != nil {
		return err
	}
	return b.restore(ctx, restoreScript([]elemTTL{{net: p, ttlSecs: timeoutSecs(ttl)}}, nil))
}

// Remove deletes p; a missing entry is not an error.
func (b *IPSet) Remove(ctx context.Context, p netip.Prefix) error {
	res, err := b.run(ctx, b.ipset, []string{"del", ipsetSetFor(p), p.String(), "-exist"}, nil)
	if err != nil {
		return fmt.Errorf("cannot run %s: %w", b.ipset, err)
	}
	if res.Code != 0 && !strings.Contains(res.Stderr, "does not exist") {
		return fmt.Errorf("ipset del failed: %s", strings.TrimSpace(res.Stderr))
	}
	return nil
}

// List returns the entries of the own sets.
func (b *IPSet) List(ctx context.Context) ([]Entry, error) {
	return b.listAt(ctx, time.Now().UnixMilli())
}
