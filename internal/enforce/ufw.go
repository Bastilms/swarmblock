package enforce

import (
	"context"
	"fmt"
	"net/netip"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"
)

// ufwComment marks the own rules. ufw has no TTL: expiry is done by the reconcile, which removes entries that
// are no longer wanted. The backend is experimental and was only tested against recorded ufw output.
const ufwComment = "swarmblock"

// ufwMaxEntries is the hard limit of this backend; larger sets need nftables or ipset.
const ufwMaxEntries = 1000

// UFW is the ufw backend (experimental). Deletion goes by rule number from `ufw status numbered`, and only
// lines with our comment are touched.
type UFW struct {
	prog string
	run  Exec

	mu     sync.Mutex
	expiry map[netip.Prefix]int64
}

// NewUFW returns the backend with the absolute path of ufw.
func NewUFW(prog string, run Exec) *UFW {
	return &UFW{prog: prog, run: run, expiry: map[netip.Prefix]int64{}}
}

// Name is the backend name in logs and status.
func (u *UFW) Name() string { return "ufw (experimental)" }

type ufwRule struct {
	num int
	net netip.Prefix
}

// parseUFWStatus returns the own DENY IN rules with their numbers.
func parseUFWStatus(text string) []ufwRule {
	var out []ufwRule
	for _, line := range strings.Split(text, "\n") {
		rule, comment, ok := strings.Cut(line, "#")
		if !ok || strings.TrimSpace(comment) != ufwComment || !strings.Contains(rule, "DENY IN") {
			continue
		}
		open, _, ok := strings.Cut(strings.TrimSpace(rule), "]")
		if !ok {
			continue
		}
		num, err := strconv.Atoi(strings.TrimSpace(strings.TrimPrefix(open, "[")))
		if err != nil {
			continue
		}
		_, after, _ := strings.Cut(rule, "DENY IN")
		tok := strings.Fields(after)
		if len(tok) == 0 {
			continue
		}
		p, ok := parseNetOrHost(strings.TrimSuffix(tok[0], "(v6)"))
		if ok {
			out = append(out, ufwRule{num: num, net: p})
		}
	}
	return out
}

func (u *UFW) numbered(ctx context.Context) ([]ufwRule, error) {
	out, err := runOK(ctx, u.run, u.prog, []string{"status", "numbered"}, nil)
	if err != nil {
		return nil, err
	}
	return parseUFWStatus(out.Stdout), nil
}

func (u *UFW) add(ctx context.Context, p netip.Prefix) error {
	ins, err := u.run(ctx, u.prog, []string{"insert", "1", "deny", "from", p.String(), "comment", ufwComment}, nil)
	if err != nil {
		return fmt.Errorf("cannot run %s: %w", u.prog, err)
	}
	if ins.Code == 0 {
		return nil
	}
	if strings.Contains(ins.Stderr, "Invalid position") {
		_, err := runOK(ctx, u.run, u.prog, []string{"deny", "from", p.String(), "comment", ufwComment}, nil)
		return err
	}
	return fmt.Errorf("ufw insert failed: %s", strings.TrimSpace(ins.Stderr))
}

// deleteWhere removes the own rules whose network matches sel, highest number first.
func (u *UFW) deleteWhere(ctx context.Context, sel func(netip.Prefix) bool) error {
	rules, err := u.numbered(ctx)
	if err != nil {
		return err
	}
	var nums []int
	for _, r := range rules {
		if sel(r.net) {
			nums = append(nums, r.num)
		}
	}
	slices.Sort(nums)
	for i := len(nums) - 1; i >= 0; i-- {
		if _, err := runOK(ctx, u.run, u.prog, []string{"--force", "delete", strconv.Itoa(nums[i])}, nil); err != nil {
			return err
		}
	}
	return nil
}

// Sync makes the own rules equal to want. More than ufwMaxEntries is an error.
func (u *UFW) Sync(ctx context.Context, want []Entry) error {
	if len(want) > ufwMaxEntries {
		return fmt.Errorf("the ufw backend supports at most %d entries (requested %d); use nftables or ipset", ufwMaxEntries, len(want))
	}
	wanted := make(map[netip.Prefix]int64, len(want))
	for _, e := range want {
		wanted[e.Net] = e.ExpiresMs
	}
	if err := u.deleteWhere(ctx, func(p netip.Prefix) bool { _, ok := wanted[p]; return !ok }); err != nil {
		return err
	}
	rules, err := u.numbered(ctx)
	if err != nil {
		return err
	}
	for p := range wanted {
		if !slices.ContainsFunc(rules, func(r ufwRule) bool { return r.net == p }) {
			if err := u.add(ctx, p); err != nil {
				return err
			}
		}
	}
	u.mu.Lock()
	u.expiry = wanted
	u.mu.Unlock()
	return nil
}

// AddTemporary adds p and records its expiry; ufw itself keeps no TTL.
func (u *UFW) AddTemporary(ctx context.Context, p netip.Prefix, ttl time.Duration) error {
	rules, err := u.numbered(ctx)
	if err != nil {
		return err
	}
	if !slices.ContainsFunc(rules, func(r ufwRule) bool { return r.net == p }) {
		if len(rules) >= ufwMaxEntries {
			return fmt.Errorf("the ufw backend supports at most %d entries", ufwMaxEntries)
		}
		if err := u.add(ctx, p); err != nil {
			return err
		}
	}
	u.mu.Lock()
	u.expiry[p] = time.Now().Add(ttl).UnixMilli()
	u.mu.Unlock()
	return nil
}

// Remove deletes the own rule for p, if any.
func (u *UFW) Remove(ctx context.Context, p netip.Prefix) error {
	u.mu.Lock()
	delete(u.expiry, p)
	u.mu.Unlock()
	return u.deleteWhere(ctx, func(q netip.Prefix) bool { return q == p })
}

// List returns the own rules; the expiry is known only for entries this process added.
func (u *UFW) List(ctx context.Context) ([]Entry, error) {
	rules, err := u.numbered(ctx)
	if err != nil {
		return nil, err
	}
	u.mu.Lock()
	defer u.mu.Unlock()
	out := make([]Entry, 0, len(rules))
	for _, r := range rules {
		out = append(out, Entry{Net: r.net, ExpiresMs: u.expiry[r.net]})
	}
	return out, nil
}
