package agent

import (
	"context"
	"net/netip"
	"slices"
	"strings"

	"git.ar21.de/sebleh/swarmblock/internal/bouncer"
)

// pfTable is the table of the pf ruleset that the agent owns. Changes replace the whole table in one pfctl call,
// so a packet never sees a half-written table.
type pfTable struct {
	name  string
	pfctl string
	max   int
	run   runner
	cur   map[netip.Prefix]bool // last listed content
}

func (p *pfTable) Name() string              { return p.name }
func (p *pfTable) Kind() string              { return "pf" }
func (p *pfTable) Max() int                  { return p.max }
func (p *pfTable) Accepts(netip.Prefix) bool { return true }
func (p *pfTable) Foreign() int              { return 0 }

// List reads the table with pfctl; the rows are the addresses, possibly followed by statistics.
func (p *pfTable) List(ctx context.Context) ([]netip.Prefix, error) {
	out, err := p.run.output(ctx, p.pfctl, []string{"-t", p.name, "-T", "show"}, nil)
	if err != nil {
		// A table not yet created is empty; the next replace creates it.
		if strings.Contains(strings.ToLower(err.Error()), "does not exist") {
			p.cur = map[netip.Prefix]bool{}
			return nil, nil
		}
		return nil, err
	}
	addrs := parseAddresses(string(out))
	p.cur = make(map[netip.Prefix]bool, len(addrs))
	for _, a := range addrs {
		p.cur[a] = true
	}
	return addrs, nil
}

// Apply writes the table with the difference applied to the last listing.
func (p *pfTable) Apply(ctx context.Context, add, remove []netip.Prefix) (bouncer.Applied, error) {
	next := make(map[netip.Prefix]bool, len(p.cur)+len(add))
	for a := range p.cur {
		next[a] = true
	}
	for _, r := range remove {
		delete(next, r)
	}
	for _, a := range add {
		next[a] = true
	}
	lines := make([]string, 0, len(next))
	for a := range next {
		lines = append(lines, bouncer.EntryText(a))
	}
	slices.Sort(lines)
	body := []byte(strings.Join(lines, "\n") + "\n")
	if _, err := p.run.output(ctx, p.pfctl, []string{"-t", p.name, "-T", "replace", "-f", "-"}, body); err != nil {
		return bouncer.Applied{}, err
	}
	p.cur = next
	return bouncer.Applied{Added: len(add), Removed: len(remove)}, nil
}
