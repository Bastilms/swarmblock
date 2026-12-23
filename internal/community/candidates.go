package community

import (
	"errors"
	"math"
	"net/netip"
	"sort"

	"git.ar21.de/sebleh/swarmblock/internal/store"
)

// contribution is one collected vote for a target. One vote per voter (operator of the origin) and target.
type contribution struct {
	voter      string
	sender     string
	origin     string
	decisionID []byte
	// keys are the identities that make contributions one vote: the origin's and the sender's operator, or
	// their master ID if they have none.
	keys      []string
	at        int64
	expires   int64
	weight    float64
	single    bool
	score     float64
	scenarios []string
}

// verdict is a target whose confirmed scenarios reached the quorum. Its contributors are the votes that list a
// confirmed scenario; the caller drops them with drop once the decision exists.
type verdict struct {
	expires   int64
	voters    []string
	weightSum float64
	score     float64
	scenarios []string
	votes     []store.CommunityVote
}

// Candidate is an open target: its independent votes and their summed weight.
type Candidate struct {
	Target netip.Prefix
	Voters int
	Weight float64
}

var (
	errSenderLimit = errors.New("contribution limit of the sender or voter reached")
	errFull        = errors.New("candidate memory full")
)

// candidates is the in-memory quorum memory (the Rust quorum keeps it in memory only: a restart forgets open
// candidates, not decisions).
type candidates struct {
	byTarget map[netip.Prefix]map[string]*contribution
	entries  int
}

func (q *candidates) live(c *contribution, now int64, window int64) bool {
	return c.expires > now && now-c.at < window
}

// add stores a contribution. A vote of the same voter is replaced by a newer one from the same sender or with
// at least the same weight; a relay cannot weaken a direct contribution. evicted names the sender whose oldest
// contribution was displaced to make room.
func (q *candidates) add(target netip.Prefix, c *contribution, now int64, cfg Config) (evicted string, err error) {
	if q.byTarget == nil {
		q.byTarget = make(map[netip.Prefix]map[string]*contribution)
	}
	window := cfg.Window.Milliseconds()
	old := q.byTarget[target][c.voter]
	if old != nil && q.live(old, now, window) && !replaces(old, c) {
		return "", nil
	}
	if q.overLimit(target, c, cfg) {
		q.prune(now, window)
		if q.overLimit(target, c, cfg) {
			return "", errSenderLimit
		}
	}
	if !q.contains(target, c.voter) && q.entries >= cfg.MaxCandidates {
		q.prune(now, window)
		if q.entries >= cfg.MaxCandidates {
			evicted = q.evictFromLargestSender()
			if evicted == "" {
				return "", errFull
			}
		}
	}
	m := q.byTarget[target]
	if m == nil {
		m = make(map[string]*contribution)
		q.byTarget[target] = m
	}
	if _, ok := m[c.voter]; !ok {
		q.entries++
	}
	m[c.voter] = c
	return evicted, nil
}

// replaces reports whether the new vote c may take the place of the live vote old of the same voter. A direct vote
// (sender is origin) always replaces a relayed one and a relayed vote never replaces a direct one; otherwise the same
// sender replaces its vote, and another sender needs at least the same weight.
func replaces(old, c *contribution) bool {
	oldDirect, newDirect := old.sender == old.origin, c.sender == c.origin
	switch {
	case newDirect && !oldDirect:
		return true
	case oldDirect && !newDirect:
		return false
	case old.sender == c.sender:
		return true
	}
	return c.weight >= old.weight
}

func (q *candidates) contains(target netip.Prefix, voter string) bool {
	_, ok := q.byTarget[target][voter]
	return ok
}

// overLimit reports whether the sender or the voter already holds its maximum, not counting the vote it replaces.
func (q *candidates) overLimit(target netip.Prefix, c *contribution, cfg Config) bool {
	bySender, byVoter := 0, 0
	for _, m := range q.byTarget {
		for _, x := range m {
			if x.sender == c.sender {
				bySender++
			}
			if x.voter == c.voter {
				byVoter++
			}
		}
	}
	if old := q.byTarget[target][c.voter]; old != nil {
		if old.sender == c.sender {
			bySender--
		}
		byVoter--
	}
	return bySender >= cfg.MaxPerSender || byVoter >= cfg.MaxPerVoter
}

// evictFromLargestSender drops the oldest contribution of the sender with the most contributions and returns
// that sender; ties go to the smaller sender ID.
func (q *candidates) evictFromLargestSender() string {
	perSender := make(map[string]int)
	for _, m := range q.byTarget {
		for _, x := range m {
			perSender[x.sender]++
		}
	}
	top, best := "", 0
	for s, n := range perSender {
		if n > best || (n == best && s < top) {
			top, best = s, n
		}
	}
	if best == 0 {
		return ""
	}
	var (
		fromTarget netip.Prefix
		fromVoter  string
		oldest     int64
		found      bool
	)
	for t, m := range q.byTarget {
		for v, x := range m {
			if x.sender != top {
				continue
			}
			if !found || x.at < oldest {
				fromTarget, fromVoter, oldest, found = t, v, x.at, true
			}
		}
	}
	q.remove(fromTarget, fromVoter)
	return top
}

func (q *candidates) remove(target netip.Prefix, voter string) {
	m := q.byTarget[target]
	if _, ok := m[voter]; !ok {
		return
	}
	delete(m, voter)
	q.entries--
	if len(m) == 0 {
		delete(q.byTarget, target)
	}
}

// take returns the verdict for the target: the scenarios that the quorum confirms (see confirmedScenarios) and their
// contributors. ok is false while no scenario is confirmed; quorum then reports whether the strong votes and their
// weight reached K and T all the same, so that the scenarios disagree. take removes nothing (see drop).
func (q *candidates) take(target netip.Prefix, now int64, cfg Config) (v verdict, ok, quorum bool) {
	window := cfg.Window.Milliseconds()
	minLife := cfg.minLifeMs()
	var live []*contribution
	for _, c := range q.byTarget[target] {
		// A vote of weight 0 counts toward neither K nor the weight. A vote that has aged below the minimum life
		// counts toward neither either: it would expire before the block could be enforced.
		if q.live(c, now, window) && c.weight > 0 && c.expires-now > minLife {
			live = append(live, c)
		}
	}
	groups := independentGroups(membersOf(live))
	confirmed := confirmedScenarios(groups, cfg)
	if len(confirmed) == 0 {
		strong, sum := tally(groups)
		return verdict{}, false, strong >= cfg.K && sum >= cfg.T
	}
	var contrib []*contribution
	for _, c := range live {
		if listsAny(c.scenarios, confirmed) {
			contrib = append(contrib, c)
		}
	}
	cgroups := independentGroups(membersOf(contrib))
	var strongExpiries []int64
	var strongScores []float64
	for _, g := range cgroups {
		if g.strong {
			strongExpiries = append(strongExpiries, g.strongExpiry)
			strongScores = append(strongScores, g.strongScore)
		}
	}
	voters := make(map[string]bool)
	for _, c := range contrib {
		voters[c.voter] = true
		v.votes = append(v.votes, store.CommunityVote{
			Operator: c.voter, Sender: c.sender, Origin: c.origin, Weight: c.weight, Strong: !c.single,
			Keys: c.keys,
		})
	}
	// Merged identities can leave fewer than K strong groups; the verdict then waits for more.
	if len(strongExpiries) < cfg.K {
		return verdict{}, false, false
	}
	sort.Slice(strongExpiries, func(i, j int) bool { return strongExpiries[i] > strongExpiries[j] })
	sort.Sort(sort.Reverse(sort.Float64Slice(strongScores)))
	_, v.weightSum = tally(cgroups)
	// Expiry and score are the median of the strong groups (index len/2 of the descending order), one value per
	// independent operator, so one operator cannot set them alone. With two groups this is the lower value.
	v.expires = strongExpiries[len(strongExpiries)/2]
	v.score = strongScores[len(strongScores)/2]
	for s := range confirmed {
		v.scenarios = append(v.scenarios, s)
	}
	sort.Strings(v.scenarios)
	for id := range voters {
		v.voters = append(v.voters, id)
	}
	sort.Strings(v.voters)
	sort.Slice(v.votes, func(i, j int) bool { return v.votes[i].Operator < v.votes[j].Operator })
	return v, true, true
}

// drop removes the contributions of a verdict, given by the voters of its contributors. Other candidates stay open.
func (q *candidates) drop(target netip.Prefix, voters []string) {
	for _, voter := range voters {
		q.remove(target, voter)
	}
}

// confirmedScenarios returns the scenarios that the independent groups of strong votes list in at least K groups,
// whose summed weight, single_source votes included, reaches T. Single_source votes never confirm on their own.
func confirmedScenarios(groups []group, cfg Config) map[string]bool {
	strong := make(map[string]int)
	weight := make(map[string]float64)
	for _, g := range groups {
		for s := range g.strongScen {
			strong[s]++
		}
		for s := range g.scen {
			weight[s] += g.weight
		}
	}
	out := make(map[string]bool)
	for s, n := range strong {
		if n >= cfg.K && weight[s] >= cfg.T {
			out[s] = true
		}
	}
	return out
}

func listsAny(scenarios []string, set map[string]bool) bool {
	for _, s := range scenarios {
		if set[s] {
			return true
		}
	}
	return false
}

// prune drops expired and out-of-window contributions.
func (q *candidates) prune(now, window int64) {
	for t, m := range q.byTarget {
		for v, c := range m {
			if !q.live(c, now, window) {
				delete(m, v)
				q.entries--
			}
		}
		if len(m) == 0 {
			delete(q.byTarget, t)
		}
	}
}

// purgePeer drops the contributions that came via peer or originate from it.
func (q *candidates) purgePeer(peer string) int {
	n := 0
	for t, m := range q.byTarget {
		for v, c := range m {
			if c.sender == peer || c.origin == peer {
				delete(m, v)
				q.entries--
				n++
			}
		}
		if len(m) == 0 {
			delete(q.byTarget, t)
		}
	}
	return n
}

// revoke drops the contributions of one decision of origin. The caller checks that origin revoked it.
func (q *candidates) revoke(origin string, decisionID []byte) int {
	n := 0
	for t, m := range q.byTarget {
		for v, c := range m {
			if c.origin == origin && string(c.decisionID) == string(decisionID) {
				delete(m, v)
				q.entries--
				n++
			}
		}
		if len(m) == 0 {
			delete(q.byTarget, t)
		}
	}
	return n
}

// snapshot lists the open targets with their live votes.
func (q *candidates) snapshot(now, window int64) []Candidate {
	var out []Candidate
	for t, m := range q.byTarget {
		var live []*contribution
		for _, c := range m {
			if q.live(c, now, window) {
				live = append(live, c)
			}
		}
		if len(live) == 0 {
			continue
		}
		groups := independentGroups(membersOf(live))
		cand := Candidate{Target: t, Voters: len(groups)}
		_, cand.Weight = tally(groups)
		out = append(out, cand)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Target.String() < out[j].Target.String() })
	return out
}

// member is a vote or a contribution as seen by the grouping: its identity keys, weight and strength. expires is
// the expiry of a contribution (0 for a stored vote).
type member struct {
	keys      []string
	weight    float64
	strong    bool
	expires   int64
	score     float64
	scenarios []string
}

// group is members that share an identity key and therefore count as one vote. scen holds the scenarios of all its
// members, strongScen those of its strong members.
type group struct {
	weight       float64
	strong       bool
	strongExpiry int64
	strongScore  float64
	scen         map[string]bool
	strongScen   map[string]bool
}

func membersOf(live []*contribution) []member {
	out := make([]member, 0, len(live))
	for _, c := range live {
		out = append(out, member{keys: c.keys, weight: c.weight, strong: !c.single, expires: c.expires,
			score: c.score, scenarios: c.scenarios})
	}
	return out
}

// independentGroups merges members that share a key (transitively) and gives each group the highest weight of its
// members; the strong expiry and score are the latest expiry and the highest score of its strong members.
func independentGroups(ms []member) []group {
	parent := make([]int, len(ms))
	for i := range parent {
		parent[i] = i
	}
	find := func(i int) int {
		for parent[i] != i {
			parent[i] = parent[parent[i]]
			i = parent[i]
		}
		return i
	}
	for i := range ms {
		for j := i + 1; j < len(ms); j++ {
			if sharesKey(ms[i].keys, ms[j].keys) {
				parent[find(i)] = find(j)
			}
		}
	}
	byRoot := make(map[int]*group)
	for i, m := range ms {
		r := find(i)
		g := byRoot[r]
		if g == nil {
			g = &group{scen: make(map[string]bool), strongScen: make(map[string]bool)}
			byRoot[r] = g
		}
		g.weight = math.Max(g.weight, m.weight)
		for _, s := range m.scenarios {
			g.scen[s] = true
			if m.strong {
				g.strongScen[s] = true
			}
		}
		if m.strong {
			if !g.strong || m.score > g.strongScore {
				g.strongScore = m.score
			}
			g.strong = true
			g.strongExpiry = max(g.strongExpiry, m.expires)
		}
	}
	out := make([]group, 0, len(byRoot))
	for _, g := range byRoot {
		out = append(out, *g)
	}
	return out
}

// tally counts the strong groups and sums the weights of all groups.
func tally(groups []group) (strong int, sum float64) {
	for _, g := range groups {
		sum += g.weight
		if g.strong {
			strong++
		}
	}
	return strong, sum
}

func sharesKey(a, b []string) bool {
	for _, x := range a {
		for _, y := range b {
			if x == y {
				return true
			}
		}
	}
	return false
}

// identityKey names the operator of a master, or the master itself if it has none.
func identityKey(operator, masterID string) string {
	if operator != "" {
		return "op:" + operator
	}
	return "id:" + masterID
}
