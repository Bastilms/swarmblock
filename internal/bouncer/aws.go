package bouncer

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/netip"
	"net/url"
	"slices"
	"sync/atomic"
	"time"
)

// AWSWAF keeps the block set in two WAF v2 IP sets, one per address family. UpdateIPSet replaces the whole
// address list, so an IP set belongs to this bouncer. Every write sets the description to a fingerprint of the
// addresses. On reading, an IP set whose addresses do not match its fingerprint was changed by someone else:
// the target then refuses to run until take_ownership confirms that those addresses may be overwritten.
type AWSWAF struct {
	name, region, scope, credsFile string
	endpoint, host                 string
	v4, v6                         *ipSetRef
	takeOwnership                  bool
	max                            int
	api                            *apiClient
	foreign                        atomic.Int64
	state                          map[bool]awsSetState // key: IPv6
	now                            func() time.Time
}

// ipSetRef names an IP set: its name and its ID.
type ipSetRef struct{ Name, ID string }

// awsSetState is the last read content of one IP set and its lock token for the next write.
type awsSetState struct {
	addresses []netip.Prefix
	lockToken string
}

const (
	awsService     = "wafv2"
	awsTargetPfx   = "AWSWAF_20190729"
	awsMarkerPfx   = "swarmblock-managed:"
	awsContentType = "application/x-amz-json-1.1"
)

// NewAWSWAF returns the AWS WAF target. endpoint "" selects https://wafv2.<region>.amazonaws.com. v6 may be nil
// when IPv6 entries are not wanted.
func NewAWSWAF(name, region, scope, credsFile, endpoint string, v4, v6 *ipSetRef, takeOwnership bool,
	max int, m *Metrics) (*AWSWAF, error) {
	if endpoint == "" {
		endpoint = fmt.Sprintf("https://wafv2.%s.amazonaws.com/", region)
	}
	u, err := url.Parse(endpoint)
	if err != nil || u.Host == "" {
		return nil, fmt.Errorf("target %s: invalid endpoint", name)
	}
	api, err := newAPIClient(name, "", m)
	if err != nil {
		return nil, err
	}
	return &AWSWAF{name: name, region: region, scope: scope, credsFile: credsFile, endpoint: endpoint,
		host: u.Host, v4: v4, v6: v6, takeOwnership: takeOwnership, max: max, api: api,
		state: map[bool]awsSetState{}, now: time.Now}, nil
}

func (a *AWSWAF) Name() string { return a.name }
func (a *AWSWAF) Kind() string { return "aws_waf" }
func (a *AWSWAF) Max() int     { return a.max }
func (a *AWSWAF) Foreign() int { return int(a.foreign.Load()) }

// Accepts tells whether an IP set exists for the family of p.
func (a *AWSWAF) Accepts(p netip.Prefix) bool {
	return a.setFor(p.Addr().Is6()) != nil
}

// setFor returns the IP set of a family, nil if none is configured.
func (a *AWSWAF) setFor(v6 bool) *ipSetRef {
	if v6 {
		return a.v6
	}
	return a.v4
}

// marker fingerprints the addresses of a set.
func awsMarker(addrs []netip.Prefix) string {
	h := sha256.New()
	for _, p := range addrs {
		h.Write([]byte(p.String() + "\n"))
	}
	return awsMarkerPfx + hex.EncodeToString(h.Sum(nil))[:32]
}

func (a *AWSWAF) creds() (awsCreds, error) {
	if a.credsFile == "" {
		return awsCreds{}, errors.New("aws_waf: credentials_file is required")
	}
	text, err := readSecret(a.credsFile)
	if err != nil {
		return awsCreds{}, err
	}
	kv := keyValues(text)
	c := awsCreds{AccessKey: kv["aws_access_key_id"], SecretKey: kv["aws_secret_access_key"], SessionToken: kv["aws_session_token"]}
	if c.AccessKey == "" || c.SecretKey == "" {
		return awsCreds{}, errors.New("aws_waf: aws_access_key_id and aws_secret_access_key are required")
	}
	return c, nil
}

// call sends one WAF JSON request, signed for the current time on every attempt.
func (a *AWSWAF) call(ctx context.Context, c awsCreds, op string, body any) (map[string]any, error) {
	payload, err := json.Marshal(body)
	if err != nil {
		return nil, err
	}
	target := awsTargetPfx + "." + op
	status, raw, err := a.api.do(ctx, func() (*http.Request, error) {
		date := amzDate(a.now())
		headers := [][2]string{{"content-type", awsContentType}, {"host", a.host},
			{"x-amz-date", date}, {"x-amz-target", target}}
		if c.SessionToken != "" {
			headers = append(headers, [2]string{"x-amz-security-token", c.SessionToken})
		}
		auth := signV4(c, sigInput{Method: http.MethodPost, Path: "/", Headers: headers, Body: payload,
			Region: a.region, Service: awsService, AmzDate: date})
		req, err := http.NewRequest(http.MethodPost, a.endpoint, bytes.NewReader(payload))
		if err != nil {
			return nil, err
		}
		req.Header.Set("Content-Type", awsContentType)
		req.Header.Set("X-Amz-Date", date)
		req.Header.Set("X-Amz-Target", target)
		req.Header.Set("Authorization", auth)
		if c.SessionToken != "" {
			req.Header.Set("X-Amz-Security-Token", c.SessionToken)
		}
		return req, nil
	})
	if err != nil {
		return nil, fmt.Errorf("aws_waf %s: %s: %w", a.name, op, err)
	}
	var v map[string]any
	_ = json.Unmarshal(raw, &v)
	if status != http.StatusOK {
		kind, _ := v["__type"].(string)
		msg, _ := v["message"].(string)
		return nil, fmt.Errorf("aws_waf %s: %s status %d: %s %s", a.name, op, status, kind, msg)
	}
	return v, nil
}

func (a *AWSWAF) List(ctx context.Context) ([]netip.Prefix, error) {
	c, err := a.creds()
	if err != nil {
		return nil, err
	}
	state := map[bool]awsSetState{}
	var all []netip.Prefix
	foreign := 0
	for _, v6 := range []bool{false, true} {
		set := a.setFor(v6)
		if set == nil {
			continue
		}
		v, err := a.call(ctx, c, "GetIPSet", map[string]string{"Name": set.Name, "Scope": a.scope, "Id": set.ID})
		if err != nil {
			return nil, err
		}
		lock, _ := v["LockToken"].(string)
		ipset, _ := v["IPSet"].(map[string]any)
		if lock == "" || ipset == nil {
			return nil, fmt.Errorf("aws_waf %s: answer lacks LockToken or IPSet", a.name)
		}
		addrs := ipSetAddresses(ipset, v6)
		desc, _ := ipset["Description"].(string)
		if len(addrs) > 0 && desc != awsMarker(addrs) {
			foreign += len(addrs)
		}
		state[v6] = awsSetState{addresses: addrs, lockToken: lock}
		all = append(all, addrs...)
	}
	a.foreign.Store(int64(foreign))
	if foreign > 0 && !a.takeOwnership {
		return nil, fmt.Errorf("aws_waf %s: %d entries in the IP set(s) were not written by this bouncer; "+
			"set take_ownership = true to let it overwrite them", a.name, foreign)
	}
	a.state = state
	return all, nil
}

// ipSetAddresses reads the addresses of one family from an IP set answer.
func ipSetAddresses(ipset map[string]any, v6 bool) []netip.Prefix {
	raw, _ := ipset["Addresses"].([]any)
	var out []netip.Prefix
	for _, r := range raw {
		s, _ := r.(string)
		p, ok := parseEntry(s)
		if ok && p.Addr().Is6() == v6 {
			out = append(out, p)
		}
	}
	slices.SortFunc(out, comparePrefix)
	return out
}

func comparePrefix(x, y netip.Prefix) int {
	if c := x.Addr().Compare(y.Addr()); c != 0 {
		return c
	}
	return x.Bits() - y.Bits()
}

func (a *AWSWAF) Apply(ctx context.Context, add, remove []netip.Prefix) (Applied, error) {
	c, err := a.creds()
	if err != nil {
		return Applied{}, err
	}
	var done Applied
	for _, v6 := range []bool{false, true} {
		adds := filterFamily(add, v6)
		removes := filterFamily(remove, v6)
		if len(adds)+len(removes) == 0 {
			continue
		}
		set := a.setFor(v6)
		st, ok := a.state[v6]
		if set == nil || !ok {
			return done, fmt.Errorf("aws_waf %s: no IP set state for this family", a.name)
		}
		next := slices.Clone(st.addresses)
		for _, r := range removes {
			next = slices.DeleteFunc(next, func(p netip.Prefix) bool { return p == r })
		}
		next = append(next, adds...)
		slices.SortFunc(next, comparePrefix)
		if len(next) > a.max {
			return done, fmt.Errorf("aws_waf %s: IP set would hold %d entries, limit %d", a.name, len(next), a.max)
		}
		texts := make([]string, 0, len(next))
		for _, p := range next {
			texts = append(texts, p.String())
		}
		v, err := a.call(ctx, c, "UpdateIPSet", map[string]any{"Name": set.Name, "Scope": a.scope, "Id": set.ID,
			"Addresses": texts, "LockToken": st.lockToken, "Description": awsMarker(next)})
		if err != nil {
			return done, err
		}
		nextLock, _ := v["NextLockToken"].(string)
		if nextLock == "" {
			return done, fmt.Errorf("aws_waf %s: answer lacks NextLockToken", a.name)
		}
		a.state[v6] = awsSetState{addresses: next, lockToken: nextLock}
		done.Added += len(adds)
		done.Removed += len(removes)
	}
	return done, nil
}

func filterFamily(ps []netip.Prefix, v6 bool) []netip.Prefix {
	var out []netip.Prefix
	for _, p := range ps {
		if p.Addr().Is6() == v6 {
			out = append(out, p)
		}
	}
	return out
}
