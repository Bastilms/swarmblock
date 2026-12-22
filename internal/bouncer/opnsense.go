package bouncer

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/netip"
	"net/url"
	"strconv"
	"sync/atomic"
)

// OPNsense keeps the block set in a host or network alias of an OPNsense or pfSense firewall through the
// alias_util API. The alias is dedicated to this bouncer and created beforehand. Each reconciliation writes at
// most opnMaxChanges entries; the rest is deferred to the next run.
type OPNsense struct {
	name, base, alias, credsFile string
	max                          int
	api                          *apiClient
	foreign                      atomic.Int64
}

const (
	opnPageSize        = 1000
	opnMaxPages        = 1000
	opnMaxChanges      = 500 // write calls per reconciliation: first additions, then removals
	opnMaxConsecFailed = 10  // after this many failures in a row the rest is deferred
)

// NewOPNsense returns the OPNsense target. credsFile holds key= and secret= lines (HTTP basic auth).
func NewOPNsense(name, baseURL, alias, credsFile, caFile string, max int, m *Metrics) (*OPNsense, error) {
	u, err := url.Parse(baseURL)
	if err != nil || u.Scheme != "https" || u.Host == "" {
		return nil, fmt.Errorf("target %s: base_url must be an https URL", name)
	}
	api, err := newAPIClient(name, caFile, m)
	if err != nil {
		return nil, err
	}
	return &OPNsense{name: name, base: baseURL, alias: alias, credsFile: credsFile, max: max, api: api}, nil
}

func (o *OPNsense) Name() string              { return o.name }
func (o *OPNsense) Kind() string              { return "opnsense" }
func (o *OPNsense) Max() int                  { return o.max }
func (o *OPNsense) Foreign() int              { return 0 }
func (o *OPNsense) Accepts(netip.Prefix) bool { return true }

type opnCreds struct{ key, secret string }

func (o *OPNsense) creds() (opnCreds, error) {
	text, err := readSecret(o.credsFile)
	if err != nil {
		return opnCreds{}, err
	}
	kv := keyValues(text)
	if kv["key"] == "" || kv["secret"] == "" {
		return opnCreds{}, errors.New("key= and secret= are required")
	}
	return opnCreds{kv["key"], kv["secret"]}, nil
}

// call sends one API request and decodes a JSON answer.
func (o *OPNsense) call(ctx context.Context, c opnCreds, method, path string, body any) (map[string]any, error) {
	var payload []byte
	if body != nil {
		var err error
		if payload, err = json.Marshal(body); err != nil {
			return nil, err
		}
	}
	status, raw, err := o.api.do(ctx, func() (*http.Request, error) {
		req, err := http.NewRequest(method, o.base+path, bytes.NewReader(payload))
		if err != nil {
			return nil, err
		}
		req.SetBasicAuth(c.key, c.secret)
		req.Header.Set("Accept", "application/json")
		if body != nil {
			req.Header.Set("Content-Type", "application/json")
		}
		return req, nil
	})
	if err != nil {
		return nil, fmt.Errorf("opnsense %s: %s: %w", o.name, path, err)
	}
	if status/100 != 2 {
		return nil, fmt.Errorf("opnsense %s: %s status %d", o.name, path, status)
	}
	var v map[string]any
	if err := json.Unmarshal(raw, &v); err != nil {
		return nil, fmt.Errorf("opnsense %s: %s: body is not JSON", o.name, path)
	}
	return v, nil
}

func (o *OPNsense) List(ctx context.Context) ([]netip.Prefix, error) {
	c, err := o.creds()
	if err != nil {
		return nil, err
	}
	var out []netip.Prefix
	var prev string
	for page := 1; page <= opnMaxPages; page++ {
		path := fmt.Sprintf("/api/firewall/alias_util/list/%s?current=%d&rowCount=%d",
			url.PathEscape(o.alias), page, opnPageSize)
		v, err := o.call(ctx, c, http.MethodGet, path, nil)
		if err != nil {
			return nil, err
		}
		rows, ok := v["rows"].([]any)
		if !ok {
			return nil, fmt.Errorf("opnsense %s: rows missing", o.name)
		}
		// A server that repeats its last page would loop until the page limit: refuse it at once.
		if cur, _ := json.Marshal(rows); page > 1 && string(cur) == prev {
			return nil, fmt.Errorf("opnsense %s: alias list repeats a page", o.name)
		} else {
			prev = string(cur)
		}
		for _, r := range rows {
			row, _ := r.(map[string]any)
			ip, _ := row["ip"].(string)
			if p, ok := parseEntry(ip); ok {
				out = append(out, p)
			}
		}
		// The server may cap rowCount: a page with fewer rows than the server's rowCount is the last one.
		rowCount := opnPageSize
		if n, ok := v["rowCount"].(float64); ok && n > 0 && int(n) < opnPageSize {
			rowCount = int(n)
		}
		if len(rows) < rowCount {
			return out, nil
		}
	}
	return nil, fmt.Errorf("opnsense %s: alias has more than %d pages", o.name, opnMaxPages)
}

func (o *OPNsense) Apply(ctx context.Context, add, remove []netip.Prefix) (Applied, error) {
	c, err := o.creds()
	if err != nil {
		return Applied{}, err
	}
	var done Applied
	budget := opnMaxChanges
	consecutive := 0
	var lastErr error
	stopped := false
	for _, op := range []struct {
		verb  string
		nets  []netip.Prefix
		count *int
	}{{"delete", remove, &done.Removed}, {"add", add, &done.Added}} { // removals first: failing additions must not stop them
		for _, p := range op.nets {
			if stopped || budget == 0 {
				done.Deferred++
				continue
			}
			budget--
			path := fmt.Sprintf("/api/firewall/alias_util/%s/%s", op.verb, url.PathEscape(o.alias))
			err := o.change(ctx, c, path, entryText(p))
			if err != nil {
				done.Failed++
				consecutive++
				lastErr = err
				if consecutive >= opnMaxConsecFailed {
					stopped = true
				}
				continue
			}
			consecutive = 0
			*op.count++
		}
	}
	if done.Deferred > 0 {
		o.api.metrics.Add(fmt.Sprintf(`swarmblock_bouncer_deferred_total{target=%q}`, o.name), float64(done.Deferred))
	}
	if done.Failed > 0 && done.Added+done.Removed == 0 {
		return done, fmt.Errorf("opnsense %s: all %d change(s) failed, last error: %w", o.name, done.Failed, lastErr)
	}
	return done, nil
}

// change performs one alias change; only an answer with status "done" counts as success.
func (o *OPNsense) change(ctx context.Context, c opnCreds, path, address string) error {
	v, err := o.call(ctx, c, http.MethodPost, path, map[string]string{"address": address})
	if err != nil {
		return err
	}
	if s, _ := v["status"].(string); s != "done" {
		return fmt.Errorf("opnsense %s: %s %s not accepted (status %s)", o.name, path, address, strconv.Quote(s))
	}
	return nil
}
