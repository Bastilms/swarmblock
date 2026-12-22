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
	"strings"
	"sync/atomic"
	"time"
)

// Cloudflare keeps the block set in one account rules list. Only items with the comment "swarmblock" are
// read, written and deleted; foreign items are counted and left alone.
type Cloudflare struct {
	name, accountID, listID, tokenFile string
	api                                *apiClient
	base                               string
	max                                int
	ids                                map[netip.Prefix]string
	foreign                            atomic.Int64
	poll                               time.Duration // interval of bulk operation status checks
	maxPolls                           int
}

// cfComment marks the items this bouncer owns.
const cfComment = "swarmblock"

// cfPageSize and cfBatch are the Cloudflare limits per read page and per write call.
const (
	cfPageSize = 500
	cfBatch    = 500
	cfMaxPages = 1000
)

// NewCloudflare returns the Cloudflare target. The API token is read from tokenFile before every call.
func NewCloudflare(name, accountID, listID, tokenFile string, max int, m *Metrics) (*Cloudflare, error) {
	api, err := newAPIClient(name, "", m)
	if err != nil {
		return nil, err
	}
	return &Cloudflare{name: name, accountID: accountID, listID: listID, tokenFile: tokenFile, api: api,
		base: "https://api.cloudflare.com/client/v4", max: max, poll: time.Second, maxPolls: 120}, nil
}

func (c *Cloudflare) Name() string              { return c.name }
func (c *Cloudflare) Kind() string              { return "cloudflare" }
func (c *Cloudflare) Max() int                  { return c.max }
func (c *Cloudflare) Foreign() int              { return int(c.foreign.Load()) }
func (c *Cloudflare) Accepts(netip.Prefix) bool { return true }

func (c *Cloudflare) itemsURL() string {
	return fmt.Sprintf("%s/accounts/%s/rules/lists/%s/items", c.base, c.accountID, c.listID)
}

// call performs one API request and checks the Cloudflare envelope.
func (c *Cloudflare) call(ctx context.Context, token, method, u string, body any) (map[string]any, error) {
	var payload []byte
	if body != nil {
		var err error
		if payload, err = json.Marshal(body); err != nil {
			return nil, err
		}
	}
	status, raw, err := c.api.do(ctx, func() (*http.Request, error) {
		req, err := http.NewRequest(method, u, bytes.NewReader(payload))
		if err != nil {
			return nil, err
		}
		req.Header.Set("Authorization", "Bearer "+token)
		req.Header.Set("Accept", "application/json")
		if body != nil {
			req.Header.Set("Content-Type", "application/json")
		}
		return req, nil
	})
	if err != nil {
		return nil, fmt.Errorf("cloudflare %s: %w", c.name, err)
	}
	var v map[string]any
	if err := json.Unmarshal(raw, &v); err != nil {
		return nil, fmt.Errorf("cloudflare %s: status %d, body is not JSON", c.name, status)
	}
	if ok, _ := v["success"].(bool); !ok || status/100 != 2 {
		return nil, fmt.Errorf("cloudflare %s: status %d: %s", c.name, status, cfErrors(v))
	}
	return v, nil
}

// cfErrors joins the messages of the error envelope.
func cfErrors(v map[string]any) string {
	list, _ := v["errors"].([]any)
	var msgs []string
	for _, e := range list {
		if m, ok := e.(map[string]any); ok {
			if s, ok := m["message"].(string); ok {
				msgs = append(msgs, s)
			}
		}
	}
	if len(msgs) == 0 {
		return "no error message"
	}
	return strings.Join(msgs, "; ")
}

func (c *Cloudflare) token() (string, error) {
	t, err := readSecret(c.tokenFile)
	if err != nil {
		return "", err
	}
	if t == "" || strings.ContainsAny(t, " \t\r\n") {
		return "", errors.New("API token file must contain exactly one token")
	}
	return t, nil
}

func (c *Cloudflare) List(ctx context.Context) ([]netip.Prefix, error) {
	token, err := c.token()
	if err != nil {
		return nil, err
	}
	ids := make(map[netip.Prefix]string)
	var out []netip.Prefix
	foreign := 0
	cursor := ""
	seen := map[string]bool{}
	for page := 0; ; page++ {
		if page == cfMaxPages {
			return nil, fmt.Errorf("cloudflare %s: more than %d pages", c.name, cfMaxPages)
		}
		u := fmt.Sprintf("%s?per_page=%d", c.itemsURL(), cfPageSize)
		if cursor != "" {
			u += "&cursor=" + url.QueryEscape(cursor)
		}
		v, err := c.call(ctx, token, http.MethodGet, u, nil)
		if err != nil {
			return nil, err
		}
		items, ok := v["result"].([]any)
		if !ok {
			return nil, fmt.Errorf("cloudflare %s: result is not an array", c.name)
		}
		for _, raw := range items {
			it, _ := raw.(map[string]any)
			ip, _ := it["ip"].(string)
			id, _ := it["id"].(string)
			p, ok := parseEntry(ip)
			if !ok || id == "" {
				continue
			}
			if comment, _ := it["comment"].(string); comment != cfComment {
				foreign++
				continue
			}
			ids[p] = id
			out = append(out, p)
		}
		next := ""
		if info, ok := v["result_info"].(map[string]any); ok {
			if cs, ok := info["cursors"].(map[string]any); ok {
				next, _ = cs["after"].(string)
			}
		}
		if next == "" || len(items) == 0 {
			break
		}
		if seen[next] {
			return nil, fmt.Errorf("cloudflare %s: pagination cursor repeated", c.name)
		}
		seen[next] = true
		cursor = next
	}
	c.foreign.Store(int64(foreign))
	c.ids = ids
	return out, nil
}

func (c *Cloudflare) Apply(ctx context.Context, add, remove []netip.Prefix) (Applied, error) {
	token, err := c.token()
	if err != nil {
		return Applied{}, err
	}
	var done Applied
	// Removals first: they make room for the additions.
	var delIDs []map[string]string
	for _, p := range remove {
		if id, ok := c.ids[p]; ok {
			delIDs = append(delIDs, map[string]string{"id": id})
		}
	}
	for start := 0; start < len(delIDs); start += cfBatch {
		chunk := delIDs[start:min(start+cfBatch, len(delIDs))]
		v, err := c.call(ctx, token, http.MethodDelete, c.itemsURL(), map[string]any{"items": chunk})
		if err != nil {
			return done, err
		}
		if err := c.waitOperation(ctx, token, v); err != nil {
			return done, err
		}
		done.Removed += len(chunk)
	}
	for start := 0; start < len(add); start += cfBatch {
		chunk := add[start:min(start+cfBatch, len(add))]
		items := make([]map[string]string, 0, len(chunk))
		for _, p := range chunk {
			items = append(items, map[string]string{"ip": entryText(p), "comment": cfComment})
		}
		v, err := c.call(ctx, token, http.MethodPost, c.itemsURL(), items)
		if err != nil {
			return done, err
		}
		if err := c.waitOperation(ctx, token, v); err != nil {
			return done, err
		}
		done.Added += len(chunk)
	}
	return done, nil
}

// waitOperation polls the bulk operation that a write started until it completed.
func (c *Cloudflare) waitOperation(ctx context.Context, token string, v map[string]any) error {
	res, _ := v["result"].(map[string]any)
	op, _ := res["operation_id"].(string)
	if op == "" {
		return errors.New("cloudflare: operation_id missing")
	}
	u := fmt.Sprintf("%s/accounts/%s/rules/lists/bulk_operations/%s", c.base, c.accountID, url.PathEscape(op))
	for range c.maxPolls {
		v, err := c.call(ctx, token, http.MethodGet, u, nil)
		if err != nil {
			return err
		}
		res, _ := v["result"].(map[string]any)
		status, _ := res["status"].(string)
		switch status {
		case "completed":
			return nil
		case "failed":
			msg, _ := res["error"].(string)
			return fmt.Errorf("cloudflare %s: bulk operation failed: %s", c.name, msg)
		case "pending", "running":
		default:
			return fmt.Errorf("cloudflare %s: unknown bulk operation status %q", c.name, status)
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(c.poll):
		}
	}
	return fmt.Errorf("cloudflare %s: bulk operation did not finish", c.name)
}
