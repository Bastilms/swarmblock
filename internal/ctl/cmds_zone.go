package ctl

import (
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"maps"
	"net/http"
	"net/url"
	"slices"
	"strings"
)

func zoneList(*flag.FlagSet) runFn {
	return func(ctx context.Context, e *env, _ []string) error {
		raw, err := e.call(ctx, http.MethodGet, "/zones", nil)
		if err != nil {
			return err
		}
		return e.emit(raw, func(v any) error {
			return writeTable(e.out, []string{"ZONE", "DRY-RUN", "DRY-RUN-UNTIL", "VERSION"},
				rowsOf(v, func(z obj) []string {
					return []string{z.str("zone_id"), z.str("dry_run"), z.ms("dry_run_until_ms"), z.str("version")}
				}))
		})
	}
}

func zoneCreate(fs *flag.FlagSet) runFn {
	policy := fs.String("policy", "", "policy file (JSON); otherwise the default policy")
	return func(ctx context.Context, e *env, pos []string) error {
		body := map[string]any{"zone_id": pos[0], "policy": nil}
		if *policy != "" {
			p, err := readJSONFile(*policy)
			if err != nil {
				return err
			}
			body["policy"] = p
		}
		raw, err := e.call(ctx, http.MethodPost, "/zones", body)
		if err != nil {
			return err
		}
		return e.emit(raw, func(v any) error {
			_, err := fmt.Fprintf(e.out, "zone '%s' created\n", asObj(v).str("zone_id"))
			return err
		})
	}
}

func zonePolicyGet(*flag.FlagSet) runFn {
	return func(ctx context.Context, e *env, pos []string) error {
		raw, err := e.call(ctx, http.MethodGet, "/zones/"+seg(pos[0])+"/policy", nil)
		if err != nil {
			return err
		}
		return writeIndented(e.out, raw)
	}
}

func zonePolicySet(*flag.FlagSet) runFn {
	return func(ctx context.Context, e *env, pos []string) error {
		p, err := readJSONFile(pos[1])
		if err != nil {
			return err
		}
		if _, err := e.call(ctx, http.MethodPut, "/zones/"+seg(pos[0])+"/policy", p); err != nil {
			return err
		}
		e.note("policy of zone '%s' set", pos[0])
		return nil
	}
}

func zoneDryRun(fs *flag.FlagSet) runFn {
	until := fs.String("until", "", "expiry from now when switching on, e.g. 24h")
	return func(ctx context.Context, e *env, pos []string) error {
		body, err := dryRunBody(pos[1], *until)
		if err != nil {
			return err
		}
		if _, err := e.call(ctx, http.MethodPut, "/zones/"+seg(pos[0])+"/dry-run", body); err != nil {
			return err
		}
		e.note("dry-run of zone '%s' set to %s", pos[0], pos[1])
		return nil
	}
}

func masterDryRun(fs *flag.FlagSet) runFn {
	until := fs.String("until", "", "expiry from now when switching on, e.g. 24h")
	return func(ctx context.Context, e *env, pos []string) error {
		body, err := dryRunBody(pos[0], *until)
		if err != nil {
			return err
		}
		if _, err := e.call(ctx, http.MethodPut, "/master/dry-run", body); err != nil {
			return err
		}
		e.note("master dry-run set to %s", pos[0])
		return nil
	}
}

func clientList(fs *flag.FlagSet) runFn {
	zone := fs.String("zone", "", "zone ID")
	return func(ctx context.Context, e *env, _ []string) error {
		if err := needFlag("zone", *zone); err != nil {
			return err
		}
		raw, err := e.call(ctx, http.MethodGet, "/zones/"+seg(*zone)+"/clients", nil)
		if err != nil {
			return err
		}
		return e.emit(raw, func(v any) error {
			return writeTable(e.out, []string{"ID", "KIND", "STATUS", "TRUST", "DRY-RUN", "LAST-SEEN", "ADDR", "ALARM", "COVERING"},
				rowsOf(v, func(c obj) []string {
					return []string{c.str("client_id"), c.str("kind"), c.str("status"), c.f("trust", 2),
						c.str("dry_run"), c.ms("last_seen_ms"), c.str("last_addr"), alarmText(c), c.str("covering_blocks")}
				}))
		})
	}
}

func clientShow(fs *flag.FlagSet) runFn {
	zone := fs.String("zone", "", "zone ID")
	return func(ctx context.Context, e *env, pos []string) error {
		if err := needFlag("zone", *zone); err != nil {
			return err
		}
		// The API has no single-client endpoint: the list carries the report.
		raw, err := e.call(ctx, http.MethodGet, "/zones/"+seg(*zone)+"/clients", nil)
		if err != nil {
			return err
		}
		v, err := decodeAnswer(raw)
		if err != nil {
			return err
		}
		for _, x := range asArr(v) {
			c := asObj(x)
			if c.str("client_id") != pos[0] {
				continue
			}
			if e.g.JSON {
				b, err := json.Marshal(c)
				if err != nil {
					return err
				}
				return writeIndented(e.out, b)
			}
			return writeClientShow(e.out, c)
		}
		return fmt.Errorf("client '%s' not found in zone '%s'", pos[0], *zone)
	}
}

// alarmText is the state of the address alarm of a client.
func alarmText(c obj) string {
	if c["address_alarm_open"] == true {
		return "open"
	}
	return "closed"
}

// writeClientShow prints one client with the latest enforcer report.
func writeClientShow(w io.Writer, c obj) error {
	var b strings.Builder
	fmt.Fprintf(&b, "client:      %s\n", c.str("client_id"))
	fmt.Fprintf(&b, "kind:        %s   status: %s   trust: %s\n", c.str("kind"), c.str("status"), c.f("trust", 2))
	fmt.Fprintf(&b, "dry-run:     %s   last-seen: %s   addr: %s\n", c.str("dry_run"), c.ms("last_seen_ms"), c.str("last_addr"))
	fmt.Fprintf(&b, "address:     confirmed %s   alarm %s   covering blocks %s\n",
		c.str("confirmed_address"), alarmText(c), c.str("covering_blocks"))
	if c["enforcer_report"] == nil {
		b.WriteString("enforcer:    no report (none received yet, or role operator required)\n")
		if c["enforcer_unreachable"] == true {
			b.WriteString("enforcer:    unreachable at the last heartbeat\n")
		}
	} else {
		writeReport(&b, c)
	}
	_, err := io.WriteString(w, b.String())
	return err
}

func writeReport(b *strings.Builder, c obj) {
	r := c.sub("enforcer_report")
	fmt.Fprintf(b, "enforcer:    unreachable at last heartbeat: %t\n", c["enforcer_unreachable"] == true)
	fmt.Fprintf(b, "report:      sent %s   received %s\n", r.ms("time_ms"), r.ms("received_at_ms"))
	fmt.Fprintf(b, "state:       backend %s   dry-run %s   list-version %s   fallback %t   list-expired %t\n",
		r.str("backend"), r.str("dry_run"), r.str("list_version"), r["fallback"] == true, r["list_expired"] == true)
	if counters := r.sub("counters"); len(counters) > 0 {
		b.WriteString("counters:\n")
		for _, k := range slices.Sorted(maps.Keys(counters)) {
			fmt.Fprintf(b, "  %-28s %s\n", safe(k), counters.str(k))
		}
	}
	cases := r.arr("cases")
	fmt.Fprintf(b, "cases (%d, oldest first):\n", len(cases))
	if len(cases) > 0 {
		var t strings.Builder
		_ = writeTable(&t, []string{"KIND", "TARGET", "DECISION", "TIME"}, rowsOf(cases, func(x obj) []string {
			return []string{x.str("kind"), x.str("target"), x.str("decision_id"), x.ms("time_ms")}
		}))
		b.WriteString(t.String())
	}
}

func clientApprove(fs *flag.FlagSet) runFn {
	zone := fs.String("zone", "", "zone ID")
	trust := fs.String("trust", "", "starting trust (admin only): greater than 0, at most the zone's max_trust")
	expect := fs.String("expect-address", "", "the address of the client as reviewed; a different one is refused (409)")
	return func(ctx context.Context, e *env, pos []string) error {
		if err := needFlag("zone", *zone); err != nil {
			return err
		}
		body := map[string]any{}
		if flagGiven(fs, "trust") {
			t, err := parseStartTrust(*trust)
			if err != nil {
				return err
			}
			body["trust"] = t
		}
		if flagGiven(fs, "expect-address") {
			a, err := parseClientAddress(*expect)
			if err != nil {
				return err
			}
			body["expected_address"] = a
		}
		raw, err := e.call(ctx, http.MethodPost, "/zones/"+seg(*zone)+"/clients/"+seg(pos[0])+"/approve", body)
		if err != nil {
			return err
		}
		return e.emit(raw, func(v any) error {
			a := asObj(v)
			e.note("client '%s' approved (blocks: cut %s, lifted %s, kept %s, failed %s)",
				pos[0], a.str("cut"), a.str("lifted"), a.str("kept"), a.str("failed"))
			return nil
		})
	}
}

func clientProtectAddress(fs *flag.FlagSet) runFn {
	zone := fs.String("zone", "", "zone ID")
	address := fs.String("address", "", "the current address of the client, as reviewed")
	return func(ctx context.Context, e *env, pos []string) error {
		if err := needFlag("zone", *zone); err != nil {
			return err
		}
		if err := needFlag("address", *address); err != nil {
			return err
		}
		a, err := parseClientAddress(*address)
		if err != nil {
			return err
		}
		raw, err := e.call(ctx, http.MethodPost, "/zones/"+seg(*zone)+"/clients/"+seg(pos[0])+"/protect-address",
			map[string]any{"address": a})
		if err != nil {
			return err
		}
		return e.emit(raw, func(v any) error {
			r := asObj(v)
			e.note("client '%s': address %s confirmed (cut %s, lifted %s, kept %s, failed %s)",
				pos[0], a, r.str("cut"), r.str("lifted"), r.str("kept"), r.str("failed"))
			return nil
		})
	}
}

// clientAction returns a command that posts to one client of a zone and reports done.
func clientAction(method, suffix, done string) func(fs *flag.FlagSet) runFn {
	return func(fs *flag.FlagSet) runFn {
		zone := fs.String("zone", "", "zone ID")
		return func(ctx context.Context, e *env, pos []string) error {
			if err := needFlag("zone", *zone); err != nil {
				return err
			}
			path := "/zones/" + seg(*zone) + "/clients/" + seg(pos[0]) + suffix
			var body any
			if method != http.MethodDelete {
				body = map[string]any{}
			}
			if _, err := e.call(ctx, method, path, body); err != nil {
				return err
			}
			e.note("client '%s' %s", pos[0], done)
			return nil
		}
	}
}

func clientDryRun(fs *flag.FlagSet) runFn {
	zone := fs.String("zone", "", "zone ID")
	until := fs.String("until", "", "expiry from now when switching on, e.g. 2h")
	return func(ctx context.Context, e *env, pos []string) error {
		if err := needFlag("zone", *zone); err != nil {
			return err
		}
		body, err := dryRunBody(pos[1], *until)
		if err != nil {
			return err
		}
		if _, err := e.call(ctx, http.MethodPut, "/zones/"+seg(*zone)+"/clients/"+seg(pos[0])+"/dry-run", body); err != nil {
			return err
		}
		e.note("dry-run of client '%s' set to %s", pos[0], pos[1])
		return nil
	}
}

func tokenCreate(fs *flag.FlagSet) runFn {
	zone := fs.String("zone", "", "zone ID")
	kind := fs.String("kind", "", "client or bouncer")
	ttl := fs.String("ttl", "", "validity, e.g. 15m")
	return func(ctx context.Context, e *env, _ []string) error {
		if err := needFlag("zone", *zone); err != nil {
			return err
		}
		if err := needFlag("kind", *kind); err != nil {
			return err
		}
		if err := oneOf("kind", *kind, "client", "bouncer"); err != nil {
			return err
		}
		d, err := durationFlag("ttl", *ttl, true)
		if err != nil {
			return err
		}
		raw, err := e.call(ctx, http.MethodPost, "/zones/"+seg(*zone)+"/enrollment-tokens",
			map[string]any{"kind": *kind, "ttl_secs": int64(d.Seconds())})
		if err != nil {
			return err
		}
		return e.emit(raw, func(v any) error {
			e.note("token is valid once; transfer it to the host out-of-band")
			_, err := fmt.Fprintln(e.out, asObj(v).str("token"))
			return err
		})
	}
}

func decisionList(fs *flag.FlagSet) runFn {
	zone := fs.String("zone", "", "zone ID")
	action := fs.String("action", "", "filter: block, allow, observe")
	source := fs.String("source", "", "filter: local, peer, community, manual")
	target := fs.String("target", "", "filter: address or CIDR")
	limit := fs.Int("limit", 0, "page size (1 to 500)")
	after := fs.Uint64("after-version", 0, "cursor: version of the last decision of the previous page")
	return func(ctx context.Context, e *env, _ []string) error {
		if err := needFlag("zone", *zone); err != nil {
			return err
		}
		q := url.Values{}
		for k, v := range map[string]string{"action": *action, "source": *source, "target": *target} {
			if v != "" {
				q.Set(k, v)
			}
		}
		if *limit > 0 {
			q.Set("limit", fmt.Sprint(*limit))
		}
		if *after > 0 {
			q.Set("after_version", fmt.Sprint(*after))
		}
		path := "/zones/" + seg(*zone) + "/decisions"
		if len(q) > 0 {
			path += "?" + q.Encode()
		}
		raw, err := e.call(ctx, http.MethodGet, path, nil)
		if err != nil {
			return err
		}
		return e.emit(raw, func(v any) error {
			page := asObj(v)
			if err := writeDecisions(e.out, page.arr("decisions")); err != nil {
				return err
			}
			if page["next_after_version"] != nil {
				e.note("more results: --after-version %s", page.str("next_after_version"))
			}
			return nil
		})
	}
}

func writeDecisions(w io.Writer, decisions []any) error {
	return writeTable(w, []string{"ID", "TARGET", "ACTION", "SOURCE", "ORIGIN", "SCORE", "EXPIRES"},
		rowsOf(decisions, func(d obj) []string {
			return []string{d.str("decision_id"), d.str("target"), d.str("action"), d.str("source"),
				d.str("origin"), d.f("score", 1), d.ms("expires_at_ms")}
		}))
}

func decisionBlock(fs *flag.FlagSet) runFn {
	zone := fs.String("zone", "", "zone ID")
	ttl := fs.String("ttl", "", "validity, e.g. 1h")
	reason := fs.String("reason", "", "reason (mandatory for broad blocks)")
	return func(ctx context.Context, e *env, pos []string) error {
		if err := needFlag("zone", *zone); err != nil {
			return err
		}
		d, err := durationFlag("ttl", *ttl, true)
		if err != nil {
			return err
		}
		raw, err := e.call(ctx, http.MethodPost, "/zones/"+seg(*zone)+"/decisions/block",
			map[string]any{"target": pos[0], "ttl_secs": int64(d.Seconds()), "reason": *reason})
		if err != nil {
			return err
		}
		return e.emit(raw, func(v any) error {
			return writeTable(e.out, []string{"BLOCKED"}, valueRows(asObj(v).arr("blocked")))
		})
	}
}

func decisionAllow(fs *flag.FlagSet) runFn {
	zone := fs.String("zone", "", "zone ID")
	ttl := fs.String("ttl", "", "validity, e.g. 1h")
	reason := fs.String("reason", "", "reason")
	return func(ctx context.Context, e *env, pos []string) error {
		if err := needFlag("zone", *zone); err != nil {
			return err
		}
		d, err := durationFlag("ttl", *ttl, true)
		if err != nil {
			return err
		}
		if _, err := e.call(ctx, http.MethodPost, "/zones/"+seg(*zone)+"/decisions/allow",
			map[string]any{"target": pos[0], "ttl_secs": int64(d.Seconds()), "reason": *reason}); err != nil {
			return err
		}
		e.note("allow set for '%s'", pos[0])
		return nil
	}
}

func decisionRemove(fs *flag.FlagSet) runFn {
	zone := fs.String("zone", "", "zone ID")
	return func(ctx context.Context, e *env, pos []string) error {
		if err := needFlag("zone", *zone); err != nil {
			return err
		}
		if _, err := e.call(ctx, http.MethodDelete, "/zones/"+seg(*zone)+"/decisions/"+seg(pos[0]), nil); err != nil {
			return err
		}
		e.note("decision removed")
		return nil
	}
}

// allowlistPath is the path of the list of a zone, or the global one without a zone.
func allowlistPath(zone string) string {
	if zone == "" {
		return "/allowlist/global"
	}
	return "/zones/" + seg(zone) + "/allowlist"
}

func allowlistGet(fs *flag.FlagSet) runFn {
	zone := fs.String("zone", "", "zone ID (without it: the global list)")
	return func(ctx context.Context, e *env, _ []string) error {
		raw, err := e.call(ctx, http.MethodGet, allowlistPath(*zone), nil)
		if err != nil {
			return err
		}
		return e.emit(raw, func(v any) error {
			for _, x := range asObj(v).arr("entries") {
				if _, err := fmt.Fprintln(e.out, strOf(x)); err != nil {
					return err
				}
			}
			return nil
		})
	}
}

func allowlistSet(fs *flag.FlagSet) runFn {
	zone := fs.String("zone", "", "zone ID (without it: the global list)")
	reason := fs.String("reason", "", "reason, kept in the audit log")
	return func(ctx context.Context, e *env, pos []string) error {
		entries, err := e.readEntries(pos[0])
		if err != nil {
			return err
		}
		body := map[string]any{"entries": entries}
		if *reason != "" {
			body["reason"] = *reason
		}
		raw, err := e.call(ctx, http.MethodPut, allowlistPath(*zone), body)
		if err != nil {
			return err
		}
		scope := "global"
		if *zone != "" {
			scope = "zone " + *zone
		}
		return e.emit(raw, func(v any) error {
			e.note("allowlist of %s set: %d entries", scope, len(entries))
			if a := asObj(v).sub("adjust"); a != nil {
				e.note("blocks adjusted: cut %s, lifted %s, kept %s, failed %s",
					a.str("cut"), a.str("lifted"), a.str("kept"), a.str("failed"))
			}
			return nil
		})
	}
}

func zoneStats(fs *flag.FlagSet) runFn {
	zone := fs.String("zone", "", "zone ID")
	return func(ctx context.Context, e *env, _ []string) error {
		if err := needFlag("zone", *zone); err != nil {
			return err
		}
		raw, err := e.call(ctx, http.MethodGet, "/zones/"+seg(*zone)+"/stats", nil)
		if err != nil {
			return err
		}
		return e.emit(raw, func(v any) error { return writeStats(e.out, asObj(v)) })
	}
}

func writeStats(w io.Writer, s obj) error {
	var b strings.Builder
	fmt.Fprintf(&b, "zone: %s\n", s.str("zone_id"))
	c, d := s.sub("clients"), s.sub("decisions")
	fmt.Fprintf(&b, "clients: %s active, %s pending, %s suspended\n", c.str("active"), c.str("pending"), c.str("suspended"))
	fmt.Fprintf(&b, "decisions: %s active (%s block, %s allow, %s admin-wide)\n",
		d.str("total"), d.str("block"), d.str("allow"), d.str("admin_wide"))
	if top := s.arr("top_targets"); len(top) > 0 {
		b.WriteString("\ntop targets:\n")
		_ = writeTable(&b, []string{"TARGET", "SCORE", "EXPIRES", "SCENARIOS"}, rowsOf(top, func(t obj) []string {
			sc := make([]string, 0, len(t.arr("scenarios")))
			for _, x := range t.arr("scenarios") {
				sc = append(sc, strOf(x))
			}
			return []string{t.str("target"), t.f("score", 1), t.ms("expires_at_ms"), strings.Join(sc, ",")}
		}))
	}
	fmt.Fprintf(&b, "\nsignals since %s (in-memory, max 24h): %s\n", s.ms("since_ms"), s.str("signals_total"))
	_ = writeTable(&b, []string{"CLIENT", "SCENARIO", "COUNT"}, rowsOf(s.arr("signals"), func(x obj) []string {
		return []string{x.str("client_id"), x.str("scenario"), x.str("count")}
	}))
	_, err := io.WriteString(w, b.String())
	return err
}
