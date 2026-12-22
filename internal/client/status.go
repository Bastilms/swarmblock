package client

import (
	"context"
	"encoding/json"
	"fmt"
	"strings"

	"git.ar21.de/sebleh/swarmblock/internal/enforce/ipc"
	"git.ar21.de/sebleh/swarmblock/internal/wire"
)

// Status asks the enforcer for its state and renders it as text or as one JSON object. The enforcer admits only
// the configured service user, so this runs as that user.
func Status(ctx context.Context, cfg Config, asJSON bool) (string, error) {
	resp, err := ipc.Call(ctx, cfg.EnforcerSocket, ipc.Request{Kind: ipc.KindStatus}, maxFrame)
	if err != nil {
		return "", fmt.Errorf("cannot reach the enforcer at %s (run as %s and check the enforcer service): %w",
			cfg.EnforcerSocket, cfg.ServiceUser, err)
	}
	if resp.Status == nil {
		return "", fmt.Errorf("the enforcer refused the status request (%s): %s", resp.Outcome, escape(resp.Detail))
	}
	return renderStatus(resp.Status, asJSON)
}

// renderStatus is the text form (alarms first, where an operator looks) or the JSON object with all counters.
func renderStatus(s *ipc.Status, asJSON bool) (string, error) {
	if asJSON {
		b, err := json.Marshal(s)
		if err != nil {
			return "", err
		}
		return string(b) + "\n", nil
	}
	var b strings.Builder
	fmt.Fprintf(&b, "backend: %s\n", escape(s.Backend))
	fmt.Fprintf(&b, "dry run: %s\n", map[bool]string{true: "active", false: "inactive"}[s.DryRun])
	fmt.Fprintf(&b, "dry run sources: %s\n", sourceNames(s.DrySources))
	if alarms := alarmTexts(s); len(alarms) == 0 {
		b.WriteString("alarms: none\n")
	} else {
		b.WriteString("alarms:\n")
		for _, a := range alarms {
			fmt.Fprintf(&b, "  - %s\n", a)
		}
	}
	fmt.Fprintf(&b, "blocklist state: %s\n", s.ListState)
	fmt.Fprintf(&b, "blocklist version: %d\n", s.ListVersion)
	fmt.Fprintf(&b, "local immediate blocks: %d\n", s.LocalEntries)
	fmt.Fprintf(&b, "protected entries: %d\n", s.ProtectedEntries)
	if len(s.Extra) == 0 {
		b.WriteString("additionally protected master addresses: none\n")
	} else {
		b.WriteString("additionally protected master addresses:\n")
		for _, a := range s.Extra {
			fmt.Fprintf(&b, "  - %s\n", escape(a))
		}
	}
	return b.String(), nil
}

// alarmTexts lists the conditions an operator must look at. Each one is also visible in the JSON form.
func alarmTexts(s *ipc.Status) []string {
	var out []string
	if s.ControlExpired {
		out = append(out, "dry-run control information expired (master unreachable)")
	}
	if s.MaxReached {
		out = append(out, "dry run ended by the maximum duration")
	}
	if s.Fallback {
		out = append(out, "fallback: the most recent valid state is enforced")
	}
	if s.ListState == "expired" {
		out = append(out, "blocklist expired")
	}
	if !s.MasterReachable {
		out = append(out, "master unreachable: no valid signed message within the silence limit")
	}
	if s.Counters["sync_errors"] > 0 {
		out = append(out, "enforcer had sync errors")
	}
	return out
}

// sourceNames lists what keeps the dry run active, or "none".
func sourceNames(ss []wire.DrySource) string {
	if len(ss) == 0 {
		return "none"
	}
	names := make([]string, len(ss))
	for i, s := range ss {
		names[i] = escape(string(s))
	}
	return strings.Join(names, ", ")
}

// escape makes control characters of text from the enforcer visible.
func escape(s string) string {
	var b strings.Builder
	for _, r := range s {
		if r < ' ' || r == 0x7f {
			fmt.Fprintf(&b, "\\u{%x}", r)
		} else {
			b.WriteRune(r)
		}
	}
	return b.String()
}
