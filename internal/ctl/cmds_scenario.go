package ctl

import (
	"context"
	"flag"
	"fmt"
	"net/http"
	"strings"

	"git.ar21.de/sebleh/swarmblock/internal/wire"
)

// scenarioSet sends a TOML scenario source. The master parses it, signs it and sends it to every client.
func scenarioSet(*flag.FlagSet) runFn {
	return func(ctx context.Context, e *env, pos []string) error {
		src, err := e.readText(pos[0], wire.MaxPackageBytes)
		if err != nil {
			return err
		}
		raw, err := e.call(ctx, http.MethodPut, "/scenarios", map[string]any{"source": src})
		if err != nil {
			return err
		}
		return e.emit(raw, func(v any) error {
			p := asObj(v)
			e.note("scenario package version %s set: %d scenarios", p.str("version"), len(p.arr("scenarios")))
			return nil
		})
	}
}

// scenarioShow prints the scenario package in force.
func scenarioShow(*flag.FlagSet) runFn {
	return func(ctx context.Context, e *env, _ []string) error {
		raw, err := e.call(ctx, http.MethodGet, "/scenarios", nil)
		if err != nil {
			return err
		}
		return e.emit(raw, func(v any) error {
			p := asObj(v)
			names := make([]string, 0, len(p.arr("scenarios")))
			for _, n := range p.arr("scenarios") {
				names = append(names, fmt.Sprint(n))
			}
			_, err := fmt.Fprintf(e.out, "version: %s\nissued: %s\nscenarios: %s\n", p.str("version"),
				p.ms("issued_at_ms"), strings.Join(names, ", "))
			return err
		})
	}
}
