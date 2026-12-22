package ctl

import (
	"context"
	"flag"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
)

func knownServiceList(*flag.FlagSet) runFn {
	return func(ctx context.Context, e *env, _ []string) error {
		raw, err := e.call(ctx, http.MethodGet, "/known-services", nil)
		if err != nil {
			return err
		}
		return e.emit(raw, func(v any) error {
			services := asArr(v)
			err := writeTable(e.out, []string{"NAME", "SCOPE", "ENTRIES", "LAST-SUCCESS", "LAST-ERROR", "PENDING"},
				rowsOf(services, func(s obj) []string {
					pending := "-"
					if p := s.sub("pending"); p != nil {
						pending = fmt.Sprintf("%d entries, +%d -%d, hash %s", p.n("entries"),
							len(p.arr("added")), len(p.arr("removed")), p.str("hash"))
					}
					return []string{s.str("name"), s.str("scope"), s.str("entries"), s.ms("last_success_ms"),
						s.str("last_error"), pending}
				}))
			if err != nil {
				return err
			}
			for _, x := range services {
				s := asObj(x)
				p := s.sub("pending")
				if p == nil {
					continue
				}
				fmt.Fprintf(e.out, "\n%s: IPv4 addresses %s -> %s\n", s.str("name"), p.str("ipv4_before"), p.str("ipv4_after"))
				for _, key := range []string{"added", "removed"} {
					for _, net := range p.arr(key) {
						fmt.Fprintf(e.out, "  %s %s\n", key, strOf(net))
					}
				}
			}
			return nil
		})
	}
}

func knownServiceConfirm(fs *flag.FlagSet) runFn {
	hash := fs.String("hash", "", "fingerprint of the pending state that was reviewed (hash in known-service list --json)")
	return func(ctx context.Context, e *env, pos []string) error {
		if !validKnownName(pos[0]) {
			return usagef("known service name must match [a-z0-9-]{1,48}")
		}
		if err := needFlag("hash", *hash); err != nil {
			return err
		}
		raw, err := e.call(ctx, http.MethodPost, "/known-services/"+seg(pos[0])+"/confirm", map[string]any{"hash": *hash})
		if err != nil {
			return err
		}
		return e.emit(raw, func(any) error {
			e.note("known service '%s' confirmed", pos[0])
			return nil
		})
	}
}

func auditList(fs *flag.FlagSet) runFn {
	limit := fs.Int("limit", 0, "number of entries")
	before := fs.Int64("before-id", 0, "only entries with a smaller ID")
	return func(ctx context.Context, e *env, _ []string) error {
		q := url.Values{}
		if *limit > 0 {
			q.Set("limit", fmt.Sprint(*limit))
		}
		if *before > 0 {
			q.Set("before_id", fmt.Sprint(*before))
		}
		path := "/audit"
		if len(q) > 0 {
			path += "?" + q.Encode()
		}
		raw, err := e.call(ctx, http.MethodGet, path, nil)
		if err != nil {
			return err
		}
		return e.emit(raw, func(v any) error {
			page := asObj(v)
			err := writeTable(e.out, []string{"ID", "TIME", "ACTOR", "ACTION", "TARGET"},
				rowsOf(page.arr("events"), func(x obj) []string {
					return []string{x.str("id"), x.ms("at_ms"), x.str("actor"), x.str("action"), x.str("target")}
				}))
			if err != nil {
				return err
			}
			if page["next_before_id"] != nil {
				e.note("more results: --before-id %s", page.str("next_before_id"))
			}
			return nil
		})
	}
}

func apiTokenList(*flag.FlagSet) runFn {
	return func(ctx context.Context, e *env, _ []string) error {
		raw, err := e.call(ctx, http.MethodGet, "/api-tokens", nil)
		if err != nil {
			return err
		}
		return e.emit(raw, func(v any) error {
			return writeTable(e.out, []string{"TOKEN-ID", "NAME", "ROLE", "SCOPE", "EXPIRES", "LAST-USED", "REVOKED"},
				rowsOf(v, func(t obj) []string {
					return []string{t.str("token_id"), t.str("name"), t.str("role"), t.str("scope"),
						t.ms("expires_at_ms"), t.ms("last_used_at_ms"), t.ms("revoked_at_ms")}
				}))
		})
	}
}

func apiTokenCreate(fs *flag.FlagSet) runFn {
	name := fs.String("name", "", "name (audit actor)")
	role := fs.String("role", "", "viewer, operator or admin")
	scope := fs.String("scope", "", "master or zone:<id>")
	ttl := fs.String("ttl", "", "validity, e.g. 7d")
	return func(ctx context.Context, e *env, _ []string) error {
		for _, f := range []struct{ name, value string }{{"name", *name}, {"role", *role}, {"scope", *scope}} {
			if err := needFlag(f.name, f.value); err != nil {
				return err
			}
		}
		if err := oneOf("role", *role, "viewer", "operator", "admin"); err != nil {
			return err
		}
		d, err := durationFlag("ttl", *ttl, true)
		if err != nil {
			return err
		}
		raw, err := e.call(ctx, http.MethodPost, "/api-tokens", map[string]any{
			"name": *name, "role": *role, "scope": *scope, "ttl_secs": int64(d.Seconds()),
		})
		if err != nil {
			return err
		}
		return e.emit(raw, func(v any) error {
			e.note("the token is shown only once")
			_, err := fmt.Fprintln(e.out, asObj(v).str("token"))
			return err
		})
	}
}

func apiTokenRevoke(*flag.FlagSet) runFn {
	return func(ctx context.Context, e *env, pos []string) error {
		if _, err := e.call(ctx, http.MethodDelete, "/api-tokens/"+seg(pos[0]), nil); err != nil {
			return err
		}
		e.note("token revoked")
		return nil
	}
}

func userList(*flag.FlagSet) runFn {
	return func(ctx context.Context, e *env, _ []string) error {
		raw, err := e.call(ctx, http.MethodGet, "/users", nil)
		if err != nil {
			return err
		}
		return e.emit(raw, func(v any) error {
			return writeTable(e.out, []string{"NAME", "ROLE", "SCOPE", "LAST-LOGIN", "STATUS"},
				rowsOf(v, func(u obj) []string {
					status := "active"
					if u["disabled"] == true {
						status = "disabled"
					}
					return []string{u.str("name"), u.str("role"), u.str("scope"), u.ms("last_login_ms"), status}
				}))
		})
	}
}

func userCreate(fs *flag.FlagSet) runFn {
	name := fs.String("name", "", "user name, [a-z0-9._-]{1,64}")
	role := fs.String("role", "", "viewer, operator or admin")
	scope := fs.String("scope", "", "master or zone:<id>")
	passwordFile := fs.String("password-file", "", "file with the password (one line, at least 12 characters); - reads stdin")
	return func(ctx context.Context, e *env, _ []string) error {
		if !validUserName(*name) {
			return usagef("user name must match [a-z0-9._-]{1,64} (and not be '.' or '..')")
		}
		for _, f := range []struct{ name, value string }{{"role", *role}, {"scope", *scope}, {"password-file", *passwordFile}} {
			if err := needFlag(f.name, f.value); err != nil {
				return err
			}
		}
		if err := oneOf("role", *role, "viewer", "operator", "admin"); err != nil {
			return err
		}
		password, err := e.readSecret(*passwordFile)
		if err != nil {
			return err
		}
		raw, err := e.call(ctx, http.MethodPost, "/users", map[string]any{
			"name": *name, "password": password, "role": *role, "scope": *scope,
		})
		if err != nil {
			return err
		}
		return e.emitTOTP(raw)
	}
}

// emitTOTP prints the TOTP secret of a new or reset user; it is shown only once.
func (e *env) emitTOTP(raw []byte) error {
	return e.emit(raw, func(v any) error {
		o := asObj(v)
		e.note("the totp secret is shown only once; add it to an authenticator app now")
		_, err := fmt.Fprintf(e.out, "otpauth_uri: %s\ntotp_secret: %s\n", o.str("totp_uri"), o.str("totp_secret"))
		return err
	})
}

func userDelete(*flag.FlagSet) runFn {
	return func(ctx context.Context, e *env, pos []string) error {
		if !validUserName(pos[0]) {
			return usagef("user name must match [a-z0-9._-]{1,64} (and not be '.' or '..')")
		}
		if _, err := e.call(ctx, http.MethodDelete, "/users/"+seg(pos[0]), nil); err != nil {
			return err
		}
		e.note("user '%s' deleted", pos[0])
		return nil
	}
}

// userSetDisabled returns the behaviour of user disable and user enable.
func userSetDisabled(disabled bool) runFn {
	return func(ctx context.Context, e *env, pos []string) error {
		if !validUserName(pos[0]) {
			return usagef("user name must match [a-z0-9._-]{1,64} (and not be '.' or '..')")
		}
		if _, err := e.call(ctx, http.MethodPut, "/users/"+seg(pos[0])+"/disabled", map[string]any{"disabled": disabled}); err != nil {
			return err
		}
		state := "enabled"
		if disabled {
			state = "disabled"
		}
		e.note("user '%s' %s", pos[0], state)
		return nil
	}
}

func userTOTPReset(*flag.FlagSet) runFn {
	return func(ctx context.Context, e *env, pos []string) error {
		if !validUserName(pos[0]) {
			return usagef("user name must match [a-z0-9._-]{1,64} (and not be '.' or '..')")
		}
		raw, err := e.call(ctx, http.MethodPost, "/users/"+seg(pos[0])+"/totp-reset", map[string]any{})
		if err != nil {
			return err
		}
		return e.emitTOTP(raw)
	}
}

// writeKeyValues prints fields of one object as "key: value" lines.
func writeKeyValues(w io.Writer, o obj, keys ...string) error {
	var b strings.Builder
	for _, k := range keys {
		fmt.Fprintf(&b, "%s: %s\n", k, o.str(k))
	}
	_, err := io.WriteString(w, b.String())
	return err
}
