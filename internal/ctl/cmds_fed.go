package ctl

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"math"
	"net/http"
	"net/url"
	"slices"
	"strconv"
	"strings"

	"git.ar21.de/sebleh/swarmblock/internal/fsutil"
)

// maxOfferBytes bounds a peer offer file.
const maxOfferBytes = 64 << 10

// peerOptions registers the settings of a peer (import and change) and returns a function that builds
// the body from the options that were given. Unset options are left out of the body.
func peerOptions(fs *flag.FlagSet) func() (map[string]any, error) {
	role := fs.String("role", "", "peer, upstream_community or downstream_submaster")
	trustLevel := fs.String("trust-level", "", "untrusted, observer, trusted or core")
	trustScore := fs.String("trust-score", "", "trust value")
	sendEnabled := fs.String("send-enabled", "", "sending to the peer: true or false")
	receiveMode := fs.String("receive-mode", "", "apply, observe or none")
	operatorID := fs.String("operator-id", "", "operator ID (an empty value clears it on update)")
	canary := fs.String("canary", "", "voluntary canary subset, downstream_submaster only: true or false")
	acceptPolicy := fs.String("accept-policy", "", "acceptance policy (JSON file)")
	forwardPolicy := fs.String("forward-policy", "", "forwarding policy (JSON file)")
	rateLimits := fs.String("rate-limits", "", "rate limits (JSON file)")
	return func() (map[string]any, error) {
		set := map[string]bool{}
		fs.Visit(func(f *flag.Flag) { set[f.Name] = true })
		body := map[string]any{}
		if set["role"] {
			if err := choice("role", *role, "peer", "upstream_community", "downstream_submaster"); err != nil {
				return nil, err
			}
			body["role"] = *role
		}
		if set["trust-level"] {
			if err := choice("trust-level", *trustLevel, "untrusted", "observer", "trusted", "core"); err != nil {
				return nil, err
			}
			body["trust_level"] = *trustLevel
		}
		if set["receive-mode"] {
			if err := choice("receive-mode", *receiveMode, "apply", "observe", "none"); err != nil {
				return nil, err
			}
			body["receive_mode"] = *receiveMode
		}
		if set["trust-score"] {
			v, err := strconv.ParseFloat(*trustScore, 64)
			if err != nil || math.IsNaN(v) || math.IsInf(v, 0) {
				return nil, usagef("--trust-score must be a number")
			}
			body["trust_score"] = v
		}
		for _, b := range []struct {
			name, value, key string
		}{{"send-enabled", *sendEnabled, "send_enabled"}, {"canary", *canary, "canary"}} {
			if !set[b.name] {
				continue
			}
			v, err := strconv.ParseBool(b.value)
			if err != nil {
				return nil, usagef("--%s must be true or false", b.name)
			}
			body[b.key] = v
		}
		if set["operator-id"] {
			body["operator_id"] = *operatorID
		}
		for _, p := range []struct {
			name, value, key string
		}{{"accept-policy", *acceptPolicy, "accept_policy"}, {"forward-policy", *forwardPolicy, "forward_policy"},
			{"rate-limits", *rateLimits, "rate_limits"}} {
			if !set[p.name] {
				continue
			}
			raw, err := readJSONFile(p.value)
			if err != nil {
				return nil, err
			}
			body[p.key] = raw
		}
		return body, nil
	}
}

// choice checks that a required option has one of the allowed values.
func choice(name, value string, allowed ...string) error {
	if slices.Contains(allowed, value) {
		return nil
	}
	return usagef("--%s must be one of %s", name, strings.Join(allowed, ", "))
}

func peerList(*flag.FlagSet) runFn {
	return func(ctx context.Context, e *env, _ []string) error {
		raw, err := e.call(ctx, http.MethodGet, "/peers", nil)
		if err != nil {
			return err
		}
		return e.emit(raw, func(v any) error {
			return writeTable(e.out, []string{"PEER", "ROLE", "TRUST", "SEND", "RECEIVE", "CANARY", "ENABLED", "CONNECTED", "ENDPOINT"},
				rowsOf(v, func(p obj) []string {
					return []string{p.str("peer_id"), p.str("role"), p.str("trust_level"), p.str("send_enabled"),
						p.str("receive_mode"), p.str("canary"), p.str("enabled"), p.str("connected"), p.str("endpoint")}
				}))
		})
	}
}

// peerAdd previews the offer, has the operator compare both fingerprints and imports the peer. A new peer is never
// imported on a bare --yes: the fingerprints must be confirmed by a typed "yes", or be stated with --fingerprint.
func peerAdd(fs *flag.FlagSet) runFn {
	opts := peerOptions(fs)
	disabled := fs.Bool("disabled", false, "do not activate the peer")
	expect := fs.String("fingerprint", "", "expected values for scripts: <ca-fingerprint>:<key-id>, as the preview shows them")
	return func(ctx context.Context, e *env, pos []string) error {
		body, err := opts()
		if err != nil {
			return err
		}
		text, err := e.readText(pos[0], maxOfferBytes)
		if err != nil {
			return err
		}
		offer := json.RawMessage(strings.TrimSpace(text))
		if !json.Valid(offer) || offer[0] != '{' {
			return errors.New("the offer must be the signed JSON object the other master exported")
		}
		pv, err := e.preview(ctx, offer)
		if err != nil {
			return err
		}
		prints := pv.str("ca_fingerprint") + ":" + pv.str("key_id")
		if *expect != "" {
			if *expect != prints {
				return fmt.Errorf("the offer does not match --fingerprint (preview: %s)", prints)
			}
		} else {
			fmt.Fprintf(e.errw, "master %s, operator %s, endpoint %s, tls name %s\n", pv.str("master_id"),
				pv.str("operator_id"), pv.str("endpoint"), pv.str("tls_server_name"))
			fmt.Fprintf(e.errw, "ca fingerprint: %s\nmaster key id:  %s\n", pv.str("ca_fingerprint"), pv.str("key_id"))
			fmt.Fprint(e.errw, "Compare both fingerprints with the operator of that master over a second channel. Type yes to import: ")
			line, err := e.readLine(maxAnswerBytes)
			if err != nil || strings.TrimSpace(line) != "yes" {
				return errors.New("not confirmed: type yes after comparing the fingerprints, or pass --fingerprint")
			}
		}
		body["offer"] = offer
		body["confirm"] = map[string]string{"ca_fingerprint": pv.str("ca_fingerprint"), "key_id": pv.str("key_id")}
		if *disabled {
			body["enabled"] = false
		}
		raw, err := e.call(ctx, http.MethodPost, "/peers", body)
		if err != nil {
			return err
		}
		return e.emit(raw, func(v any) error {
			p := asObj(v)
			fmt.Fprintf(e.out, "peer '%s' imported\n", p.str("peer_id"))
			writeFingerprints(e.out, p)
			return nil
		})
	}
}

// preview asks the master to verify an offer and returns what the operator compares.
func (e *env) preview(ctx context.Context, offer json.RawMessage) (obj, error) {
	raw, err := e.call(ctx, http.MethodPost, "/peers/preview", map[string]any{"offer": offer})
	if err != nil {
		return nil, err
	}
	var pv obj
	if err := json.Unmarshal(raw, &pv); err != nil {
		return nil, fmt.Errorf("preview: %w", err)
	}
	return pv, nil
}

// peerExport writes this master's signed offer to stdout and its fingerprints to stderr, for the operator of the
// other master to compare.
func peerExport(*flag.FlagSet) runFn {
	return func(ctx context.Context, e *env, _ []string) error {
		raw, err := e.call(ctx, http.MethodGet, "/master/peer-offer", nil)
		if err != nil {
			return err
		}
		var buf bytes.Buffer
		if err := json.Compact(&buf, raw); err != nil {
			return fmt.Errorf("offer: %w", err)
		}
		pv, err := e.preview(ctx, buf.Bytes())
		if err != nil {
			return err
		}
		fmt.Fprintf(e.out, "%s\n", buf.String())
		e.note("ca fingerprint: %s\nmaster key id:  %s", pv.str("ca_fingerprint"), pv.str("key_id"))
		return nil
	}
}

func peerShow(*flag.FlagSet) runFn {
	return func(ctx context.Context, e *env, pos []string) error {
		raw, err := e.call(ctx, http.MethodGet, "/peers/"+seg(pos[0]), nil)
		if err != nil {
			return err
		}
		return e.emit(raw, func(v any) error { return writePeer(e.out, asObj(v)) })
	}
}

func peerUpdate(fs *flag.FlagSet) runFn {
	endpoint := fs.String("endpoint", "", "new endpoint host:port")
	tlsName := fs.String("tls-server-name", "", "new TLS server name")
	opts := peerOptions(fs)
	return func(ctx context.Context, e *env, pos []string) error {
		body, err := opts()
		if err != nil {
			return err
		}
		if *endpoint != "" {
			body["endpoint"] = *endpoint
		}
		if *tlsName != "" {
			body["tls_server_name"] = *tlsName
		}
		raw, err := e.call(ctx, http.MethodPut, "/peers/"+seg(pos[0]), body)
		if err != nil {
			return err
		}
		return e.emit(raw, func(v any) error { return writePeer(e.out, asObj(v)) })
	}
}

func peerRemove(fs *flag.FlagSet) runFn {
	keep := fs.Bool("keep-key", false, "do not revoke the key (a renewed import of the same peer stays possible)")
	return func(ctx context.Context, e *env, pos []string) error {
		path := "/peers/" + seg(pos[0])
		if *keep {
			path += "?keep_key=true"
		}
		if _, err := e.call(ctx, http.MethodDelete, path, nil); err != nil {
			return err
		}
		if *keep {
			e.note("peer '%s' removed; its key was kept (not revoked)", pos[0])
		} else {
			e.note("peer '%s' removed; its key is on the revocation list", pos[0])
		}
		return nil
	}
}

func peerWithdraw(*flag.FlagSet) runFn {
	return func(ctx context.Context, e *env, pos []string) error {
		raw, err := e.call(ctx, http.MethodPost, "/peers/"+seg(pos[0])+"/withdraw", map[string]any{})
		if err != nil {
			return err
		}
		return e.emit(raw, func(v any) error {
			e.note("peer '%s': %s decision(s) withdrawn", pos[0], asObj(v).str("withdrawn"))
			return nil
		})
	}
}

// peerEnable returns the behaviour of peer enable and peer disable.
func peerEnable(enabled bool) runFn {
	return func(ctx context.Context, e *env, pos []string) error {
		if _, err := e.call(ctx, http.MethodPut, "/peers/"+seg(pos[0])+"/enabled", map[string]any{"enabled": enabled}); err != nil {
			return err
		}
		state := "disabled"
		if enabled {
			state = "enabled"
		}
		e.note("peer '%s' %s", pos[0], state)
		return nil
	}
}

// writePeer prints the settings of one peer, its fingerprints and the policies.
func writePeer(w io.Writer, p obj) error {
	if err := writeKeyValues(w, p, "peer_id", "endpoint", "tls_server_name", "operator_id", "canary", "role",
		"trust_level", "trust_score", "send_enabled", "receive_mode", "enabled", "connected", "out_seq", "in_seq"); err != nil {
		return err
	}
	fmt.Fprintf(w, "created_at: %s\n", p.ms("created_at_ms"))
	if err := writeKeyValues(w, p, "active_applied", "active_observed", "decision_results",
		"accept_policy", "forward_policy", "rate_limits"); err != nil {
		return err
	}
	writeFingerprints(w, p)
	return nil
}

func writeFingerprints(w io.Writer, p obj) {
	fmt.Fprintf(w, "ca fingerprint: %s\nmaster key id:  %s\n", p.str("ca_fingerprint"), p.str("key_id"))
	if p["cert_fingerprint"] != nil {
		fmt.Fprintf(w, "cert fingerprint (informational): %s\n", p.str("cert_fingerprint"))
	}
}

func communityStatus(*flag.FlagSet) runFn {
	return func(ctx context.Context, e *env, _ []string) error {
		raw, err := e.call(ctx, http.MethodGet, "/community", nil)
		if err != nil {
			return err
		}
		return e.emit(raw, func(v any) error {
			c := asObj(v)
			fmt.Fprintf(e.out, "enabled: %s\ncandidates:\n", c.str("enabled"))
			if err := writeTable(e.out, []string{"TARGET", "VOTERS", "WEIGHT"},
				rowsOf(c.arr("candidates"), func(x obj) []string {
					return []string{x.str("target"), x.str("voters"), x.str("weight")}
				})); err != nil {
				return err
			}
			fmt.Fprintln(e.out, "decisions:")
			return writeTable(e.out, []string{"TARGET", "STATE", "CONFIDENCE", "CANARY-UNTIL", "PAUSED-UNTIL",
				"DISPUTES", "CONFIRMS", "OBSERVE-ID", "BLOCK-ID"},
				rowsOf(c.arr("decisions"), func(d obj) []string {
					return []string{d.str("target"), d.str("state"), d.str("confidence"), d.ms("canary_until_ms"),
						d.ms("paused_until_ms"), fmt.Sprint(len(d.arr("disputes"))), d.str("confirmations"),
						d.str("observe_id"), d.str("block_id")}
				}))
		})
	}
}

func communityJoin(fs *flag.FlagSet) runFn {
	tokenFile := fs.String("token-file", "", "file with the access token (mode 0600); - reads stdin")
	send := fs.Bool("send", false, "send decisions to the access master")
	receive := fs.String("receive-mode", "", "receive mode for community proposals: apply, observe or none")
	accept := fs.String("accept-policy", "", "acceptance policy for relayed proposals (JSON file)")
	return func(ctx context.Context, e *env, _ []string) error {
		if err := needFlag("token-file", *tokenFile); err != nil {
			return err
		}
		body := map[string]any{"send_enabled": *send}
		token, err := e.readSecret(*tokenFile)
		if err != nil {
			return err
		}
		body["token"] = strings.TrimSpace(token)
		if *receive != "" {
			if err := choice("receive-mode", *receive, "apply", "observe", "none"); err != nil {
				return err
			}
			body["receive_mode"] = *receive
		}
		if *accept != "" {
			p, err := readJSONFile(*accept)
			if err != nil {
				return err
			}
			body["accept_policy"] = p
		}
		raw, err := e.call(ctx, http.MethodPost, "/community/join", body)
		if err != nil {
			return err
		}
		return e.emit(raw, func(v any) error {
			c := asObj(v)
			e.note("joined the access master")
			return writeKeyValues(e.out, c, "account_id", "access_master_id", "community_master_id", "data_endpoint")
		})
	}
}

func communityLeave(*flag.FlagSet) runFn {
	return func(ctx context.Context, e *env, _ []string) error {
		if _, err := e.call(ctx, http.MethodDelete, "/community/join", nil); err != nil {
			return err
		}
		e.note("left the access master")
		return nil
	}
}

// accessAccountPage is the largest page the access accounts API returns.
const accessAccountPage = 500

// accessList follows the pages of the access accounts to the end.
func accessList(*flag.FlagSet) runFn {
	return func(ctx context.Context, e *env, _ []string) error {
		var all []obj
		after := ""
		for {
			q := url.Values{"limit": {strconv.Itoa(accessAccountPage)}}
			if after != "" {
				q.Set("after", after)
			}
			raw, err := e.call(ctx, http.MethodGet, "/access/accounts?"+q.Encode(), nil)
			if err != nil {
				return err
			}
			var page []obj
			if err := json.Unmarshal(raw, &page); err != nil {
				return fmt.Errorf("access accounts: %w", err)
			}
			all = append(all, page...)
			if len(page) < accessAccountPage {
				break
			}
			after = page[len(page)-1].str("account_id")
		}
		raw, err := json.Marshal(all)
		if err != nil {
			return err
		}
		return e.emit(raw, func(v any) error {
			return writeTable(e.out, []string{"ACCOUNT", "IDENTITY", "TRUST", "STATUS", "CREATED"},
				rowsOf(v, func(a obj) []string {
					identity := a.str("login_identity")
					if a["identity_hash_legacy"] == true {
						identity += " (legacy)"
					}
					return []string{a.str("account_id"), identity, a.str("trust"), a.str("status"), a.ms("created_at_ms")}
				}))
		})
	}
}

func accessCreate(fs *flag.FlagSet) runFn {
	identityFile := fs.String("identity-file", "", "file with the e-mail address; - reads stdin")
	approve := fs.Bool("approve-banned", false, "allow creation despite a block entry")
	return func(ctx context.Context, e *env, _ []string) error {
		body := map[string]any{"login_identity": nil, "approve_banned": *approve}
		if *identityFile != "" {
			id, err := e.readIdentity(*identityFile)
			if err != nil {
				return err
			}
			body["login_identity"] = id
		}
		raw, err := e.call(ctx, http.MethodPost, "/access/accounts", body)
		if err != nil {
			return err
		}
		return e.emit(raw, func(v any) error {
			_, err := fmt.Fprintln(e.out, asObj(v).str("account_id"))
			return err
		})
	}
}

// accessRaw prints the answer of a read as JSON, as the API gives it.
func accessRaw(method, suffix string) func(*flag.FlagSet) runFn {
	return func(*flag.FlagSet) runFn {
		return func(ctx context.Context, e *env, pos []string) error {
			raw, err := e.call(ctx, method, "/access/accounts/"+seg(pos[0])+suffix, nil)
			if err != nil {
				return err
			}
			return writeIndented(e.out, raw)
		}
	}
}

// accessPost posts an empty body to one account and reports the result on stderr.
func accessPost(suffix, done string) func(*flag.FlagSet) runFn {
	return func(*flag.FlagSet) runFn {
		return func(ctx context.Context, e *env, pos []string) error {
			if _, err := e.call(ctx, http.MethodPost, "/access/accounts/"+seg(pos[0])+suffix, map[string]any{}); err != nil {
				return err
			}
			e.note("account '%s' %s", pos[0], done)
			return nil
		}
	}
}

func accessRemove(fs *flag.FlagSet) runFn {
	ban := fs.Bool("ban", false, "also create a block entry from the identity hash")
	identityFile := fs.String("identity-file", "", "e-mail address file (- = stdin) for the block hash of a legacy account; needs --ban")
	return func(ctx context.Context, e *env, pos []string) error {
		if *identityFile != "" && !*ban {
			return usagef("--identity-file needs --ban")
		}
		path := "/access/accounts/" + seg(pos[0])
		var body any
		if *ban {
			path += "?ban=true"
		}
		if *identityFile != "" {
			id, err := e.readIdentity(*identityFile)
			if err != nil {
				return err
			}
			body = map[string]any{"login_identity": id}
		}
		if _, err := e.call(ctx, http.MethodDelete, path, body); err != nil {
			return err
		}
		e.note("account '%s' removed", pos[0])
		return nil
	}
}

func accessSetIdentity(fs *flag.FlagSet) runFn {
	return func(ctx context.Context, e *env, pos []string) error {
		id, err := e.readIdentity(pos[1])
		if err != nil {
			return err
		}
		raw, err := e.call(ctx, http.MethodPost, "/access/accounts/"+seg(pos[0])+"/identity", map[string]any{"login_identity": id})
		if err != nil {
			return err
		}
		return e.emit(raw, func(any) error {
			e.note("identity of account '%s' set", pos[0])
			return nil
		})
	}
}

func accessUnban(*flag.FlagSet) runFn {
	return func(ctx context.Context, e *env, pos []string) error {
		id, err := e.readIdentity(pos[0])
		if err != nil {
			return err
		}
		if _, err := e.call(ctx, http.MethodPost, "/access/bans/unban", map[string]any{"login_identity": id}); err != nil {
			return err
		}
		e.note("ban removed; the address and its OIDC accounts are no longer banned")
		return nil
	}
}

func accessRevokeKey(*flag.FlagSet) runFn {
	return func(ctx context.Context, e *env, pos []string) error {
		if _, err := e.call(ctx, http.MethodDelete, "/access/accounts/"+seg(pos[0])+"/keys/"+seg(pos[1]), nil); err != nil {
			return err
		}
		e.note("key revoked")
		return nil
	}
}

func accessTokenCreate(*flag.FlagSet) runFn {
	return func(ctx context.Context, e *env, pos []string) error {
		raw, err := e.call(ctx, http.MethodPost, "/access/accounts/"+seg(pos[0])+"/tokens", map[string]any{})
		if err != nil {
			return err
		}
		return e.emit(raw, func(v any) error {
			e.note("token is valid once; transfer it to the small master out-of-band")
			_, err := fmt.Fprintln(e.out, asObj(v).str("token"))
			return err
		})
	}
}

func accessTokenInvalidate(*flag.FlagSet) runFn {
	return func(ctx context.Context, e *env, pos []string) error {
		raw, err := e.call(ctx, http.MethodDelete, "/access/accounts/"+seg(pos[0])+"/tokens", nil)
		if err != nil {
			return err
		}
		return writeIndented(e.out, raw)
	}
}

// readText reads a text file of at most max bytes; "-" is stdin.
func (e *env) readText(path string, max int64) (string, error) {
	if path == "-" {
		data, err := io.ReadAll(io.LimitReader(e.in, max+1))
		if err != nil {
			return "", fmt.Errorf("cannot read stdin: %w", err)
		}
		if int64(len(data)) > max {
			return "", fmt.Errorf("stdin is larger than %d bytes", max)
		}
		return string(data), nil
	}
	data, err := fsutil.ReadLimited(expandHome(path), max, 0)
	if err != nil {
		return "", err
	}
	return string(data), nil
}
