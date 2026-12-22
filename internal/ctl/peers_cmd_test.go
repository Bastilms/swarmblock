package ctl

import (
	"encoding/json"
	"fmt"
	"strings"
	"testing"
)

const testPreview = `{"master_id":"peer-a","operator_id":"op-a","endpoint":"h:1","tls_server_name":"localhost",` +
	`"ca_fingerprint":"aa","key_id":"bb"}`

// TestPeerAddNeedsTypedYesOrFingerprint checks that a new peer is imported only after the fingerprints are
// confirmed: a typed yes, or --fingerprint with the expected values. A bare --yes does not confirm it.
func TestPeerAddNeedsTypedYesOrFingerprint(t *testing.T) {
	isolate(t)
	f := newFakeAPI(t)
	f.code, f.reply = 200, testPreview
	offer := fixture(t, "offer.json", `{"payload":"x"}`, 0o600)

	if code, _, _ := f.run(t, "", "peer", "add", offer, "--yes"); code == 0 {
		t.Fatal("bare --yes imported a new peer")
	}
	for _, r := range f.reqs {
		if r.method == "POST" && r.uri == "/api/v1/peers" {
			t.Fatal("import sent without confirmation")
		}
	}

	f.reqs = nil
	if code, _, _ := f.run(t, "y\n", "peer", "add", offer); code == 0 {
		t.Fatal("answer y imported a new peer; only yes is accepted")
	}

	f.reqs = nil
	if code, _, errOut := f.run(t, "yes\n", "peer", "add", offer); code != 0 {
		t.Fatalf("typed yes: code %d: %s", code, errOut)
	}
	r := f.wantRequest(t, "POST", "/api/v1/peers")
	if !strings.Contains(r.body, `"confirm":{"ca_fingerprint":"aa","key_id":"bb"}`) {
		t.Fatalf("import does not confirm the previewed fingerprints: %s", r.body)
	}

	f.reqs = nil
	if code, _, _ := f.run(t, "", "peer", "add", offer, "--fingerprint", "aa:bb"); code != 0 {
		t.Fatalf("matching --fingerprint: code %d", code)
	}
	f.reqs = nil
	if code, _, _ := f.run(t, "", "peer", "add", offer, "--fingerprint", "aa:cc"); code == 0 {
		t.Fatal("mismatching --fingerprint imported")
	}
	for _, r := range f.reqs {
		if r.method == "POST" && r.uri == "/api/v1/peers" {
			t.Fatal("mismatching --fingerprint reached the import")
		}
	}
}

// TestPeerExportPrintsOfferAndFingerprints checks that export writes the signed offer to stdout as JSON.
func TestPeerExportPrintsOfferAndFingerprints(t *testing.T) {
	isolate(t)
	f := newFakeAPI(t)
	const offer = `{"key_id":"k","payload":"p","ed25519":"e","mldsa65":"m"}`
	f.replyFor = func(uri string) string {
		if uri == "/api/v1/master/peer-offer" {
			return offer
		}
		return testPreview
	}
	code, out, _ := f.run(t, "", "peer", "export")
	if code != 0 {
		t.Fatalf("export: code %d", code)
	}
	var got, want map[string]any
	if err := json.Unmarshal([]byte(out), &got); err != nil {
		t.Fatalf("stdout is not the offer: %v: %s", err, out)
	}
	_ = json.Unmarshal([]byte(offer), &want)
	if fmt.Sprint(got) != fmt.Sprint(want) {
		t.Fatalf("offer %v, want %v", got, want)
	}
}

// TestAccessListFollowsEveryPage checks that access list asks for the next page until a page is short.
func TestAccessListFollowsEveryPage(t *testing.T) {
	isolate(t)
	f := newFakeAPI(t)
	var first []map[string]any
	for i := 1; i <= accessAccountPage; i++ {
		first = append(first, map[string]any{"account_id": fmt.Sprintf("a-%04d", i), "status": "active"})
	}
	page1, _ := json.Marshal(first)
	page2 := `[{"account_id":"b-1","status":"active"},{"account_id":"b-2","status":"active"}]`
	f.replyFor = func(uri string) string {
		if strings.Contains(uri, "after=a-0500") {
			return page2
		}
		return string(page1)
	}
	code, out, errOut := f.run(t, "", "access", "list", "--json")
	if code != 0 {
		t.Fatalf("access list: code %d: %s", code, errOut)
	}
	var all []map[string]any
	if err := json.Unmarshal([]byte(out), &all); err != nil {
		t.Fatal(err)
	}
	if len(all) != accessAccountPage+2 {
		t.Fatalf("listed %d accounts, want %d", len(all), accessAccountPage+2)
	}
	if len(f.reqs) != 2 || f.reqs[0].uri != "/api/v1/access/accounts?limit=500" ||
		f.reqs[1].uri != "/api/v1/access/accounts?after=a-0500&limit=500" {
		t.Fatalf("requests %+v", f.reqs)
	}
}
