package scoring

import (
	"bytes"
	"encoding/json"
	"os"
	"reflect"
	"testing"
)

// The panel's test fixture is the default policy as JSON (web/src/lib/testdata/default-policy.json). It must
// stay equal to DefaultPolicy(), so that the panel checks the real defaults. To update it after a change of
// DefaultPolicy, marshal DefaultPolicy() with json.MarshalIndent(…, "", "  ") and write it to that file.
func TestDefaultPolicyMatchesPanelFixture(t *testing.T) {
	raw, err := os.ReadFile("../../web/src/lib/testdata/default-policy.json")
	if err != nil {
		t.Fatal(err)
	}
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	var fixture Policy
	if err := dec.Decode(&fixture); err != nil {
		t.Fatalf("fixture does not decode: %v", err)
	}
	if !reflect.DeepEqual(fixture, DefaultPolicy()) {
		t.Fatal("web/src/lib/testdata/default-policy.json differs from DefaultPolicy(); regenerate the fixture")
	}
}
