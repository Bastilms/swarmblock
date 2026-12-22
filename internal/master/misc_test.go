package master

import (
	"bytes"
	"net/netip"
	"os"
	"strings"
	"testing"

	"git.ar21.de/sebleh/swarmblock/internal/wire"
)

func TestMetricsExposition(t *testing.T) {
	m := newMetrics()
	m.signalsRejected.Inc("z1", "protected")
	m.signalsRejected.Add(2, "z1", "protected")
	var b bytes.Buffer
	if _, err := m.WriteTo(&b); err != nil {
		t.Fatal(err)
	}
	out := b.String()
	for _, want := range []string{
		"# TYPE swarmblock_signals_rejected_total counter",
		`swarmblock_signals_rejected_total{zone="z1",reason="protected"} 3`,
	} {
		if !strings.Contains(out, want) {
			t.Errorf("exposition misses %q", want)
		}
	}
}

func TestMemBusMergesAndReportsMissed(t *testing.T) {
	b := newMemBus()
	s := b.Subscribe("z1")
	defer s.Close()
	b.Publish("z1")
	b.Publish("z1")
	<-s.Wake()
	select {
	case <-s.Wake():
		t.Fatal("two publications gave two wake-ups")
	default:
	}
	if !s.Missed() {
		t.Fatal("merged publication not reported")
	}
	if s.Missed() {
		t.Fatal("Missed does not reset")
	}
	b.Publish("z2")
	if s.Missed() {
		t.Fatal("publication of another zone reached the subscriber")
	}
}

func TestWireAllowlistNeverExceedsLimit(t *testing.T) {
	e := newEnv(t)
	var many []netip.Prefix
	for i := 0; i < wire.MaxAllowlist+5; i++ {
		// Even last octets: no two hosts are siblings, so none merge.
		many = append(many, netip.PrefixFrom(netip.AddrFrom4([4]byte{198, 51, byte(2 * i >> 8), byte(2 * i)}), 32))
	}
	e.m.allowMu.Lock()
	e.m.allow["zone:z1"] = many
	e.m.allowMu.Unlock()
	got, err := e.m.wireAllowlist(e.ctx, "z1")
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != wire.MaxAllowlist {
		t.Fatalf("wire allowlist has %d entries, want %d", len(got), wire.MaxAllowlist)
	}
}

func TestConfigRefusesUnknownKeysAndBadValues(t *testing.T) {
	dir := t.TempDir()
	write := func(body string) string {
		p := dir + "/master.toml"
		if err := os.WriteFile(p, []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
		return p
	}
	if _, err := LoadConfig(write("master_id = \"m1\"\ndata_dir = \"/x\"\nbogus = 1\n")); err == nil {
		t.Error("unknown key accepted")
	}
	if _, err := LoadConfig(write("master_id = \"M1\"\ndata_dir = \"/x\"\n")); err == nil {
		t.Error("upper-case master ID accepted")
	}
	cfg, err := LoadConfig(write("master_id = \"m1\"\ndata_dir = \"/x\"\ncert_validity = \"7d\"\n"))
	if err != nil {
		t.Fatal(err)
	}
	if cfg.CertValidity != Duration(7*24*3600*1e9) {
		t.Errorf("cert_validity = %v", cfg.CertValidity)
	}
}
