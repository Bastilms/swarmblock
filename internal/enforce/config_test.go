package enforce

import (
	"strings"
	"testing"
)

const enforcerMin = `
zone_id = "zone-a"
client_id = "client-1"
master_public_key_file = "/etc/swarmblock/master.pub"
master_endpoints = ["203.0.113.5:8443"]
[ipc]
peer_uid = 998
`

func TestMinimalConfigHasSafeDefaults(t *testing.T) {
	cfg, err := ParseEnforcerConfig(enforcerMin)
	if err != nil {
		t.Fatal(err)
	}
	if cfg.Backend != "nftables" || cfg.DryRun || cfg.Limits.MaxSetEntries != 100_000 {
		t.Fatalf("defaults: %+v", cfg)
	}
	if cfg.IPC.SocketPath != "/run/swarmblock/enforcer.sock" || cfg.Binaries.NFT != "/usr/sbin/nft" {
		t.Fatalf("paths: %+v %+v", cfg.IPC, cfg.Binaries)
	}
}

func TestConfigRefusesUnknownKeysAndBadValues(t *testing.T) {
	cases := map[string]string{
		"unknown key":         enforcerMin + "\nbogus = 1\n",
		"no peer uid":         strings.Replace(enforcerMin, "peer_uid = 998", "", 1),
		"no master endpoint":  strings.Replace(enforcerMin, `master_endpoints = ["203.0.113.5:8443"]`, `master_endpoints = []`, 1),
		"hostname endpoint":   strings.Replace(enforcerMin, `"203.0.113.5:8443"`, `"master.example.org:8443"`, 1),
		"relative binary":     enforcerMin + "\n[binaries]\nnft = \"nft\"\n",
		"ufw with big set":    strings.Replace(enforcerMin, "[ipc]", "backend = \"ufw\"\n[ipc]", 1),
		"unknown backend":     strings.Replace(enforcerMin, "[ipc]", "backend = \"pf\"\n[ipc]", 1),
		"bad allowlist entry": strings.Replace(enforcerMin, "[ipc]", "allowlist = [\"nonsense\"]\n[ipc]", 1),
	}
	for name, text := range cases {
		if _, err := ParseEnforcerConfig(text); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
	ok := strings.Replace(enforcerMin, "[ipc]", "backend = \"ufw\"\n[limits]\nmax_set_entries = 1000\n[ipc]", 1)
	if _, err := ParseEnforcerConfig(ok); err != nil {
		t.Errorf("ufw with a small set: %v", err)
	}
}
