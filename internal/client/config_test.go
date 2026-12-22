package client

import (
	"os"
	"strings"
	"testing"
)

const clientMin = `
state_dir = "/var/lib/swarmblock"
[master]
url = "https://master.example.org:7443"
addr = "master.example.org:7443"
`

func TestExampleConfigsParse(t *testing.T) {
	b, err := os.ReadFile("../../packaging/examples/client.toml")
	if err != nil {
		t.Fatal(err)
	}
	cfg, err := ParseConfig(string(b))
	if err != nil {
		t.Fatalf("example client.toml: %v", err)
	}
	if cfg.Sources.Docker != nil || len(cfg.Sources.Files) != 1 {
		t.Fatalf("example sources: %+v", cfg.Sources)
	}
}

func TestConfigDefaultsAndStrictness(t *testing.T) {
	cfg, err := ParseConfig(clientMin)
	if err != nil {
		t.Fatal(err)
	}
	if cfg.BatchSecs != 2 || cfg.BatchMax != 100 || cfg.EnforcerSocket != "/run/swarmblock/enforcer.sock" {
		t.Fatalf("defaults: %+v", cfg)
	}
	bad := map[string]string{
		"unknown key":          clientMin + "\ndry_run = true\n",
		"http url":             strings.Replace(clientMin, "https://", "http://", 1),
		"url with user":        strings.Replace(clientMin, "https://", "https://u@", 1),
		"url with query":       strings.Replace(clientMin, "7443\"", "7443?x=1\"", 1),
		"url with path":        strings.Replace(clientMin, "7443\"", "7443/api\"", 1),
		"url without scheme":   strings.Replace(clientMin, "https://", "", 1),
		"bad addr":             strings.Replace(clientMin, `addr = "master.example.org:7443"`, `addr = "master.example.org"`, 1),
		"batch too large":      clientMin + "\nbatch_max = 501\n",
		"batch interval 6":     clientMin + "\nbatch_interval_secs = 6\n",
		"docker no containers": clientMin + "\n[sources.docker]\nreader_user = \"swarmblock-docker\"\nmax_line_age_secs = 600\nmax_lines_per_sec_per_container = 500\n",
		"syslog key only":      clientMin + "\n[sources.syslog]\nlisten = \"0.0.0.0:6514\"\nallowed_senders = [\"198.51.100.10\"]\ntls_cert_file = \"/a.crt\"\n",
		"bad service user":     strings.Replace(clientMin, "[master]", "service_user = \"no spaces\"\n[master]", 1),
		"kubernetes no pods":   clientMin + "\n[sources.kubernetes]\nbase_path = \"/var/log/pods\"\nmax_line_age_secs = 600\nmax_files_per_selector = 4\n",
		"docker zero age":      clientMin + "\n[sources.docker]\nreader_user = \"swarmblock-docker\"\nmax_line_age_secs = 0\nmax_lines_per_sec_per_container = 500\n[[sources.docker.containers]]\nname = \"web\"\nsource_name = \"web\"\n",
		"syslog no senders":    clientMin + "\n[sources.syslog]\nlisten = \"0.0.0.0:6514\"\nallowed_senders = []\n",
	}
	for name, text := range bad {
		if _, err := ParseConfig(text); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}
