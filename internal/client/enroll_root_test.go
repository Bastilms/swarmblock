package client

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io/fs"
	"net"
	"net/http"
	"net/netip"
	"os"
	"os/exec"
	"os/user"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"

	"git.ar21.de/sebleh/swarmblock/internal/bouncer/agentproto"
	"git.ar21.de/sebleh/swarmblock/internal/pki"
	"git.ar21.de/sebleh/swarmblock/internal/session/enrolltoken"
	"git.ar21.de/sebleh/swarmblock/internal/wire"
)

// TestEnrollAsRootAndAsServiceUser runs the built client binary, which the test does not build itself. It needs
// root, SWARMBLOCK_ROOT_ENROLL_BIN (the binary) and SWARMBLOCK_SERVICE_USER (an account that is not root).
// `make test-root` runs it in a container.
func TestEnrollAsRootAndAsServiceUser(t *testing.T) {
	bin, name := os.Getenv("SWARMBLOCK_ROOT_ENROLL_BIN"), os.Getenv("SWARMBLOCK_SERVICE_USER")
	if bin == "" || name == "" || os.Geteuid() != 0 {
		t.Skip("needs root, SWARMBLOCK_ROOT_ENROLL_BIN and SWARMBLOCK_SERVICE_USER")
	}
	u, err := user.Lookup(name)
	if err != nil {
		t.Fatal(err)
	}
	uid, _ := strconv.Atoi(u.Uid)
	gid, _ := strconv.Atoi(u.Gid)

	// The service user reads the configuration and writes its state directory: both must be reachable by it.
	base, err := os.MkdirTemp("", "enroll-root-")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(base) })
	if err := os.Chmod(base, 0o755); err != nil {
		t.Fatal(err)
	}
	logPath := filepath.Join(base, "auth.log")
	if err := os.WriteFile(logPath, nil, 0o644); err != nil {
		t.Fatal(err)
	}
	m := newMaster(t, logPath)
	enrollAddr := serve(t, m.enrollHandler(), pki.EnrollServerConfig(m.serverCert(t)))
	dataAddr := serve(t, m.dataHandler(), pki.StrictServerConfig(m.serverCert(t), poolOf(t, m.ca)))

	// run enrolls with a fresh state directory, either as root (the binary hands over to the service user) or as
	// the service user itself.
	run := func(label string, asRoot bool) (out, keyFile, stateDir string) {
		t.Helper()
		dir := filepath.Join(base, label)
		if err := os.Mkdir(dir, 0o755); err != nil {
			t.Fatal(err)
		}
		stateDir = filepath.Join(dir, "state")
		if err := os.Mkdir(stateDir, 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.Chown(stateDir, uid, gid); err != nil {
			t.Fatal(err)
		}
		keyFile = filepath.Join(dir, "master.pub")
		cfgPath := filepath.Join(dir, "client.toml")
		cfg := fmt.Sprintf("state_dir = %q\nservice_user = %q\nmaster_key_file = %q\n"+
			"[master]\nurl = \"https://localhost:7443\"\naddr = %q\n[sources]\nfiles = [%q]\n",
			stateDir, name, keyFile, dataAddr, logPath)
		if err := os.WriteFile(cfgPath, []byte(cfg), 0o644); err != nil {
			t.Fatal(err)
		}
		cmd := exec.Command(bin, "enroll", "-config", cfgPath, "-token-file", "-")
		cmd.Stdin = strings.NewReader(m.token(t, enrollAddr, pki.Fingerprint(m.ca.DER())))
		cmd.Dir = "/"
		if !asRoot {
			cmd.SysProcAttr = &syscall.SysProcAttr{Credential: &syscall.Credential{Uid: uint32(uid), Gid: uint32(gid)}}
		}
		var buf bytes.Buffer
		cmd.Stdout, cmd.Stderr = &buf, &buf
		if err := cmd.Run(); err != nil {
			t.Fatalf("enroll (root=%v): %v\n%s", asRoot, err, buf.String())
		}
		return buf.String(), keyFile, stateDir
	}

	// As root: the state directory is filled by the service user, the key file is root's.
	out, keyFile, stateDir := run("root", true)
	if !strings.Contains(out, "master key installed as") {
		t.Fatalf("root output: %s", out)
	}
	ki, err := os.Stat(keyFile)
	if err != nil {
		t.Fatal(err)
	}
	if st := ki.Sys().(*syscall.Stat_t); st.Uid != 0 || ki.Mode().Perm() != 0o644 {
		t.Fatalf("key file owner %d mode %v", st.Uid, ki.Mode().Perm())
	}
	if b, _ := os.ReadFile(keyFile); !bytes.Equal(b, m.kp.Public().Bytes()) {
		t.Fatal("key file is not the master's key")
	}
	for _, p := range []string{filepath.Join(stateDir, "state.db"), filepath.Join(stateDir, "keys", "identity.key")} {
		fi, err := os.Stat(p)
		if err != nil {
			t.Fatal(err)
		}
		if st := fi.Sys().(*syscall.Stat_t); int(st.Uid) != uid {
			t.Fatalf("%s owned by %d, want the service user %d", p, st.Uid, uid)
		}
	}

	// As the service user: works directly and says how to install the key.
	out, keyFile, stateDir = run("user", false)
	hint := "install -m 0644 " + filepath.Join(stateDir, "master.pub") + " " + keyFile
	if !strings.Contains(out, hint) {
		t.Fatalf("service user output lacks %q: %s", hint, out)
	}
}

// TestAgentEnrollAsRootAndAsServiceUser runs the built swarmblock-bouncer binary (SWARMBLOCK_BOUNCER_BIN) as the
// agent enrollment. A stand-in listener plays the bouncer's enrollment endpoint over TLS. Root hands the enrollment
// to SWARMBLOCK_SERVICE_USER and writes only the apply identity into its own directory.
func TestAgentEnrollAsRootAndAsServiceUser(t *testing.T) {
	bin, name := os.Getenv("SWARMBLOCK_BOUNCER_BIN"), os.Getenv("SWARMBLOCK_SERVICE_USER")
	if bin == "" || name == "" || os.Geteuid() != 0 {
		t.Skip("needs root, SWARMBLOCK_BOUNCER_BIN and SWARMBLOCK_SERVICE_USER")
	}
	u, err := user.Lookup(name)
	if err != nil {
		t.Fatal(err)
	}
	uid, _ := strconv.Atoi(u.Uid)
	gid, _ := strconv.Atoi(u.Gid)

	const zone, bouncerID = "z1", "b1"
	// The service user must reach the directories, so the base is not t.TempDir (its parent is 0700).
	base, err := os.MkdirTemp("", "agent-enroll-root-")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(base) })
	if err := os.Chmod(base, 0o755); err != nil {
		t.Fatal(err)
	}
	ca, err := pki.NewCA(bouncerID)
	if err != nil {
		t.Fatal(err)
	}
	leaf, key, err := ca.IssueServer(pki.Identity{Master: bouncerID, Role: pki.RoleBouncer, Zone: "-", ID: bouncerID},
		nil, []netip.Addr{netip.MustParseAddr("127.0.0.1")}, time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	cert := &pki.ServerCert{}
	if err := cert.Set(leaf, key, ca.DER()); err != nil {
		t.Fatal(err)
	}
	mux := http.NewServeMux()
	mux.HandleFunc(agentproto.PathEnroll, func(w http.ResponseWriter, r *http.Request) {
		var req agentproto.EnrollRequest
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		issued, err := ca.IssueLeaf(req.CSR, pki.Identity{Master: bouncerID, Role: pki.RoleAgent, Zone: zone, ID: "web-1"}, time.Hour)
		if err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		_ = json.NewEncoder(w).Encode(agentproto.CertResponse{Cert: issued, CA: ca.DER()})
	})
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	srv := &http.Server{Handler: mux, TLSConfig: pki.EnrollServerConfig(cert)}
	go func() { _ = srv.ServeTLS(l, "", "") }()
	t.Cleanup(func() { _ = srv.Close() })
	secret := [32]byte{9, 9, 9}
	tokenText, err := enrolltoken.Token{Secret: secret, CAFingerprint: pki.Fingerprint(ca.DER()), Zone: zone,
		Endpoint: l.Addr().String()}.Encode()
	if err != nil {
		t.Fatal(err)
	}

	// run enrolls one agent with fresh directories: as root, or as the service user itself.
	run := func(label string, asRoot bool) (out, stateDir, applyDir string) {
		t.Helper()
		dir := filepath.Join(base, label)
		stateDir, applyDir = filepath.Join(dir, "state"), filepath.Join(dir, "apply")
		for _, d := range []string{dir, stateDir, applyDir} {
			if err := os.MkdirAll(d, 0o755); err != nil {
				t.Fatal(err)
			}
		}
		// The service user owns its state directory; the apply directory belongs to root (0700).
		if err := os.Chown(stateDir, uid, gid); err != nil {
			t.Fatal(err)
		}
		if err := os.Chmod(stateDir, 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.Chmod(applyDir, 0o700); err != nil {
			t.Fatal(err)
		}
		if !asRoot {
			if err := os.Chown(applyDir, uid, gid); err != nil {
				t.Fatal(err)
			}
		}
		cfgPath := filepath.Join(dir, "agent.toml")
		cfg := fmt.Sprintf("state_dir = %q\napply_state_dir = %q\nzone = %q\nservice_user = %q\n"+
			"bouncer_url = \"https://127.0.0.1:1\"\nmaster_public_key_file = %q\nsocket_path = %q\n"+
			"[backend]\ntype = \"pf\"\ntable = \"swarmblock\"\npfctl = \"/sbin/pfctl\"\n",
			stateDir, applyDir, zone, name, filepath.Join(dir, "master.pub"), filepath.Join(dir, "agent.sock"))
		if err := os.WriteFile(cfgPath, []byte(cfg), 0o644); err != nil {
			t.Fatal(err)
		}
		cmd := exec.Command(bin, "agent", "enroll", "-config", cfgPath, "-token-file", "-")
		cmd.Stdin = strings.NewReader(tokenText)
		cmd.Dir = "/"
		if !asRoot {
			cmd.SysProcAttr = &syscall.SysProcAttr{Credential: &syscall.Credential{Uid: uint32(uid), Gid: uint32(gid)}}
		}
		var buf bytes.Buffer
		cmd.Stdout, cmd.Stderr = &buf, &buf
		if err := cmd.Run(); err != nil {
			t.Fatalf("agent enroll (root=%v): %v\n%s", asRoot, err, buf.String())
		}
		return buf.String(), stateDir, applyDir
	}

	// owner checks each file: wantUID for the given path, mode when wantMode is not zero.
	owner := func(p string, wantUID int, wantMode os.FileMode) {
		t.Helper()
		fi, err := os.Lstat(p)
		if err != nil {
			t.Fatal(err)
		}
		if st := fi.Sys().(*syscall.Stat_t); int(st.Uid) != wantUID {
			t.Fatalf("%s owned by %d, want %d", p, st.Uid, wantUID)
		}
		if wantMode != 0 && fi.Mode().Perm() != wantMode {
			t.Fatalf("%s mode %o, want %o", p, fi.Mode().Perm(), wantMode)
		}
	}

	out, stateDir, applyDir := run("root", true)
	if !strings.Contains(out, "as user "+name) {
		t.Fatalf("root output: %s", out)
	}
	// Everything in the state directory belongs to the service user.
	err = filepath.WalkDir(stateDir, func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		owner(p, uid, 0)
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	// Root writes only the apply identity: root-owned, readable, in the root-owned apply directory.
	owner(applyDir, 0, 0o700)
	owner(filepath.Join(applyDir, "agent.json"), 0, 0o644)

	out, stateDir, applyDir = run("user", false)
	if !strings.Contains(out, "agent enrolled as web-1") {
		t.Fatalf("service user output: %s", out)
	}
	owner(filepath.Join(applyDir, "agent.json"), uid, 0o644)
}

// bouncerEnrollHandler is the master's enrollment endpoint for a bouncer: a bouncer-role certificate and the master
// key, for a token with the test secret.
func (m *masterSim) bouncerEnrollHandler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc(wire.PathEnroll, func(w http.ResponseWriter, r *http.Request) {
		var req wire.EnrollRequest
		if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, wire.MaxEnrollBytes)).Decode(&req); err != nil {
			http.Error(w, "bad request", http.StatusBadRequest)
			return
		}
		tok, err := enrolltoken.Parse(req.Token)
		if err != nil || !bytes.Equal(tok.Secret[:], []byte(testSecret)) {
			http.Error(w, "invalid token", http.StatusForbidden)
			return
		}
		cert, err := m.ca.IssueLeaf(req.CSR, pki.Identity{Master: "m1", Role: pki.RoleBouncer, Zone: "z1", ID: "b1"}, time.Hour)
		if err != nil {
			http.Error(w, "csr", http.StatusBadRequest)
			return
		}
		_ = json.NewEncoder(w).Encode(wire.EnrollResponse{Cert: cert, CA: m.ca.DER(),
			MasterKey: m.kp.Public().Bytes(), ID: "b1", Zone: "z1"})
	})
	return mux
}

// TestBouncerEnrollAsRootAndAsServiceUser runs the built swarmblock-bouncer binary (SWARMBLOCK_BOUNCER_BIN) as
// `enroll` against a stand-in master. As root everything the enrollment writes belongs to the service user.
func TestBouncerEnrollAsRootAndAsServiceUser(t *testing.T) {
	bin, name := os.Getenv("SWARMBLOCK_BOUNCER_BIN"), os.Getenv("SWARMBLOCK_SERVICE_USER")
	if bin == "" || name == "" || os.Geteuid() != 0 {
		t.Skip("needs root, SWARMBLOCK_BOUNCER_BIN and SWARMBLOCK_SERVICE_USER")
	}
	u, err := user.Lookup(name)
	if err != nil {
		t.Fatal(err)
	}
	uid, _ := strconv.Atoi(u.Uid)
	gid, _ := strconv.Atoi(u.Gid)

	base, err := os.MkdirTemp("", "bouncer-enroll-root-")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(base) })
	if err := os.Chmod(base, 0o755); err != nil {
		t.Fatal(err)
	}
	m := newMaster(t, filepath.Join(base, "auth.log"))
	enrollAddr := serve(t, m.bouncerEnrollHandler(), pki.EnrollServerConfig(m.serverCert(t)))
	tokenText := m.token(t, enrollAddr, pki.Fingerprint(m.ca.DER()))

	run := func(label string, asRoot bool) (out, stateDir string) {
		t.Helper()
		dir := filepath.Join(base, label)
		stateDir = filepath.Join(dir, "state")
		if err := os.Mkdir(dir, 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.Mkdir(stateDir, 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.Chown(stateDir, uid, gid); err != nil {
			t.Fatal(err)
		}
		cfgPath := filepath.Join(dir, "bouncer.toml")
		cfg := fmt.Sprintf("state_dir = %q\nservice_user = %q\n[master]\nurl = \"https://localhost:7443\"\naddr = \"127.0.0.1:7443\"\n", stateDir, name)
		if err := os.WriteFile(cfgPath, []byte(cfg), 0o644); err != nil {
			t.Fatal(err)
		}
		cmd := exec.Command(bin, "enroll", "-config", cfgPath, "-token-file", "-")
		cmd.Stdin = strings.NewReader(tokenText)
		cmd.Dir = "/"
		if !asRoot {
			cmd.SysProcAttr = &syscall.SysProcAttr{Credential: &syscall.Credential{Uid: uint32(uid), Gid: uint32(gid)}}
		}
		var buf bytes.Buffer
		cmd.Stdout, cmd.Stderr = &buf, &buf
		if err := cmd.Run(); err != nil {
			t.Fatalf("bouncer enroll (root=%v): %v\n%s", asRoot, err, buf.String())
		}
		return buf.String(), stateDir
	}

	out, stateDir := run("root", true)
	if !strings.Contains(out, "as user "+name) {
		t.Fatalf("root output: %s", out)
	}
	// Every path the enrollment created is owned by the service user, the state directory included.
	err = filepath.WalkDir(stateDir, func(p string, _ fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		fi, err := os.Lstat(p)
		if err != nil {
			return err
		}
		if st := fi.Sys().(*syscall.Stat_t); int(st.Uid) != uid {
			return fmt.Errorf("%s owned by %d, want the service user %d", p, st.Uid, uid)
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(filepath.Join(stateDir, "..", "master.pub")); err == nil {
		t.Fatal("root wrote a master key file: the bouncer keeps the key in its state directory")
	}

	out, _ = run("user", false)
	if !strings.Contains(out, "enrolled as b1 in zone z1") {
		t.Fatalf("service user output: %s", out)
	}
}
