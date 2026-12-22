package ctl

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"net"
	"os"
	"path/filepath"
	"testing"
	"time"

	"git.ar21.de/sebleh/swarmblock/internal/master"
	"git.ar21.de/sebleh/swarmblock/internal/master/api"
	"git.ar21.de/sebleh/swarmblock/internal/peer"
	"git.ar21.de/sebleh/swarmblock/internal/pki"
	"git.ar21.de/sebleh/swarmblock/internal/sign"
	"git.ar21.de/sebleh/swarmblock/internal/store"
)

// peerNode is a real master with its admin API (plain HTTP on loopback) and its federation listener.
type peerNode struct {
	id, url, token string
}

// startPeerNode starts a master with its own CA and keys, serves its federation and admin API and returns when
// the API accepts connections.
func startPeerNode(t *testing.T, id string) peerNode {
	t.Helper()
	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)
	dir := filepath.Join(t.TempDir(), "private")
	if err := os.Mkdir(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	st, err := store.Open(ctx, filepath.Join(dir, "master.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = st.Close() })
	keys, err := pki.NewFileKeyStore(filepath.Join(t.TempDir(), "keys"), []byte("test passphrase, long enough"))
	if err != nil {
		t.Fatal(err)
	}
	ca, err := pki.NewCA(id)
	if err != nil {
		t.Fatal(err)
	}
	signKeys, err := sign.GenerateKeyPair()
	if err != nil {
		t.Fatal(err)
	}
	peerLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	cfg := master.DefaultConfig()
	cfg.MasterID = id
	cfg.DataDir = t.TempDir()
	cfg.ServerNames = []string{"localhost"}
	cfg.PeerEndpoint = peerLn.Addr().String()
	m, err := master.New(master.Options{Config: cfg, Store: st, Keys: signKeys, CA: ca, Clock: time.Now})
	if err != nil {
		t.Fatal(err)
	}
	if err := m.IssueServerCert(); err != nil {
		t.Fatal(err)
	}
	go func() { _ = m.ServePeers(ctx, peerLn) }()
	go m.RunPeers(ctx)

	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	addr := ln.Addr().(*net.TCPAddr).AddrPort()
	if err := ln.Close(); err != nil {
		t.Fatal(err)
	}
	srv, err := api.New(ctx, api.Options{
		Store: st, Master: m, Keys: keys, MasterID: id, Listen: addr,
		Limits: api.Limits{AuthFailPerMinute: 60, AuthFailBurst: 20, NameFailPerMinute: 60, NameFailBurst: 20,
			WritePerMinute: 600, WriteBurst: 600},
	})
	if err != nil {
		t.Fatal(err)
	}
	go func() { _ = srv.Serve(ctx) }()
	for i := 0; ; i++ {
		c, err := net.Dial("tcp", addr.String())
		if err == nil {
			_ = c.Close()
			break
		}
		if i == 200 {
			t.Fatal(err)
		}
		time.Sleep(10 * time.Millisecond)
	}

	secret := make([]byte, 32)
	if _, err := rand.Read(secret); err != nil {
		t.Fatal(err)
	}
	const tokID = "000000000000000000000001"
	now := time.Now()
	if err := st.CreateAPIToken(ctx, store.APIToken{ID: tokID, Name: "test", Scope: "master", Role: store.RoleAdmin,
		Hash: sha256.Sum256(secret), ExpiresMs: now.Add(time.Hour).UnixMilli(), CreatedMs: now.UnixMilli()}); err != nil {
		t.Fatal(err)
	}
	return peerNode{id: id, url: "http://" + addr.String(),
		token: "swbt1." + tokID + "." + base64.RawURLEncoding.EncodeToString(secret)}
}

// TestPeerLifecycleBetweenTwoMasters exports the offer of each master, imports it on the other with the
// fingerprints on both sides, waits until the peers are connected, then disables and removes one of them.
func TestPeerLifecycleBetweenTwoMasters(t *testing.T) {
	isolate(t)
	a := startPeerNode(t, "m1")
	b := startPeerNode(t, "m2")

	// run calls the admin API of node as its admin, so the token of the node is used for each call.
	run := func(n peerNode, stdin string, args ...string) string {
		t.Helper()
		t.Setenv(tokenEnv, n.token)
		code, out, errw := cli(t, stdin, append([]string{"--url", n.url}, args...)...)
		if code != 0 {
			t.Fatalf("%s %v: code %d: %s", n.id, args, code, errw)
		}
		return out
	}

	// exchange gives the offer of 'from' to 'to' with the fingerprints of the offer, as an operator would after
	// comparing them out of band.
	exchange := func(from, to peerNode) {
		t.Helper()
		offer := run(from, "", "peer", "export")
		o, err := peer.ParseOffer([]byte(offer))
		if err != nil {
			t.Fatalf("export of %s: %v", from.id, err)
		}
		fp := o.Prints()
		file := fixture(t, from.id+"-offer.json", offer, 0o600)
		run(to, "", "peer", "add", file, "--fingerprint", fp.CA+":"+fp.KeyID, "--receive-mode", "observe",
			"--send-enabled", "true", "--operator-id", "op-"+from.id)
	}
	exchange(b, a)
	exchange(a, b)

	deadline := time.Now().Add(30 * time.Second)
	for {
		var peers []map[string]any
		if err := json.Unmarshal([]byte(run(a, "", "--json", "peer", "list")), &peers); err != nil {
			t.Fatal(err)
		}
		if len(peers) == 1 && peers[0]["connected"] == true {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("peers not connected: %v", peers)
		}
		time.Sleep(200 * time.Millisecond)
	}

	run(a, "", "peer", "disable", "m2")
	var disabled []map[string]any
	if err := json.Unmarshal([]byte(run(a, "", "--json", "peer", "list")), &disabled); err != nil {
		t.Fatal(err)
	}
	if len(disabled) != 1 || disabled[0]["enabled"] != false {
		t.Fatalf("after disable: %v", disabled)
	}

	run(a, "", "peer", "remove", "m2", "--yes")
	var left []map[string]any
	if err := json.Unmarshal([]byte(run(a, "", "--json", "peer", "list")), &left); err != nil || len(left) != 0 {
		t.Fatalf("peers after remove: %v, %v", left, err)
	}
}
