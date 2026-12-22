package master

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/http"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"git.ar21.de/sebleh/swarmblock/internal/scoring"
	"git.ar21.de/sebleh/swarmblock/internal/store"
	"git.ar21.de/sebleh/swarmblock/internal/wire"
)

// heartbeatAs judges one heartbeat of a client as the handler does, without HTTP.
func heartbeatAs(t *testing.T, e *env, c *cred, hb wire.Heartbeat) {
	t.Helper()
	cl, err := e.m.st.Client(e.ctx, "z1", c.id)
	if err != nil {
		t.Fatal(err)
	}
	e.m.judgeHeartbeat(e.ctx, caller{zone: "z1", id: c.id, kind: store.KindClient, client: cl}, hb)
}

func reportAt(now int64, sources ...wire.DrySource) *wire.EnforcerReport {
	return &wire.EnforcerReport{TimeMs: now, Backend: "nft", DryRun: len(sources) > 0, DrySources: sources,
		Counters: map[string]int64{}}
}

// The awaiting-control alarm needs more than fifteen minutes of waiting, and is deduplicated for an hour.
func TestAwaitingControlAlarmAfterFifteenMinutes(t *testing.T) {
	e := newEnv(t)
	c := e.enroll("z1", store.KindClient)
	heartbeatAs(t, e, c, wire.Heartbeat{Report: reportAt(e.m.Now(), wire.DryAwaitingControl)})
	e.clock.Add(14 * time.Minute)
	heartbeatAs(t, e, c, wire.Heartbeat{Report: reportAt(e.m.Now(), wire.DryAwaitingControl)})
	if n := e.auditCount(t, "alarm.enforcer_awaiting_control"); n != 0 {
		t.Fatalf("alarm after 14 minutes: %d", n)
	}
	e.clock.Add(2 * time.Minute)
	heartbeatAs(t, e, c, wire.Heartbeat{Report: reportAt(e.m.Now(), wire.DryAwaitingControl)})
	heartbeatAs(t, e, c, wire.Heartbeat{Report: reportAt(e.m.Now(), wire.DryAwaitingControl)})
	if n := e.auditCount(t, "alarm.enforcer_awaiting_control"); n != 1 {
		t.Fatalf("alarms after 16 minutes = %d, want 1", n)
	}
}

// The start-up wait alone is expected; a dry run nobody requested alarms.
func TestDryRunUnrequestedAlarm(t *testing.T) {
	e := newEnv(t)
	c := e.enroll("z1", store.KindClient)
	heartbeatAs(t, e, c, wire.Heartbeat{Report: reportAt(e.m.Now(), wire.DryAwaitingControl)})
	if n := e.auditCount(t, "alarm.dry_run_unrequested"); n != 0 {
		t.Fatalf("start-up wait alarmed: %d", n)
	}
	heartbeatAs(t, e, c, wire.Heartbeat{Report: reportAt(e.m.Now(), wire.DryLocal)})
	if n := e.auditCount(t, "alarm.dry_run_unrequested"); n != 1 {
		t.Fatalf("unrequested dry run alarms = %d, want 1", n)
	}
}

// One case with an implausible time is dropped; the report stays.
func TestImplausibleCaseDropsOnlyThatCase(t *testing.T) {
	e := newEnv(t)
	c := e.enroll("z1", store.KindClient)
	now := e.m.Now()
	rep := reportAt(now)
	good := wire.EnforcerCase{Kind: "would_block", Target: netip.MustParsePrefix("93.184.1.0/24"), TimeMs: now}
	bad := wire.EnforcerCase{Kind: "would_block", Target: netip.MustParsePrefix("93.184.2.0/24"), TimeMs: 1}
	rep.Cases = []wire.EnforcerCase{good, bad}
	heartbeatAs(t, e, c, wire.Heartbeat{Report: rep})
	got, received, _ := e.m.EnforcerReport("z1", c.id)
	if got == nil || received != now || len(got.Cases) != 1 || got.Cases[0].Target != good.Target {
		t.Fatalf("report = %+v at %d; want the report with its plausible case only", got, received)
	}
}

// A report with a malformed case is dropped whole; five drops in a row alarm, a valid report resets the streak.
func TestFiveInvalidReportsInARowAlarm(t *testing.T) {
	e := newEnv(t)
	c := e.enroll("z1", store.KindClient)
	bad := reportAt(e.m.Now())
	bad.Cases = []wire.EnforcerCase{{Kind: "x", Target: netip.Prefix{}, TimeMs: e.m.Now()}}
	for i := 0; i < 4; i++ {
		heartbeatAs(t, e, c, wire.Heartbeat{Report: bad})
	}
	heartbeatAs(t, e, c, wire.Heartbeat{Report: reportAt(e.m.Now())})
	for i := 0; i < 4; i++ {
		heartbeatAs(t, e, c, wire.Heartbeat{Report: bad})
	}
	if n := e.auditCount(t, "alarm.enforcer_report_invalid"); n != 0 {
		t.Fatalf("streak reset by a valid report, but alarm raised: %d", n)
	}
	heartbeatAs(t, e, c, wire.Heartbeat{Report: bad})
	if n := e.auditCount(t, "alarm.enforcer_report_invalid"); n != 1 {
		t.Fatalf("alarms after five in a row = %d, want 1", n)
	}
}

// A client that runs another scenario version than the master for more than a day alarms.
func TestScenarioVersionMismatchAlarmsAfterADay(t *testing.T) {
	e := newEnv(t)
	c := e.enroll("z1", store.KindClient)
	e.m.mu.Lock()
	e.m.scenVersion = 5
	e.m.mu.Unlock()
	heartbeatAs(t, e, c, wire.Heartbeat{ScenarioVersion: 4})
	if v := e.m.ScenarioVersion("z1", c.id); v != 4 {
		t.Fatalf("scenario version = %d, want 4", v)
	}
	e.clock.Add(25 * time.Hour)
	heartbeatAs(t, e, c, wire.Heartbeat{ScenarioVersion: 4})
	if n := e.auditCount(t, "alarm.scenario_version_stale"); n != 1 {
		t.Fatalf("alarms = %d, want 1", n)
	}
}

// Suspending a client forgets its report.
func TestSuspendForgetsReport(t *testing.T) {
	e := newEnv(t)
	c := e.enroll("z1", store.KindClient)
	heartbeatAs(t, e, c, wire.Heartbeat{Report: reportAt(e.m.Now())})
	if err := e.m.SuspendClient(e.ctx, operator(), "z1", c.id); err != nil {
		t.Fatal(err)
	}
	if rep, _, _ := e.m.EnforcerReport("z1", c.id); rep != nil {
		t.Fatal("report kept after suspension")
	}
}

// A snapshot whose valid_until has passed is built again, even if the zone version did not change.
func TestSnapshotIsNotServedAfterItsValidity(t *testing.T) {
	e := newEnv(t)
	ver, err := e.m.st.Zone(e.ctx, "z1")
	if err != nil {
		t.Fatal(err)
	}
	e.m.snaps.mu.Lock()
	e.m.snaps.entries["z1"] = snapEntry{version: ver.Version, validUntil: e.m.Now() - 1, line: []byte("stale\n")}
	e.m.snaps.mu.Unlock()
	line, _, err := e.m.snapshotLine(e.ctx, "z1")
	if err != nil {
		t.Fatal(err)
	}
	if string(line) == "stale\n" {
		t.Fatal("expired snapshot served")
	}
}

// Reference rule: a route table row gives a default gateway; it protects new blocks at once and existing blocks
// only after the second successful read.
func TestGatewayProtectsExistingBlocksAfterTwoReads(t *testing.T) {
	e := newEnv(t)
	route := "Iface\tDestination\tGateway\tFlags\tRefCnt\tUse\tMetric\tMask\n" +
		"eth0\t00000000\t01D8B85D\t0003\t0\t0\t0\t00000000\n"
	e.m.readOwn = func() (ownRaw, error, error) { return ownRaw{routeV4: route}, nil, nil }
	gw := netip.MustParseAddr("93.184.216.1")
	if added := e.m.readOwnAddrs(); len(added) != 0 {
		t.Fatalf("first read adjusts existing blocks: %v", added)
	}
	reason, ok, err := e.m.Protection(e.ctx, "z1", netip.PrefixFrom(gw, 32), true)
	if err != nil || !ok || reason != ReasonOwnAddress {
		t.Fatalf("new blocks after first read: %q %v %v", reason, ok, err)
	}
	if _, ok, _ := e.m.Protection(e.ctx, "z1", netip.PrefixFrom(gw, 32), false); ok {
		t.Fatal("gateway adjusts existing blocks after one read")
	}
	if added := e.m.readOwnAddrs(); len(added) != 1 || added[0] != netip.PrefixFrom(gw, 32) {
		t.Fatalf("second read: added %v", added)
	}
	if _, ok, _ := e.m.Protection(e.ctx, "z1", netip.PrefixFrom(gw, 32), false); !ok {
		t.Fatal("gateway does not protect existing blocks after two reads")
	}
}

// A failed read keeps the last set and is not one of the two readings: the first and the third read are the two
// successful ones, so the gateway is confirmed by the third.
func TestFailedOwnReadIsNotAReading(t *testing.T) {
	e := newEnv(t)
	route := "h\neth0\t00000000\t01D8B85D\t0003\t0\t0\t0\t00000000\n"
	calls := 0
	e.m.readOwn = func() (ownRaw, error, error) {
		calls++
		if calls == 2 {
			return ownRaw{}, nil, errors.New("routes unreadable")
		}
		return ownRaw{routeV4: route}, nil, nil
	}
	e.m.readOwnAddrs()
	if added := e.m.readOwnAddrs(); len(added) != 0 {
		t.Fatalf("failed read counted: %v", added)
	}
	if got := e.m.readOwnAddrs(); len(got) != 1 {
		t.Fatalf("second successful read did not confirm the gateway: %v", got)
	}
}

func TestOwnAddressParsing(t *testing.T) {
	// Default route via 192.168.2.1 (little-endian hex); a non-default row and a zero gateway are ignored.
	v4 := "h\neth0\t00000000\t0102A8C0\t0003\t0\t0\t0\t00000000\n" +
		"eth0\tC0A80100\t00000000\t0001\t0\t0\t0\tFFFFFF00\n" +
		"eth0\t00000000\t00000000\t0003\t0\t0\t0\t00000000\n"
	if got := parseRouteV4(v4); len(got) != 1 || got[0] != netip.MustParseAddr("192.168.2.1") {
		t.Fatalf("v4 gateways = %v", got)
	}
	v6 := "00000000000000000000000000000000 00 00000000000000000000000000000000 00 fe800000000000000000000000000001 00000400 00000001 00000000 00000003 eth0\n" +
		"00000000000000000000000000000000 00 00000000000000000000000000000000 00 20010db8000000000000000000000001 00000400 00000001 00000000 00000003 eth0\n"
	if got := parseRouteV6(v6); len(got) != 2 {
		t.Fatalf("v6 next hops = %v", got)
	}
	// Loopback, link-local and unspecified are left out; a mapped address is the IPv4 host, listed once.
	ips := []netip.Addr{netip.MustParseAddr("127.0.0.1"), netip.MustParseAddr("::ffff:10.0.0.5"),
		netip.MustParseAddr("fe80::1"), netip.MustParseAddr("2001:db8::1"), netip.MustParseAddr("10.0.0.5"),
		netip.MustParseAddr("0.0.0.0")}
	got := hostNets(ips)
	if len(got) != 2 || got[0] != netip.MustParsePrefix("10.0.0.5/32") || got[1] != netip.MustParsePrefix("2001:db8::1/128") {
		t.Fatalf("host nets = %v", got)
	}
}

// Metrics on loopback answer without a token and with the exposition format.
func TestMetricsEndpointLive(t *testing.T) {
	e := newEnv(t)
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(e.ctx)
	defer cancel()
	done := make(chan error, 1)
	go func() { done <- e.m.ServeMetrics(ctx, ln) }()
	resp, err := http.Get("http://" + ln.Addr().String() + "/metrics")
	if err != nil {
		t.Fatal(err)
	}
	body, _ := io.ReadAll(resp.Body)
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusOK || !strings.Contains(string(body), "# TYPE swarmblock_enforcer_alarms_total counter") {
		t.Fatalf("metrics: %d %q", resp.StatusCode, string(body)[:min(len(body), 120)])
	}
	cancel()
	if err := <-done; err != nil {
		t.Fatal(err)
	}
}

// A listener that is not on loopback is refused unless it is in admin_networks and a token is configured; then
// requests need the token.
func TestMetricsOffLoopbackNeedsAdminNetworkAndToken(t *testing.T) {
	e := newEnv(t)
	inner, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer inner.Close()
	remote := &remoteAddrListener{Listener: inner, addr: &net.TCPAddr{IP: net.ParseIP("10.1.2.3"), Port: 9464}}
	if err := e.m.ServeMetrics(e.ctx, remote); err == nil || !strings.Contains(err.Error(), "metrics_token_file") {
		t.Fatalf("no token file: %v", err)
	}
	dir := t.TempDir()
	tok := filepath.Join(dir, "metrics.token")
	if err := os.WriteFile(tok, []byte("s3cret-token\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	e.m.cfg.MetricsTokenFile = tok
	if err := e.m.ServeMetrics(e.ctx, remote); err == nil || !strings.Contains(err.Error(), "admin_networks") {
		t.Fatalf("not in admin networks: %v", err)
	}
	e.m.adminNet = []netip.Prefix{netip.MustParsePrefix("10.0.0.0/8")}
	ctx, cancel := context.WithCancel(e.ctx)
	defer cancel()
	done := make(chan error, 1)
	go func() { done <- e.m.ServeMetrics(ctx, remote) }()
	url := "http://" + inner.Addr().String() + "/metrics"
	resp, err := http.Get(url)
	if err != nil {
		t.Fatal(err)
	}
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("without token: %d, want 401", resp.StatusCode)
	}
	req, _ := http.NewRequest(http.MethodGet, url, nil)
	req.Header.Set("Authorization", "Bearer s3cret-token")
	resp, err = http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("with token: %d", resp.StatusCode)
	}
	cancel()
	<-done
}

type remoteAddrListener struct {
	net.Listener
	addr net.Addr
}

func (l *remoteAddrListener) Addr() net.Addr { return l.addr }

// Per address at most maxConnsPerAddr connections are accepted; the next one is closed.
func TestListenerLimitsConnectionsPerAddress(t *testing.T) {
	inner, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer inner.Close()
	l := newLimitedListener(inner)
	accepted := make(chan net.Conn, maxConnsPerAddr+1)
	go func() {
		for {
			c, err := l.Accept()
			if err != nil {
				return
			}
			accepted <- c
		}
	}()
	var dialed []net.Conn
	for i := 0; i < maxConnsPerAddr+1; i++ {
		c, err := net.Dial("tcp", inner.Addr().String())
		if err != nil {
			t.Fatal(err)
		}
		dialed = append(dialed, c)
	}
	defer func() {
		for _, c := range dialed {
			_ = c.Close()
		}
	}()
	for i := 0; i < maxConnsPerAddr; i++ {
		select {
		case <-accepted:
		case <-time.After(5 * time.Second):
			t.Fatalf("connection %d not accepted", i)
		}
	}
	// The refused connection is closed by the listener: the client reads end of file.
	_ = dialed[maxConnsPerAddr].SetReadDeadline(time.Now().Add(5 * time.Second))
	if _, err := dialed[maxConnsPerAddr].Read(make([]byte, 1)); !errors.Is(err, io.EOF) {
		t.Fatalf("refused connection: %v, want EOF", err)
	}
	if len(accepted) != 0 {
		t.Fatalf("%d extra connections accepted", len(accepted))
	}
}

// SetZonePolicy stores a valid policy, refuses an invalid one and audits the change.
func TestSetZonePolicy(t *testing.T) {
	e := newEnv(t)
	pol := testPolicy(t)
	pol.MaxTrust = pol.MaxTrust / 2
	if err := e.m.SetZonePolicy(e.ctx, admin(), "z1", pol); err != nil {
		t.Fatalf("valid policy: %v", err)
	}
	row, err := e.m.st.Zone(e.ctx, "z1")
	if err != nil {
		t.Fatal(err)
	}
	if got, _ := scoring.ParsePolicy(row.Policy); got.MaxTrust != pol.MaxTrust {
		t.Fatalf("stored max trust %v, want %v", got.MaxTrust, pol.MaxTrust)
	}
	if n := e.auditCount(t, "zone.policy"); n != 1 {
		t.Fatalf("audit events = %d, want 1", n)
	}
	bad := pol
	bad.MaxTrust = -1
	if err := e.m.SetZonePolicy(e.ctx, admin(), "z1", bad); !errors.Is(err, ErrInvalid) {
		t.Fatalf("invalid policy: %v, want invalid", err)
	}
	if err := e.m.SetZonePolicy(e.ctx, operator(), "z1", pol); !errors.Is(err, ErrForbidden) {
		t.Fatalf("operator: %v, want forbidden", err)
	}
}

// A scenario package that was changed after signing does not verify, even with the right key.
func TestScenarioPackageTamperingIsDetected(t *testing.T) {
	e := newEnv(t)
	src := readRepoFile(t, "../../scenarios/default.toml")
	signed, err := SignScenarioSource(e.keys, src, 3, e.m.Now())
	if err != nil {
		t.Fatal(err)
	}
	signed.Payload = append([]byte{}, signed.Payload...)
	signed.Payload[len(signed.Payload)/2] ^= 0x01
	if _, err := VerifyScenarioPackage(e.keys.Public(), signed); err == nil {
		t.Fatal("changed package verified")
	}
}

// A dry-run switch reaches a running stream as a control frame, without waiting for the next refresh.
func TestDryRunChangeReachesRunningStream(t *testing.T) {
	e := newEnv(t)
	c := e.enroll("z1", store.KindClient)
	ch, stop, err := e.stream(c, "0")
	if err != nil {
		t.Fatal(err)
	}
	defer stop()
	// The first frames are the snapshot and the control frame; wait for the control frame with the switch off.
	nextMsg(t, ch)
	if err := e.m.SetZoneDryRun(e.ctx, operator(), "z1", wire.DryRun{Enabled: true}); err != nil {
		t.Fatal(err)
	}
	deadline := time.After(10 * time.Second)
	for {
		select {
		case msg, ok := <-ch:
			if !ok {
				t.Fatal("stream ended")
			}
			if msg.Control == nil {
				continue
			}
			var ctl wire.Control
			if err := json.Unmarshal(msg.Control.Payload, &ctl); err != nil {
				t.Fatal(err)
			}
			if ctl.ZoneDry.Enabled {
				return
			}
		case <-deadline:
			t.Fatal("dry-run change did not reach the running stream")
		}
	}
}
