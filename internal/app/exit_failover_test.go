package app

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"norain.local/norain/internal/nrp"
)

func TestExitPairValidation(t *testing.T) {
	run := func(extra string) (Result, error) {
		return Execute("C1", strings.Fields("proxy forward --protocol nrp --endpoint S1 --allow public --dry-run "+extra))
	}
	for _, bad := range []string{"--on-failure unknown", "--on-failure backup", "--on-failure block --backup-exit S2", "--backup-exit S2", "--on-failure backup --backup-exit S1", "--on-failure backup --backup-exit S2 --fail-after 0", "--on-failure backup --backup-exit S2 --recover-after 3601", "--on-failure backup --backup-exit S2 --transport auto", "--on-failure backup --backup-exit S2 --udp", "--on-failure backup --backup-exit S2 --profile x"} {
		if _, err := run(bad); err == nil {
			t.Error(bad)
		}
	}
	if _, e := run("--on-failure block"); e != nil {
		t.Fatal(e)
	}
	v, e := run("--on-failure backup --backup-exit S2")
	if e != nil {
		t.Fatal(e)
	}
	s := v["failover"].(*ExitSelection)
	if s.FailAfter != 5 || s.RecoverAfter != 30 || v["network_io"] != false {
		t.Fatal(v)
	}
}

func TestExitPairStability(t *testing.T) {
	p := &exitPair{status: ExitSelection{Primary: "a", Backup: "b", FailAfter: 3, RecoverAfter: 2}}
	now := time.Now()
	var denied error
	check := func(sec int, err error, state, selected string, n uint64) {
		t.Helper()
		p.sample(now.Add(time.Duration(sec)*time.Second), err, func() error { return denied }, 0)
		v := p.snapshot()
		if v.State != state || v.Selected != selected || v.Switches != n {
			t.Fatalf("at %d: %+v", sec, v)
		}
	}
	down := nrp.ErrExitOffline
	check(0, down, "blocked", "", 0)
	check(1, nil, "primary", "a", 0)
	check(2, down, "waiting", "", 0)
	check(4, nil, "primary", "a", 0)
	check(5, down, "waiting", "", 0)
	check(60, down, "waiting", "", 0)
	denied = errors.New("GRANT_REQUIRED")
	check(63, down, "blocked", "", 0)
	denied = nil
	check(64, down, "backup", "b", 1)
	check(65, nil, "recovering", "b", 1)
	check(66, down, "backup", "b", 1)
	check(67, nil, "recovering", "b", 1)
	check(69, nil, "primary", "a", 2)
	for i, reason := range []string{"LOCAL_NODE_UNAVAILABLE", "EXIT_HANDSHAKE_FAILED", "IDENTITY_MISMATCH", "GRANT_REQUIRED", "POLICY_DENIED", "TARGET_UNAVAILABLE"} {
		sec := 70 + i*10
		check(sec, nil, "primary", "a", 2)
		check(sec+1, down, "waiting", "", 2)
		check(sec+3, errors.New(reason), "blocked", "", 2)
		check(sec+7, down, "blocked", "", 2)
	}
}

type pairPeer struct {
	owner, desk *nrp.Node
	addr        nrp.Address
	stop        func()
	grant       any
	restart     func() (nrp.Address, func())
}

func newPairPeer(t *testing.T, id string, allow ...string) pairPeer {
	t.Helper()
	root := t.TempDir()
	must := func(e error) {
		t.Helper()
		if e != nil {
			t.Fatal(e)
		}
	}
	call := func(n *nrp.Node, a nrp.Address, r nrp.Object) nrp.Object {
		t.Helper()
		v, e := nrp.Call(n, a, r)
		must(e)
		return v
	}
	policy := nrp.TCPPolicy{Allow: map[string][]string{"desk": allow}}
	start := func(owner *nrp.Node, port int) (nrp.Address, func()) {
		t.Helper()
		ctx, cancel := context.WithCancel(t.Context())
		ready, done := make(chan nrp.Address, 1), make(chan error, 1)
		go func() {
			done <- nrp.ServeHostTCP(ctx, owner, nrp.Host, port, func(a nrp.Address) { ready <- a }, policy)
		}()
		stop := func() {
			if ctx.Err() == nil {
				cancel()
				must(<-done)
			}
		}
		t.Cleanup(stop)
		select {
		case a := <-ready:
			return a, stop
		case e := <-done:
			cancel()
			t.Fatal(e)
		case <-time.After(5 * time.Second):
			cancel()
			t.Fatal("start timeout")
		}
		panic("unreachable")
	}
	home := filepath.Join(root, id)
	_, e := nrp.CreateNetwork(home, id)
	must(e)
	n, e := nrp.Load(home)
	must(e)
	a, stop := start(n, 0)
	locator := fmt.Sprintf("%s@127.0.0.1:%d", id, a.Port)
	ticket := home + ".nri"
	ready, done := make(chan struct{}), make(chan error, 1)
	go func() {
		_, e := nrp.Invite(t.Context(), n, "desk", "127.0.0.1:0", locator, time.Minute, func(b []byte) error {
			if e := os.WriteFile(ticket, b, 0600); e != nil {
				return e
			}
			close(ready)
			return nil
		})
		done <- e
	}()
	select {
	case <-ready:
	case e := <-done:
		t.Fatal(e)
	case <-time.After(5 * time.Second):
		t.Fatal("invite timeout")
	}
	dir := home + "-desk"
	_, e = nrp.JoinNetwork(t.Context(), dir, ticket, false)
	must(e)
	must(<-done)
	desk, local := c17Node(t, dir, nrp.TCPPolicy{})
	call(desk, local, nrp.Object{"action": "connect", "locator": locator})
	g := call(desk, local, nrp.Object{"action": "request_send", "target": id, "grant_action": "tcp_connect", "ttl_seconds": 300})
	grant := g["grant"].(map[string]any)["id"]
	call(n, a, nrp.Object{"action": "grant_approve", "id": grant})
	return pairPeer{n, desk, a, stop, grant, func() (nrp.Address, func()) { return start(n, a.Port) }}
}

func pairWaiter(t *testing.T, home string) func(string, uint64) {
	return func(state string, n uint64) {
		t.Helper()
		for end := time.Now().Add(16 * time.Second); ; {
			v, e := readForwardRuntime(filepath.Join(home, "forward-runtime.json"))
			if e == nil && v.Failover != nil && v.Failover.State == state && v.Failover.Switches == n {
				t.Logf("%+v", v.Failover)
				return
			}
			if time.Now().After(end) {
				t.Fatalf("want %s, got %+v %v", state, v.Failover, e)
			}
			time.Sleep(25 * time.Millisecond)
		}
	}

}

func TestExitPairManagedNetworks(t *testing.T) {
	var hits atomic.Int32
	origin := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { hits.Add(1); fmt.Fprint(w, "reply "+r.Host) }))
	defer origin.Close()
	target := origin.Listener.Addr().String()
	host, ps, _ := net.SplitHostPort(target)
	port, _ := strconv.Atoi(ps)
	unused, e := net.Listen("tcp4", "127.0.0.1:0")
	if e != nil {
		t.Fatal(e)
	}
	dead := unused.Addr().String()
	deadPort := unused.Addr().(*net.TCPAddr).Port
	unused.Close()
	a, b := newPairPeer(t, "mainhub", target, dead), newPairPeer(t, "sparehub", target, dead)
	proxy, stop := c17Forward(t, a.desk.Home, target+","+dead, map[string]string{"--endpoint": a.owner.Device, "--backup-exit": b.owner.Device, "--backup-home": b.desk.Home, "--on-failure": "backup", "--fail-after": "2", "--recover-after": "2"})
	wait := pairWaiter(t, a.desk.Home)
	wait("primary", 0)
	routeRequest(t, proxy, host, port, false, 200)
	routeRequest(t, proxy, host, deadPort, true, 502)
	a.stop()
	wait("waiting", 0)
	routeRequest(t, proxy, host, port, false, 502)
	wait("backup", 1)
	routeRequest(t, proxy, host, port, true, 200)
	a.addr, a.stop = a.restart()
	wait("recovering", 1)
	routeRequest(t, proxy, host, port, false, 200)
	wait("primary", 2)
	routeRequest(t, proxy, host, port, false, 200)
	if _, err := nrp.Call(a.owner, a.addr, nrp.Object{"action": "grant_revoke", "id": a.grant}); err != nil {
		t.Fatal(err)
	}
	wait("blocked", 2)
	routeRequest(t, proxy, host, port, false, 403)
	a.stop()
	// The next sample must report an outage but remain locked after denial.
	for deadline := time.Now().Add(8 * time.Second); ; {
		v, e := readForwardRuntime(filepath.Join(a.desk.Home, "forward-runtime.json"))
		if e == nil && v.Failover != nil && v.Failover.Reason == "EXIT_OFFLINE" && v.Failover.State == "blocked" {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("lost authentication lock", v.Failover, e)
		}
		time.Sleep(50 * time.Millisecond)
	}
	stats := stop()
	if stats.Connected != 4 || stats.Exits["mainhub"].Connected != 2 || stats.Exits["sparehub"].Connected != 2 || stats.Paths["direct"].Connected != 0 || hits.Load() != 4 {
		t.Fatalf("unexpected replay or exit: %+v hits=%d", stats, hits.Load())
	}
}

func TestExitPairTLSAndLocalFailure(t *testing.T) {
	p := newPairPeer(t, "primary", "127.0.0.1:8080")
	x, e := nrp.NewExitClient(p.desk, "primary", "tcp")
	if e != nil {
		t.Fatal(e)
	}
	defer x.Close()
	if e = x.CheckTCPExit(t.Context()); e != nil {
		t.Fatal(e)
	}
	p.stop()
	wrong := httptest.NewUnstartedServer(http.NotFoundHandler())
	wrong.Listener.Close()
	wrong.Listener, e = net.Listen("tcp4", net.JoinHostPort(nrp.Host, strconv.Itoa(p.addr.Port)))
	if e != nil {
		t.Fatal(e)
	}
	wrong.StartTLS()
	defer wrong.Close()
	if e = x.CheckTCPExit(t.Context()); e == nil || e.Error() != "EXIT_HANDSHAKE_FAILED" {
		t.Fatal("wrong TLS peer counted as offline", e)
	}
	local, e := nrp.Load(p.desk.Home)
	if e != nil {
		t.Fatal(e)
	}
	local.Home = t.TempDir()
	y, e := nrp.NewExitClient(local, "primary", "tcp")
	if e != nil {
		t.Fatal(e)
	}
	defer y.Close()
	if e = y.CheckTCPExit(t.Context()); e == nil || e.Error() != "LOCAL_NODE_UNAVAILABLE" {
		t.Fatal("local service counted as offline", e)
	}
}

func TestExitPairRejectStaleProbe(t *testing.T) {
	p := &exitPair{status: ExitSelection{Primary: "a", Backup: "b", FailAfter: 1, RecoverAfter: 1}}
	check := func() error { return nil }
	now := time.Now()
	p.sample(now, nil, check, 0)
	p.reject("a", errors.New("GRANT_REQUIRED"))
	p.sample(now, nil, check, 0)
	p.sample(now.Add(time.Second), nrp.ErrExitOffline, check, 1)
	p.sample(now.Add(4*time.Second), nrp.ErrExitOffline, check, 1)
	if v := p.snapshot(); v.State != "blocked" || v.Switches != 0 {
		t.Fatal(v)
	}
	p.sample(now.Add(5*time.Second), nil, check, 1)
	if v := p.snapshot(); v.Selected != "a" {
		t.Fatal(v)
	}
}
