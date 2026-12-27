//go:build windows || linux

package app

import (
	"bufio"
	"bytes"
	"context"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"norain.local/norain/internal/config"
	"norain.local/norain/internal/nrp"
)

func TestApplicationDNSRouting(t *testing.T) {
	if fixture := os.Getenv("NORAIN_APP_DNS_FIXTURE"); fixture != "" {
		ap, err := net.ResolveTCPAddr("tcp4", fixture)
		if err != nil || !ap.IP.IsLoopback() {
			t.Fatal("invalid fixture")
		}
		c, err := net.DialTCP("tcp4", nil, ap)
		if err != nil {
			t.Fatal(err)
		}
		defer c.Close()
		c.SetDeadline(time.Now().Add(90 * time.Second))
		reader := bufio.NewReader(c)
		for {
			var proxy, host string
			var port, status int
			var socks bool
			_, err := fmt.Fscan(reader, &proxy, &host, &port, &socks, &status)
			if err == io.EOF {
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			routeRequest(t, proxy, host, port, socks, status)
			if _, err := fmt.Fprintln(c, "OK"); err != nil {
				t.Fatal(err)
			}
		}
	}
	exe, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	type child struct {
		cmd    *exec.Cmd
		conn   *net.TCPConn
		reader *bufio.Reader
		output bytes.Buffer
	}
	var children [2]*child
	ctx, cancel := context.WithTimeout(t.Context(), 100*time.Second)
	defer cancel()
	for i := range children {
		l, err := net.ListenTCP("tcp4", &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1)})
		if err != nil {
			t.Fatal(err)
		}
		x := &child{}
		children[i] = x
		x.cmd = exec.CommandContext(ctx, exe, "-test.run=^TestApplicationDNSRouting$", "-test.count=1")
		x.cmd.Env = []string{"NORAIN_APP_DNS_FIXTURE=" + l.Addr().String(), "GOMAXPROCS=1"}
		if runtime.GOOS == "windows" {
			x.cmd.Env = append(x.cmd.Env, "SystemRoot="+os.Getenv("SystemRoot"))
		}
		x.cmd.Stdout = &x.output
		x.cmd.Stderr = &x.output
		if err := x.cmd.Start(); err != nil {
			l.Close()
			t.Fatal(err)
		}
		t.Cleanup(func() {
			if x.conn != nil {
				x.conn.Close()
			}
			if x.cmd.ProcessState == nil {
				x.cmd.Process.Kill()
				x.cmd.Wait()
			}
		})
		l.SetDeadline(time.Now().Add(15 * time.Second))
		x.conn, err = l.AcceptTCP()
		l.Close()
		if err != nil {
			t.Fatal(err)
		}
		x.conn.SetDeadline(time.Now().Add(80 * time.Second))
		x.reader = bufio.NewReader(x.conn)
		if verifyProcess == nil || !verifyProcess(x.conn, x.cmd.Process.Pid, filepath.Base(exe)) {
			if os.Getenv("NORAIN_DISPOSABLE") == "1" {
				t.Skip("requires module-enabled process-owner guest")
			}
			t.Fatal("cannot verify child TCP owner")
		}
	}
	local, exit := newRouteDNS(t, false, "nrp-route"), newRouteDNS(t, true)
	var hits atomic.Int32
	origin := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { hits.Add(1); fmt.Fprint(w, "reply "+r.Host) }))
	defer origin.Close()
	ip := origin.Listener.Addr().String()
	_, port, _ := net.SplitHostPort(ip)
	number, _ := strconv.Atoi(port)
	root := filepath.Join(t.TempDir(), "lab")
	run(t, "S1", 0, "lab", "init", "--home", root, "--yes")
	policy := nrp.TCPPolicy{Allow: map[string][]string{"C1": {"nrp-route.test:" + port, ip}}, Routes: []string{"1 proxy:S1 nrp-route.test " + port, "1 proxy:S1 127.0.0.1 " + port}, DNS: []string{". udp://" + exit.address}}
	server, sAddr := c17Node(t, filepath.Join(root, "S1"), policy)
	client, cAddr := c17Node(t, filepath.Join(root, "C1"), nrp.TCPPolicy{})
	call := func(n *nrp.Node, a nrp.Address, o nrp.Object) nrp.Object {
		t.Helper()
		v, e := nrp.Call(n, a, o)
		if e != nil {
			t.Fatal(e)
		}
		return v
	}
	call(client, cAddr, nrp.Object{"action": "connect", "locator": fmt.Sprintf("S1@127.0.0.1:%d", sAddr.Port)})
	g := call(client, cAddr, nrp.Object{"action": "request_send", "target": "S1", "grant_action": "tcp_connect", "ttl_seconds": 300})
	grantID := g["grant"].(map[string]any)["id"]
	call(server, sAddr, nrp.Object{"action": "grant_approve", "id": grantID})
	v := config.Defaults()
	v["features.proxy"] = true
	v["policy.default"] = "deny"
	v["policy.preset"] = "global"
	v["policy.exit"] = "S1"
	v["policy.processes"] = []string{fmt.Sprintf("browser %d %s", children[0].cmd.Process.Pid, filepath.Base(exe)), fmt.Sprintf("download %d %s", children[1].cmd.Process.Pid, filepath.Base(exe))}
	v["policy.dns"] = []string{". udp://" + local.address}
	v["policy.routes"] = []string{"1 direct nrp-route.test " + port + " app:browser", "1 direct 127.0.0.1 " + port + " app:browser", "0 block denied.test " + port}
	file := filepath.Join(root, "applications.toml")
	if err := config.SaveTOML(file, v); err != nil {
		t.Fatal(err)
	}
	opts := map[string]string{"--listen": "127.0.0.1:0", "--protocol": "nrp", "--endpoint": "S1", "--home": client.Home, "--allow": strings.Join([]string{ip, "nrp-route.test:" + port, "denied.test:" + port}, ","), "--config": file}
	p, err := planForward("C1", opts)
	if err != nil {
		t.Fatal(err)
	}
	udp := map[string]string{}
	for k, v := range opts {
		udp[k] = v
	}
	udp["--udp"] = "true"
	udp["--transport"] = "quic"
	if _, err := planForward("C1", udp); err == nil {
		t.Fatal("process restriction accepted on UDP")
	}
	ready := make(chan string, 1)
	done := make(chan error, 1)
	proxyCtx, stop := context.WithCancel(ctx)
	go func() { _, e := servePlannedForward(proxyCtx, "C1", opts, p, func(a string) { ready <- a }); done <- e }()
	t.Cleanup(func() {
		stop()
		select {
		case e := <-done:
			if e != nil {
				t.Error(e)
			}
		case <-time.After(10 * time.Second):
			t.Error("proxy shutdown")
		}
	})
	var proxy string
	select {
	case proxy = <-ready:
	case e := <-done:
		t.Fatal(e)
	case <-time.After(15 * time.Second):
		t.Fatal("proxy startup")
	}
	// The same executable in the unregistered parent must be rejected before
	// receiving even the SOCKS method handshake. It cannot claim a label.
	unowned, err := net.DialTimeout("tcp4", proxy, 3*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	unowned.SetDeadline(time.Now().Add(3 * time.Second))
	unowned.Write([]byte{5, 1, 0})
	var b [1]byte
	n, e := unowned.Read(b[:])
	unowned.Close()
	if n != 0 || e == nil || hits.Load() != 0 || local.queries.Load()+exit.queries.Load() != 0 {
		t.Fatal("unregistered parent accepted")
	}
	request := func(i int, host string, socks bool, status int) {
		t.Helper()
		x := children[i]
		if _, err := fmt.Fprintln(x.conn, proxy, host, number, socks, status); err != nil {
			t.Fatal(err)
		}
		line, err := x.reader.ReadString('\n')
		if err != nil || line != "OK\n" {
			t.Fatalf("child %d response %q %v", i, line, err)
		}
	}
	for _, socks := range []bool{false, true} {
		for i, label := range []string{"browser", "download"} {
			l, e, h := local.queries.Load(), exit.queries.Load(), hits.Load()
			request(i, "nrp-route.test", socks, 200)
			wantLocal, wantExit := int32(2), int32(0)
			actual, dns := "direct", "client-configured"
			if i == 1 {
				wantLocal, wantExit = 0, 2
				actual, dns = "S1", "exit"
			}
			st := p.options.Stats.Snapshot()
			if local.queries.Load()-l != wantLocal || exit.queries.Load()-e != wantExit || hits.Load()-h != 1 || st.Routing == nil || st.Routing.Application != label || st.Routing.ActualExit != actual || st.Routing.DNS != dns || st.Routing.State != "connected" {
				t.Fatalf("%s DNS %d/%d hits %d stats %+v", label, local.queries.Load()-l, exit.queries.Load()-e, hits.Load()-h, st.Routing)
			}
			l, e = local.queries.Load(), exit.queries.Load()
			request(i, "denied.test", socks, 403)
			st = p.options.Stats.Snapshot()
			if local.queries.Load() != l || exit.queries.Load() != e || st.Routing == nil || st.Routing.State != "blocked" || st.Routing.ActualExit != "" || st.Routing.DNS != "none" {
				t.Fatal("blocked request resolved or reported a successful exit")
			}
		}
	}
	call(server, sAddr, nrp.Object{"action": "grant_revoke", "id": grantID})
	l, exitQueries := local.queries.Load(), exit.queries.Load()
	request(1, "nrp-route.test", false, 403)
	if local.queries.Load() != l || exit.queries.Load() != exitQueries {
		t.Fatal("revoked exit queried DNS or fell back locally")
	}
	s := p.options.Stats.Snapshot()
	if s.Paths["direct"].Connected != 2 || s.Paths["nrp"].Connected != 2 || s.Denied != 6 || hits.Load() != 4 {
		t.Fatalf("accounting %+v hits=%d", s, hits.Load())
	}
	for _, x := range children {
		x.conn.Close()
		if e := x.cmd.Wait(); e != nil {
			t.Fatalf("child: %v %s", e, x.output.String())
		}
	}
	t.Logf("same-target applications=2 direct=2 exit=2 denied=6 client_DNS=%d exit_DNS=%d hits=%d no-fallback=true", local.queries.Load(), exit.queries.Load(), hits.Load())
}

func TestApplicationRouteExplain(t *testing.T) {
	v := config.Defaults()
	v["policy.processes"] = []string{"browser 12345 browser.exe", "download 12346 download.exe"}
	v["policy.preset"] = "global"
	v["policy.exit"] = "S1"
	v["policy.routes"] = []string{"1 direct example.test 443 app:browser", "0 block denied.test 443"}
	v["policy.dns"] = []string{". udp://127.0.0.1:1"} // No listener: explaining must perform zero I/O.
	path := filepath.Join(t.TempDir(), "apps.toml")
	if err := config.SaveTOML(path, v); err != nil {
		t.Fatal(err)
	}
	for app, want := range map[string]string{"browser": "direct", "download": "proxy"} {
		out, err := Execute("C1", []string{"route", "explain", "example.test:443", "--config", path, "--application", app})
		if err != nil || out["action"] != want || out["network_io"] != false || out["actual_exit"] != "unknown" {
			t.Fatalf("%v %v", out, err)
		}
		out, err = dnsCommand(t.Context(), []string{"decide", "--config", path, "--target", "example.test:443", "--application", app})
		if err != nil || out["action"] != want {
			t.Fatalf("DNS decide %v %v", out, err)
		}
	}
	if _, err := Execute("C1", []string{"route", "explain", "example.test:443", "--config", path}); err == nil {
		t.Fatal("ambiguous app accepted")
	}
	if _, err := dnsCommand(t.Context(), []string{"decide", "--config", path, "--target", "example.test:443", "--application", "unknown"}); err == nil {
		t.Fatal("unknown app accepted")
	}
	if _, err := Execute("C1", []string{"route", "explain", "example.test:0", "--config", path, "--application", "browser"}); err == nil {
		t.Fatal("invalid address accepted as a legacy device")
	}
}
