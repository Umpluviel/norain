package app

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"norain.local/norain/internal/nrp"
	"norain.local/norain/internal/proto"
)

func TestOverviewLaunchDefaults(t *testing.T) {
	home := filepath.Join(t.TempDir(), "实验 目录")
	if err := os.Mkdir(home, 0700); err != nil {
		t.Fatal(err)
	}
	for _, role := range []string{"C1", "S1"} {
		var raw bytes.Buffer
		var result Result
		if code := Render(&raw, role, []string{"monitor", "overview", "--home", home, "--json"}); code != 0 || json.Unmarshal(raw.Bytes(), &result) != nil || result["network_io"] != false || result["nrp"].(Result)["state"] != "stopped" {
			t.Fatalf("%s overview failed: %s", role, raw.String())
		}
	}
	for _, open := range []bool{true, false} {
		args := []string{"gui", "--home", home, "--dry-run", "--json"}
		if !open {
			args = append(args, "--no-open")
		}
		out, err := Execute("C1", args)
		if err != nil || out["open_browser"] != open || out["listen"] != "127.0.0.1:0" || out["network_io"] != false {
			t.Fatalf("preview %v: %v", out, err)
		}
		if _, err := Execute("S1", args); err == nil || err.Error() != "MODULE_DISABLED" {
			t.Fatalf("unexpected server GUI default: %v", err)
		}
	}
}

func TestOverviewCounters(t *testing.T) {
	home := t.TempDir()
	write := func(name, text string) {
		t.Helper()
		if err := os.WriteFile(filepath.Join(home, name), []byte(text), 0600); err != nil {
			t.Fatal(err)
		}
	}
	write("proxy-runtime.json", `{"listen":"private","allow":["private"],"active_connections":0,"bytes_tx":10,"bytes_rx":12}`)
	write("forward-runtime.json", `{"instance":"private","updated_at":"`+time.Now().UTC().Format(time.RFC3339Nano)+`","listen":"private","remote_endpoint":"private","last_error":"private","active":2,"bytes_sent":17,"bytes_received":20}`)
	out, err := Execute("C1", []string{"monitor", "overview", "--home", home})
	if err != nil {
		t.Fatal(err)
	}
	b, err := json.Marshal(out)
	if err != nil || strings.Contains(string(b), "private") || strings.Contains(string(b), filepath.Base(home)) {
		t.Fatalf("unexpected output %s, %v", b, err)
	}
	check := func(channel overviewChannel, active, sent, received uint64) {
		t.Helper()
		if channel.State != "running" || channel.Active == nil || *channel.Active != active || channel.Sent == nil || *channel.Sent != sent || channel.Received == nil || *channel.Received != received {
			t.Fatalf("unexpected channel %#v", channel)
		}
	}
	check(out["proxy"].(overviewChannel), 0, 10, 12)
	check(out["forward"].(overviewChannel), 2, 17, 20)
	check(exitChannel(Result{"enabled": true, "active": 3, "bytes_in": 4, "bytes_out": 5}, ""), 3, 5, 4)
	if exitChannel(nil, "").State != "unknown" || exitChannel(Result{"enabled": false}, "").State != "disabled" {
		t.Fatal("exit state unavailable")
	}
	if out["network_io"] != false || out["nrp"].(Result)["state"] != "stopped" {
		t.Fatalf("unexpected node %+v", out)
	}
	old := time.Now().Add(-time.Minute)
	if err := os.Chtimes(filepath.Join(home, "proxy-runtime.json"), old, old); err != nil {
		t.Fatal(err)
	}
	write("forward-runtime.json", `{"instance":"private","listen":"private","active":42,"updated_at":"2000-01-01T00:00:00Z"}`)
	out = monitorOverview("C1", home, false)
	for _, name := range []string{"proxy", "forward"} {
		if c := out[name].(overviewChannel); c.State != "unknown" || c.Active != nil || c.Sent != nil || c.Received != nil || len(c.Paths) > 0 {
			t.Fatalf("stale %s: %+v", name, out)
		}
	}
	write("forward-runtime.json", `{"listen":"private","active":-1}`)
	write("proxy-runtime.json", `{"listen":"private"}`)
	out = monitorOverview("C1", home, false)
	if out["forward"].(overviewChannel).State != "unknown" || out["proxy"].(overviewChannel).Active != nil {
		t.Fatal("invalid counts exposed as zero")
	}
	write("modules.json", `{"monitor":false}`)
	if _, err := Execute("C1", []string{"monitor", "overview", "--home", home}); err == nil || err.Error() != "MODULE_DISABLED" {
		t.Fatalf("module guard: %v", err)
	}
}

func TestOverviewLoopback(t *testing.T) {
	root := filepath.Join(t.TempDir(), "lab")
	if _, err := Execute("S1", []string{"lab", "init", "--home", root, "--yes"}); err != nil {
		t.Fatal(err)
	}
	home := filepath.Join(root, "C1")
	n, err := nrp.Load(home)
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	ready := make(chan nrp.Address, 1)
	done := make(chan error, 1)
	go func() { done <- nrp.Serve(ctx, n, 0, func(a nrp.Address) { ready <- a }) }()
	select {
	case <-ready:
	case err := <-done:
		t.Fatal(err)
	case <-time.After(15 * time.Second):
		t.Fatal("node not ready")
	}
	for _, tc := range []struct {
		dry   bool
		state string
	}{{true, "unknown"}, {false, "running"}} {
		args := []string{"monitor", "overview", "--home", home}
		if tc.dry {
			args = append(args, "--dry-run")
		}
		out, err := Execute("C1", args)
		if err != nil || out["network_io"] != !tc.dry || out["nrp"].(Result)["state"] != tc.state {
			t.Fatalf("dry=%v: %+v, %v", tc.dry, out, err)
		}
	}
	cancel()
	if err := <-done; err != nil {
		t.Fatal(err)
	}
	if state := monitorOverview("C1", home, false)["nrp"].(Result)["state"]; state != "stopped" {
		t.Fatal(state)
	}
	if err := nrp.Save(filepath.Join(home, "runtime.json"), nrp.Address{Device: n.Device, Host: "192.0.2.1", Port: 1234}); err != nil {
		t.Fatal(err)
	}
	out := monitorOverview("C1", home, false)
	if out["network_io"] != false || out["nrp"].(Result)["state"] != "unknown" {
		t.Fatalf("non-loopback runtime %+v", out)
	}
}

// Exercise the real forward heartbeat while a CONNECT stream is still open.
// Different payload sizes catch accidentally swapped TX and RX counters.
func TestOverviewForwardSession(t *testing.T) {
	home := t.TempDir()
	ctx, cancel := context.WithTimeout(t.Context(), 15*time.Second)
	defer cancel()
	ln, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	target := ln.Addr().String()
	srv, err := proto.NewServer(proto.Options{Protocol: proto.ProtocolHTTP, Listen: "127.0.0.1:0", Allow: []string{target}})
	if err != nil {
		t.Fatal(err)
	}
	ready := make(chan string, 1)
	done := make(chan error, 2)
	started := func(addr string) { ready <- addr }
	next := func() string {
		t.Helper()
		select {
		case addr := <-ready:
			return addr
		case e := <-done:
			t.Fatalf("service stopped early: %v", e)
		case <-ctx.Done():
			t.Fatal(ctx.Err())
		}
		return ""
	}
	go func() { done <- srv.Serve(ctx, started) }()
	p, err := planForward("C1", map[string]string{"--home": home, "--protocol": "http", "--listen": "127.0.0.1:0", "--endpoint": next(), "--allow": target})
	if err != nil {
		t.Fatal(err)
	}
	go func() { _, e := p.serve(ctx, started); done <- e }()
	conn, err := proto.Dial(ctx, proto.DialOptions{Protocol: "http", Endpoint: next(), Target: target, Timeout: 4 * time.Second})
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	deadline, _ := ctx.Deadline()
	conn.SetDeadline(deadline)
	ln.(*net.TCPListener).SetDeadline(deadline)
	peer, err := ln.Accept()
	if err != nil {
		t.Fatal(err)
	}
	defer peer.Close()
	peer.SetDeadline(deadline)
	transfer := func(src, dst net.Conn, text string) {
		t.Helper()
		if _, err := io.WriteString(src, text); err != nil {
			t.Fatal(err)
		}
		buf := make([]byte, len(text))
		if _, err := io.ReadFull(dst, buf); err != nil || string(buf) != text {
			t.Fatalf("read %q: %v", buf, err)
		}
	}
	transfer(conn, peer, "ping")
	transfer(peer, conn, "reply")
	wait := func(active uint64) {
		t.Helper()
		for {
			out, err := Execute("C1", []string{"monitor", "overview", "--home", home})
			if err != nil {
				t.Fatal(err)
			}
			f := out["forward"].(overviewChannel)
			if f.State == "running" && f.Active != nil && *f.Active == active && f.Sent != nil && *f.Sent == 4 && f.Received != nil && *f.Received == 5 {
				status, err := Execute("C1", []string{"monitor", "status", "--home", home})
				if err != nil {
					t.Fatal(err)
				}
				stats, ok := status["forward"].(Result)["stats"].(forwardRuntime)
				if !ok || stats.Active != int64(active) || stats.BytesSent != 4 || stats.BytesReceived != 5 {
					t.Fatalf("legacy mismatch %+v", stats)
				}
				return
			}
			select {
			case <-ctx.Done():
				t.Fatalf("no matching heartbeat for active=%d: %+v", active, f)
			case <-time.After(50 * time.Millisecond):
			}
		}
	}
	wait(1)
	conn.Close()
	peer.Close()
	wait(0)
	cancel()
	for range 2 {
		select {
		case e := <-done:
			if e != nil {
				t.Fatal(e)
			}
		case <-time.After(8 * time.Second):
			t.Fatal("shutdown timed out")
		}
	}
	if monitorOverview("C1", home, false)["forward"].(overviewChannel).State != "stopped" {
		t.Fatal("forward did not stop")
	}
}
