package desktop

import (
	"bytes"
	"context"
	"fmt"
	"io"
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"norain.local/norain/internal/app"
	"norain.local/norain/internal/nrp"
	"norain.local/norain/internal/proto"
)

func lab(t *testing.T) string {
	t.Helper()
	root := filepath.Join(t.TempDir(), "临时身份")
	if _, err := nrp.Init(root); err != nil {
		t.Fatal(err)
	}
	return root
}
func serve(t *testing.T, root, role string, opts nrp.ServiceOptions) string {
	t.Helper()
	n, err := nrp.Load(filepath.Join(root, role))
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(t.Context())
	ready, done := make(chan nrp.Address, 1), make(chan error, 1)
	go func() {
		done <- nrp.ServeHostWithOptions(ctx, n, nrp.Host, 0, func(a nrp.Address) { ready <- a }, opts)
	}()
	select {
	case addr := <-ready:
		t.Cleanup(func() {
			cancel()
			select {
			case err := <-done:
				if err != nil {
					t.Error(err)
				}
			case <-time.After(10 * time.Second):
				t.Error("shutdown timeout")
			}
		})
		return fmt.Sprintf("%s@%s:%d", role, nrp.Host, addr.Port)
	case err := <-done:
		cancel()
		t.Fatal(err)
	case <-time.After(10 * time.Second):
		cancel()
		t.Fatal("node timed out")
	}
	return ""
}

func TestDesktopLoopback(t *testing.T) {
	for _, index := range []int{0, 1} {
		t.Run(protocols[index], func(t *testing.T) {
			root := lab(t)
			ln, err := net.ListenTCP("tcp4", &net.TCPAddr{IP: net.ParseIP(nrp.Host)})
			if err != nil {
				t.Fatal(err)
			}
			defer ln.Close()
			f := initial(filepath.Join(root, "C1"), "")
			f.Protocol = protocols[index]
			f.Allow = ln.Addr().String()
			f.Listen = "0"
			f.Locator = serve(t, root, "S1", nrp.ServiceOptions{EnableQUIC: index == 1, TCPExit: nrp.TCPPolicy{Allow: map[string][]string{"C1": {f.Allow}}}})
			c := controller{lifetime: t.Context()}
			defer c.close()
			if v := c.update("refresh", f); v.Owned || !strings.Contains(v.Node, "未启动") {
				t.Fatalf("unexpected start %+v", v)
			}
			if v := c.update("save", f); !strings.Contains(v.Detail, f.Locator) {
				t.Fatalf("peer was not saved %+v", v)
			}
			if v := c.update("remove", f); strings.Contains(v.Detail, f.Locator) || !strings.Contains(v.Detail, "0 个") {
				t.Fatalf("peer was not removed %+v", v)
			}
			if v := c.update("connect", f); !strings.Contains(v.Node, "S1") || !v.Owned {
				t.Fatalf("connect %+v", v)
			}
			if v := c.update("probe", f); !strings.Contains(v.Notice, "TLS1.3") {
				t.Fatalf("probe %+v", v)
			}
			if v := c.update("proxy", f); !strings.Contains(v.Notice, "PREVIEW_CHANGED") || c.forward.done != nil {
				t.Fatalf("unplanned apply %+v", v)
			}
			_, port, _ := net.SplitHostPort(f.Allow)
			f.Config = filepath.Join(root, "分流.toml")
			write := func(action string) {
				text := "[features]\nproxy=true\n[policy]\ndefault='deny'\nroutes=['10 " + action + " 127.0.0.1 " + port + "']\n"
				if err := os.WriteFile(f.Config, []byte(text), 0600); err != nil {
					t.Fatal(err)
				}
			}
			write("direct")
			if v := c.update("plan", f); !strings.Contains(v.Notice, "直连 1") || c.forward.done != nil {
				t.Fatalf("preview direct %+v", v)
			}
			write("proxy:S1")
			if v := c.update("proxy", f); !strings.Contains(v.Notice, "PREVIEW_CHANGED") || c.forward.done != nil {
				t.Fatalf("changed file should require new preview %+v", v)
			}
			if v := c.update("plan", f); !strings.Contains(v.Notice, "校验通过") || !strings.Contains(v.Notice, "代理 1") || c.forward.done != nil {
				t.Fatalf("preview %+v", v)
			}
			if v := c.update("proxy", f); c.forward.address == "" || v.Carrier != "—" {
				t.Fatalf("initial carrier %+v", v)
			}
			dial := func() (net.Conn, error) {
				return proto.Dial(t.Context(), proto.DialOptions{Protocol: "http", Endpoint: c.forward.address, Target: f.Allow, Timeout: 5 * time.Second})
			}
			if bad, err := dial(); err == nil {
				bad.Close()
				t.Fatal("connected without a grant")
			}
			cli := func(role string, args ...string) app.Result {
				t.Helper()
				r, e := app.Execute(role, append(args, "--home", filepath.Join(root, role)))
				if e != nil {
					t.Fatal(e)
				}
				return r
			}
			req := cli("C1", "client", "S1", "request", "tcp_connect")
			cli("S1", "client", "approve", req["grant"].(app.Result)["id"].(string))
			stream, err := dial()
			if err != nil {
				t.Fatal(err)
			}
			defer stream.Close()
			deadline := time.Now().Add(10 * time.Second)
			ln.SetDeadline(deadline)
			stream.SetDeadline(deadline)
			peer, err := ln.Accept()
			if err != nil {
				t.Fatal(err)
			}
			defer peer.Close()
			peer.SetDeadline(deadline)
			send := func(src, dst net.Conn, data string) {
				if _, err := io.WriteString(src, data); err != nil {
					t.Fatal(err)
				}
				buf := make([]byte, len(data))
				if _, err := io.ReadFull(dst, buf); err != nil || string(buf) != data {
					t.Fatal("payload mismatch", err)
				}
			}
			send(stream, peer, "upload")
			send(peer, stream, "reply")
			var v view
			for time.Now().Before(deadline) {
				v = c.update("refresh", f)
				if v.Carrier == "NRP "+[]string{"TCP", "QUIC"}[index] && c.previous.sent == 6 && c.previous.received == 5 {
					break
				}
				time.Sleep(150 * time.Millisecond)
			}
			if v.Carrier != "NRP "+[]string{"TCP", "QUIC"}[index] || c.previous.sent != 6 || c.previous.received != 5 {
				t.Fatalf("carrier or traffic mismatch %+v %+v", v, c.previous)
			}
			if !strings.Contains(v.Summary, "6 / 5 B") {
				t.Fatalf("client local totals %+v", v)
			}
			srv := controller{}
			sf := initial(filepath.Join(root, "S1"), "")
			if state := srv.update("refresh", sf); !strings.Contains(state.Node, "MODULE_DISABLED") {
				t.Fatalf("server GUI should default off %+v", state)
			}
			cli("S1", "module", "enable", "gui")
			if state := srv.update("refresh", sf); !strings.Contains(state.Summary, "6 / 5 B") || state.Owned || !strings.Contains(state.Node, "服务端只读") {
				t.Fatalf("read-only server local totals %+v", state)
			}
			t.Logf("actual=%s upload=%d download=%d rejected-before-grant=true configuration-preview-matched=true", v.Carrier, c.previous.sent, c.previous.received)
			stream.Close()
			peer.Close()
			if v = c.update("disconnect", f); v.Owned || !strings.Contains(v.Node, "未启动") {
				t.Fatalf("disconnect %+v", v)
			}
			for _, name := range []string{"runtime.json", "forward-runtime.json"} {
				if _, err := os.Stat(filepath.Join(f.Home, name)); !os.IsNotExist(err) {
					t.Errorf("stale %s", name)
				}
			}
		})
	}
}
func TestDesktopOwnership(t *testing.T) {
	root := lab(t)
	f := initial(filepath.Join(root, "C1"), "")
	serve(t, root, "C1", nrp.ServiceOptions{})
	c := controller{lifetime: t.Context()}
	defer c.close()
	for _, action := range []string{"refresh", "start", "disconnect"} {
		v := c.update(action, f)
		if v.Owned || !strings.Contains(v.Node, "外部启动") {
			t.Fatalf("%s changed external node %+v", action, v)
		}
	}
	if _, err := app.Execute("C1", []string{"status", "--home", f.Home}); err != nil {
		t.Fatal(err)
	}
	f.Home = filepath.Join(root, "C2")
	ln, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	_, f.Port, _ = net.SplitHostPort(ln.Addr().String())
	if v := c.update("start", f); v.Owned || !strings.Contains(v.Notice, "LOCAL_CONFLICT") {
		t.Fatalf("expected occupied port %+v", v)
	}
	f.Port = "0"
	if v := c.update("start", f); !v.Owned {
		t.Fatal(v)
	}
	f.Home = filepath.Join(root, "C1")
	if v := c.update("peers", f); !strings.Contains(v.Notice, "HOME_BUSY") || !strings.Contains(v.Node, "C2") {
		t.Fatalf("stale identity %+v", v)
	}
}
func TestDesktopStatus(t *testing.T) {
	root := lab(t)
	f := initial(filepath.Join(root, "C1"), "")
	c := controller{}
	path := filepath.Join(f.Home, "forward-runtime.json")
	snapshot := func(age time.Duration) {
		state := map[string]any{"listen": "127.0.0.1:1080", "instance": "test", "updated_at": time.Now().Add(-age), "bytes_sent": 123, "bytes_received": 456, "active": 1, "paths": map[string]any{"nrp": map[string]any{"active": 1, "transport": "quic"}}}
		if err := nrp.Save(path, state); err != nil {
			t.Fatal(err)
		}
	}
	snapshot(0)
	if v := c.update("refresh", f); v.Carrier != "NRP QUIC" || v.Owned || !strings.Contains(v.Forward, "外部启动") {
		t.Fatalf("actual carrier %+v", v)
	}
	snapshot(time.Minute)
	if v := c.update("refresh", f); v.Carrier != "—" || v.Upload != "—" || !strings.Contains(v.Forward, "未知") {
		t.Fatalf("stale carrier %+v", v)
	}
	for _, mode := range protocols {
		f.Protocol = mode
		f.Allow = "127.0.0.1:18080"
		f.Endpoint = "S1"
		if !strings.HasPrefix(mode, "NRP") {
			f.Endpoint = "127.0.0.1:1082"
		}
		if v := c.update("plan", f); !strings.Contains(v.Notice, "校验通过") {
			t.Errorf("%s %+v", mode, v)
		}
	}
	f.Listen = "65536"
	if _, e := f.forwardOptions(); e == nil {
		t.Fatal("accepted invalid port")
	}
	f.Listen = "1080"
	f.Allow = ""
	if _, e := f.forwardOptions(); e == nil {
		t.Fatal("accepted empty allowlist")
	}
}
func TestDesktopFrames(t *testing.T) {
	var b bytes.Buffer
	const path = "中文 [exit 1] $foo; {a b}\\test"
	if err := sendFrame(&b, "plan", path, "", "0", "S1", "1080", "A", "NRP / TCP", ""); err != nil {
		t.Fatal(err)
	}
	a, x, e := receiveFrame(strings.TrimSuffix(b.String(), "\n"))
	if e != nil || a != "plan" || x.Home != path || x.Endpoint != "S1" || strings.Contains(b.String(), "exit") {
		t.Fatal(a, x, e)
	}
	if _, _, err := receiveFrame("bad input"); err == nil {
		t.Fatal("malformed frame accepted")
	}
}
