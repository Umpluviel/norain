//go:build !nogui

package app

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"io"
	"net"
	"net/http"
	"net/url"
	"path/filepath"
	"strconv"
	"testing"
	"time"

	"norain.local/norain/internal/gui"
	"norain.local/norain/internal/nrp"
	"norain.local/norain/internal/proto"
)

// Verify the screen's data source against both ends of a real stream, including
// a grant that changes while the application is still connected.
func TestOverviewAuthorizedPaths(t *testing.T) {
	for _, transport := range []string{"tcp", "quic"} {
		t.Run(transport, func(t *testing.T) { testOverviewPath(t, transport, false) })
	}
}

func TestOverviewReverseHalfClose(t *testing.T) {
	for _, transport := range []string{"tcp", "quic"} {
		t.Run(transport, func(t *testing.T) { testOverviewPath(t, transport, true) })
	}
}

func testOverviewPath(t *testing.T, transport string, reverse bool) {
	root := filepath.Join(t.TempDir(), "lab")
	if _, err := nrp.Init(root); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(t.Context(), 25*time.Second)
	defer cancel()
	ln, err := net.ListenTCP("tcp4", &net.TCPAddr{IP: net.ParseIP(nrp.Host)})
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	target := ln.Addr().String()
	cli := func(role string, args ...string) Result {
		t.Helper()
		out, err := Execute(role, append(args, "--home", filepath.Join(root, role)))
		if err != nil {
			t.Fatalf("%s %s: %v", role, args[0], err)
		}
		return out
	}
	start := func(serve func(func(string)) error) string {
		t.Helper()
		done := make(chan error, 1)
		ready := make(chan string, 1)
		go func() { done <- serve(func(addr string) { ready <- addr }) }()
		select {
		case addr := <-ready:
			t.Cleanup(func() {
				select {
				case err := <-done:
					if err != nil {
						t.Error(err)
					}
				case <-time.After(8 * time.Second):
					t.Error("service shutdown timed out")
				}
			})
			return addr
		case err := <-done:
			t.Fatalf("service exited: %v", err)
		case <-ctx.Done():
			t.Fatal(ctx.Err())
		}
		return ""
	}
	node := func(role string, opts nrp.ServiceOptions) string {
		t.Helper()
		n, err := nrp.Load(filepath.Join(root, role))
		if err != nil {
			t.Fatal(err)
		}
		return start(func(ready func(string)) error {
			return nrp.ServeHostWithOptions(ctx, n, nrp.Host, 0, func(a nrp.Address) { ready(strconv.Itoa(a.Port)) }, opts)
		})
	}
	port := node("S1", nrp.ServiceOptions{EnableQUIC: transport == "quic", TCPExit: nrp.TCPPolicy{Allow: map[string][]string{"C1": {target}}}})
	node("C1", nrp.ServiceOptions{})
	cli("C1", "connect", "S1@"+port)
	streams := map[string]string{}
	for _, role := range []string{"C1", "S1"} {
		streams[role] = start(func(ready func(string)) error {
			return gui.Serve(ctx, gui.Options{Executor: func(args []string) (Result, error) {
				return Execute(role, args)
			}}, func(base, token string) {
				q := url.Values{"token": {token}, "view": {"overview"}, "home": {filepath.Join(root, role)}}
				ready(base + "api/events?" + q.Encode())
			})
		})
	}
	checkStream := func(role string, want Result) {
		t.Helper()
		client := http.Client{Timeout: 5 * time.Second}
		response, err := client.Get(streams[role])
		if err != nil {
			t.Fatal("loopback status request failed")
		}
		defer response.Body.Close()
		line, err := bufio.NewReader(response.Body).ReadBytes('\n')
		var event struct{ Monitor json.RawMessage }
		raw, marshalErr := json.Marshal(want)
		if response.StatusCode != 200 || err != nil || marshalErr != nil || json.Unmarshal(bytes.TrimPrefix(line, []byte("data: ")), &event) != nil || !bytes.Equal(event.Monitor, raw) {
			t.Fatalf("%s: CLI and SSE differ", role)
		}
	}
	proxy := start(func(ready func(string)) error {
		_, err := serveProxyForward(ctx, "C1", map[string]string{"--home": filepath.Join(root, "C1"), "--listen": "127.0.0.1:0", "--protocol": "nrp", "--transport": transport, "--endpoint": "S1", "--allow": target}, ready)
		return err
	})
	dial := func() (net.Conn, error) {
		return proto.Dial(ctx, proto.DialOptions{Protocol: "http", Endpoint: proxy, Target: target, Timeout: 6 * time.Second})
	}
	if c, err := dial(); err == nil {
		c.Close()
		t.Fatal("unexpected connection before authorization")
	}
	before := cli("S1", "monitor", "overview")["tcp_exit"].(overviewChannel)
	if len(before.Paths) != 1 || before.Paths[0].Path != "unknown" || before.Paths[0].Authorized == nil || *before.Paths[0].Authorized {
		t.Fatal("failed dial reported as authorized path")
	}
	id := cli("C1", "client", "S1", "request", "tcp_connect")["grant"].(Result)["id"].(string)
	cli("S1", "client", "approve", id)
	c, err := dial()
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	deadline := time.Now().Add(18 * time.Second)
	c.SetDeadline(deadline)
	ln.SetDeadline(deadline)
	peer, err := ln.Accept()
	if err != nil {
		t.Fatal(err)
	}
	defer peer.Close()
	peer.SetDeadline(deadline)
	send := func(src, dst net.Conn, data string) {
		t.Helper()
		if _, err := io.WriteString(src, data); err != nil {
			t.Fatal(err)
		}
		b := make([]byte, len(data))
		if _, err := io.ReadFull(dst, b); err != nil || string(b) != data {
			t.Fatalf("payload mismatch: %v", err)
		}
	}
	check := func(active, sent uint64, authorized bool) {
		t.Helper()
		for deadline := time.Now().Add(7 * time.Second); ; {
			client := cli("C1", "monitor", "overview")
			server := cli("S1", "monitor", "overview")
			f := client["forward"].(overviewChannel)
			e := server["tcp_exit"].(overviewChannel)
			if len(f.Paths) == 1 && len(e.Paths) == 1 && f.Active != nil && e.Active != nil && *f.Active == active && *e.Active == active &&
				f.Sent != nil && *f.Sent == sent && f.Received != nil && *f.Received == 5 && e.Received != nil && *e.Received == sent && e.Sent != nil && *e.Sent == 5 {
				fp, ep := f.Paths[0], e.Paths[0]
				if fp.Path != "nrp" || fp.Transport != transport || ep.Path != "direct" || fp.Device == "" || ep.Device == "" || fp.Device != server["nrp"].(Result)["device_alias"] || ep.Device != client["nrp"].(Result)["device_alias"] {
					t.Fatal("path, transport or peer mismatch")
				}
				if ep.Authorized == nil || *ep.Authorized != authorized || *fp.Active != active || *ep.Active != active || *fp.Sent != sent || *fp.Received != 5 || *ep.Sent != 5 || *ep.Received != sent {
					t.Fatal("authorization or counter mismatch")
				}
				if e.QUICEnabled == nil || *e.QUICEnabled != (transport == "quic") {
					t.Fatal("listener mismatch")
				}
				for _, p := range e.Transports {
					if p.Transport == transport && *p.Active == active && *p.Sent == 5 && *p.Received == sent {
						checkStream("C1", client)
						checkStream("S1", server)
						t.Logf("%s: client TX %d B / RX 5 B, exit TX 5 B / RX %d B, active=%d authorized=%t, both CLI/SSE snapshots match", transport, sent, sent, active, authorized)
						return
					}
				}
				t.Fatal("transport count mismatch")
			}
			if time.Now().After(deadline) {
				fc, _ := json.Marshal(f)
				ec, _ := json.Marshal(e)
				t.Fatalf("timeout waiting for %d sessions and %d sent bytes: forward=%s exit=%s", active, sent, fc, ec)
			}
			time.Sleep(80 * time.Millisecond)
		}
	}
	if reverse {
		send(peer, c, "reply")
		if err := peer.(*net.TCPConn).CloseWrite(); err != nil {
			t.Fatal(err)
		}
		if _, err := c.Read(make([]byte, 1)); err != io.EOF {
			t.Fatalf("expected response EOF, got %v", err)
		}
		check(1, 0, true)
		send(c, peer, "request")
		check(1, 7, true)
		if err := c.Close(); err != nil {
			t.Fatal(err)
		}
		if _, err := peer.Read(make([]byte, 1)); err != io.EOF {
			t.Fatalf("expected upload EOF, got %v", err)
		}
		check(0, 7, true)
		return
	}
	send(c, peer, "request")
	send(peer, c, "reply")
	check(1, 7, true)
	cli("S1", "client", "revoke", id)
	check(0, 7, false)
}
