package nrp

import (
	"context"
	"errors"
	"io"
	"net"
	"os"
	"path/filepath"
	"strconv"
	"testing"
	"time"

	"norain.local/norain/internal/control"
)

type tcpLab struct {
	nodes    map[string]*Node
	addrs    map[string]Address
	target   string
	listener *net.TCPListener
}

func newTCPLab(t *testing.T, policy TCPPolicy) *tcpLab {
	t.Helper()
	return newTCPServiceLab(t, ServiceOptions{TCPExit: policy})
}

func newTCPServiceLab(t *testing.T, server ServiceOptions) *tcpLab {
	t.Helper()
	ln, err := net.ListenTCP("tcp4", &net.TCPAddr{IP: net.ParseIP(Host)})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })
	lab := &tcpLab{map[string]*Node{}, map[string]Address{}, ln.Addr().String(), ln}
	if server.TCPExit.MaxSessions != 0 && server.TCPExit.Allow == nil {
		server.TCPExit.Allow = map[string][]string{"C1": {lab.target}}
	}
	root := filepath.Join(t.TempDir(), "lab")
	if _, err := Init(root); err != nil {
		t.Fatal(err)
	}
	for _, device := range []string{"S1", "C1", "C2"} {
		n, err := Load(filepath.Join(root, device))
		if err != nil {
			t.Fatal(err)
		}
		p := ServiceOptions{}
		if device == "S1" {
			p = server
		}
		ready := make(chan Address, 1)
		done := make(chan error, 1)
		ctx, cancel := context.WithCancel(t.Context())
		go func() { done <- ServeHostWithOptions(ctx, n, Host, 0, func(a Address) { ready <- a }, p) }()
		select {
		case a := <-ready:
			lab.nodes[device], lab.addrs[device] = n, a
		case err := <-done:
			cancel()
			t.Fatalf("start %s: %v", device, err)
		case <-time.After(10 * time.Second):
			cancel()
			t.Fatal("start timed out")
		}
		t.Cleanup(func() {
			cancel()
			select {
			case err := <-done:
				if err != nil {
					t.Errorf("stop %s: %v", device, err)
				}
			case <-time.After(10 * time.Second):
				t.Errorf("stop %s timed out", device)
			}
		})
	}
	if _, err := ResolveTCPExit(lab.nodes["C1"], "S1"); err == nil || err.Error() != "TARGET_UNAVAILABLE" {
		t.Fatalf("unregistered locator: %v", err)
	}
	for _, id := range []string{"C1", "C2"} {
		lab.call(t, id, Object{"action": "connect", "locator": "S1@" + strconv.Itoa(lab.addrs["S1"].Port)})
	}
	got, err := ResolveTCPExit(lab.nodes["C1"], "S1")
	if err != nil || got != lab.addrs["S1"] {
		t.Fatalf("locator: %+v, %v", got, err)
	}
	return lab
}

func (l *tcpLab) call(t *testing.T, id string, req Object) Object {
	t.Helper()
	rep, err := Call(l.nodes[id], l.addrs[id], req)
	if err != nil {
		t.Fatalf("%s %v: %v", id, req["action"], err)
	}
	return rep
}

func (l *tcpLab) reject(t *testing.T, peer, target, code string) {
	t.Helper()
	c, err := DialTCP(t.Context(), l.nodes[peer], l.addrs["S1"], target)
	if c != nil {
		c.Close()
	}
	if err == nil || err.Error() != code {
		t.Fatalf("want %s, got %v", code, err)
	}
}

func (l *tcpLab) open(t *testing.T) (net.Conn, net.Conn) {
	t.Helper()
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	c, err := DialTCP(ctx, l.nodes["C1"], l.addrs["S1"], l.target)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { c.Close() })
	l.listener.SetDeadline(time.Now().Add(3 * time.Second))
	up, err := l.listener.AcceptTCP()
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { up.Close() })
	return c, up
}

func expectTCPClosed(t *testing.T, conns ...net.Conn) {
	t.Helper()
	for _, c := range conns {
		c.SetReadDeadline(time.Now().Add(5 * time.Second))
		n, err := c.Read(make([]byte, 1))
		if n != 0 || err == nil || errors.Is(err, os.ErrDeadlineExceeded) {
			t.Fatalf("connection remained open: %d, %v", n, err)
		}
	}
}

func (l *tcpLab) status(t *testing.T, active int) Object {
	t.Helper()
	deadline := time.Now().Add(3 * time.Second)
	for {
		stats := l.call(t, "S1", Object{"action": "status"})["tcp_exit"].(Object)
		if stats["active"] == float64(active) {
			return stats
		}
		if time.Now().After(deadline) {
			t.Fatalf("want %d active, got %v", active, stats)
		}
		time.Sleep(10 * time.Millisecond)
	}
}

func exchangeTCP(t *testing.T, src, dst net.Conn, data string) {
	t.Helper()
	src.SetWriteDeadline(time.Now().Add(3 * time.Second))
	dst.SetReadDeadline(time.Now().Add(3 * time.Second))
	if _, err := io.WriteString(src, data); err != nil {
		t.Fatal(err)
	}
	b := make([]byte, len(data))
	if _, err := io.ReadFull(dst, b); err != nil || string(b) != data {
		t.Fatalf("received %q, %v", b, err)
	}
}

func TestTCPExitRoleBoundary(t *testing.T) {
	if !control.ActionRolesAllowed("source", "client", "dest", "server", "tcp_connect") {
		t.Fatal("client to server denied")
	}
	for _, roles := range [][2]string{{"server", "client"}, {"client", "client"}, {"server", "server"}} {
		if control.ActionRolesAllowed("source", roles[0], "dest", roles[1], "tcp_connect") {
			t.Errorf("unexpected roles %v", roles)
		}
	}
	for _, action := range control.ValidActions {
		if action != "tcp_connect" && (control.ActionImplies(action, "tcp_connect") || control.ActionImplies("tcp_connect", action)) {
			t.Errorf("implied permission: %s", action)
		}
	}
}

func TestTCPExitDisabled(t *testing.T) {
	l := newTCPLab(t, TCPPolicy{})
	if l.status(t, 0)["enabled"] != false {
		t.Fatal("default enabled")
	}
	l.reject(t, "C1", l.target, "POLICY_DENIED")
}

func TestTCPExitSessions(t *testing.T) {
	l := newTCPLab(t, TCPPolicy{MaxSessions: 2})
	grantAction(t, l.nodes, l.addrs, "C1", "S1", "proxy_manage")
	l.reject(t, "C1", l.target, "GRANT_REQUIRED")
	id := grantAction(t, l.nodes, l.addrs, "C1", "S1", "tcp_connect")
	grantAction(t, l.nodes, l.addrs, "C2", "S1", "tcp_connect")
	l.reject(t, "C2", l.target, "POLICY_DENIED")
	l.reject(t, "C1", "127.0.0.1:1", "POLICY_DENIED")
	l.reject(t, "C1", "denied.test:443", "POLICY_DENIED")
	remote, err := Call(l.nodes["C1"], l.addrs["S1"], Object{"action": "status"})
	if err != nil || remote["tcp_exit"] != nil {
		t.Fatalf("remote status: %v, %v", remote, err)
	}
	c1, up1 := l.open(t)
	c2, up2 := l.open(t)
	l.reject(t, "C1", l.target, "BUSY")
	exchangeTCP(t, c1, up1, "hello")
	exchangeTCP(t, up2, c2, "response")
	clients := l.status(t, 2)["clients"].([]any)
	if len(clients) != 1 || clients[0].(Object)["device"] != "C1" || clients[0].(Object)["active"] != float64(2) || clients[0].(Object)["authorized"] != true {
		t.Fatalf("active clients: %v", clients)
	}
	l.call(t, "S1", Object{"action": "grant_revoke", "id": id})
	expectTCPClosed(t, c1, up1, c2, up2)
	stats := l.status(t, 0)
	row := stats["clients"].([]any)[0].(Object)
	if row["path"] != "direct" || row["authorized"] != false || row["bytes_in"] != stats["bytes_in"] || row["bytes_out"] != stats["bytes_out"] {
		t.Fatalf("counter mismatch after revocation: %v", stats)
	}
	if stats["bytes_in"] != float64(5) || stats["bytes_out"] != float64(8) {
		t.Fatalf("counters: %v", stats)
	}
	l.reject(t, "C1", l.target, "GRANT_REQUIRED")
	grantAction(t, l.nodes, l.addrs, "C1", "S1", "tcp_connect")
	c, up := l.open(t)
	l.call(t, "S1", Object{"action": "block_set", "isolated": true})
	expectTCPClosed(t, c, up)
	l.status(t, 0)
	l.reject(t, "C1", l.target, "POLICY_DENIED")
}

func TestTCPExitExpiry(t *testing.T) {
	l := newTCPLab(t, TCPPolicy{MaxSessions: 1})
	result := l.call(t, "C1", Object{"action": "request_send", "target": "S1", "grant_action": "tcp_connect", "ttl_seconds": 2})
	l.call(t, "S1", Object{"action": "grant_approve", "id": result["grant"].(Object)["id"]})
	c, up := l.open(t)
	exchangeTCP(t, c, up, "hello")
	expectTCPClosed(t, c, up)
	l.status(t, 0)
	l.reject(t, "C1", l.target, "GRANT_REQUIRED")
}

func TestTCPExitIdle(t *testing.T) {
	l := newTCPLab(t, TCPPolicy{MaxSessions: 1, IdleTimeout: time.Second})
	grantAction(t, l.nodes, l.addrs, "C1", "S1", "tcp_connect")
	c, up := l.open(t)
	expectTCPClosed(t, c, up)
	l.status(t, 0)
	c, up = l.open(t)
	exchangeTCP(t, c, up, "request")
	if err := c.(interface{ CloseWrite() error }).CloseWrite(); err != nil {
		t.Fatal(err)
	}
	if _, err := up.Read(make([]byte, 1)); !errors.Is(err, io.EOF) {
		t.Fatalf("expected half close: %v", err)
	}
	exchangeTCP(t, up, c, "response")
	up.Close()
	expectTCPClosed(t, c)
	l.status(t, 0)
}
