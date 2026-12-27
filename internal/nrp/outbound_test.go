package nrp

import (
	"context"
	"crypto/tls"
	"net"
	"testing"
	"time"
)

func TestOutboundInterfaceScope(t *testing.T) {
	interfaces, err := net.Interfaces()
	if err != nil {
		t.Fatal(err)
	}
	var loop string
	for _, i := range interfaces {
		if i.Flags&net.FlagUp != 0 && i.Flags&net.FlagLoopback != 0 {
			loop = i.Name
			break
		}
	}
	if loop == "" {
		t.Fatal("missing test loopback")
	}
	n := &Node{Identity: Identity{Device: "C1", Role: "client"}, Config: &tls.Config{}}
	if err = n.BindOutboundInterface(loop); err != nil {
		t.Fatal(err)
	}
	if err = n.BindOutboundInterface("norain-interface-that-does-not-exist"); err == nil {
		t.Fatal("unknown interface accepted")
	}
	for _, ip := range []string{"127.0.0.1", "::1"} {
		d, e := n.tcpDialer(ip, time.Second)
		if e != nil || d.LocalAddr != nil || d.Control != nil {
			t.Fatalf("local control was bound: %s %v", ip, e)
		}
	}
	if _, err = n.tcpDialer("peer.invalid", time.Second); err == nil || err.Error() != "BOUND_PEER_REQUIRES_NUMERIC_IP" {
		t.Fatalf("unexpected hostname handling: %v", err)
	}
	if _, err = n.DialHost("S1", "peer.invalid", 12345); err == nil || err.Error() != "BOUND_PEER_REQUIRES_NUMERIC_IP" {
		t.Fatalf("control bypassed interface: %v", err)
	}
	if _, _, err = n.dialTLSStream(context.Background(), "peer.invalid:12345", n.Config); err == nil || err.Error() != "BOUND_PEER_REQUIRES_NUMERIC_IP" {
		t.Fatalf("stream bypassed interface: %v", err)
	}
	x, err := NewExitClient(n, "S1", "tcp")
	if err != nil {
		t.Fatal(err)
	}
	defer x.Close()
	if _, err = x.metadata(context.Background(), Address{Device: "S1", Host: "peer.invalid", Port: 12345}, Object{"action": "exit_capabilities"}); err == nil || err.Error() != "BOUND_PEER_REQUIRES_NUMERIC_IP" {
		t.Fatalf("metadata bypassed interface: %v", err)
	}
	for _, transport := range []string{"quic", "udp", "auto"} {
		if _, err = NewExitClient(n, "S1", transport); err == nil {
			t.Fatalf("unbound transport accepted: %s", transport)
		}
	}
	if _, err = DialQUIC(context.Background(), n, Address{}, "example.test:443"); err == nil {
		t.Fatal("direct QUIC ignored interface")
	}
	// Inspect the dialer only; no packet is sent through any real interface.
	for _, i := range interfaces {
		if i.Flags&net.FlagUp == 0 || i.Flags&net.FlagLoopback != 0 {
			continue
		}
		if err = n.BindOutboundInterface(i.Name); err != nil {
			continue
		}
		d, e := n.tcpDialer("192.0.2.1", time.Second)
		if e != nil {
			continue
		}
		a, ok := d.LocalAddr.(*net.TCPAddr)
		if !ok || a.IP == nil || a.IP.IsLoopback() || d.Control == nil {
			t.Fatal("missing explicit socket binding")
		}
		t.Log("explicit dialer has source and socket interface control; no network I/O")
		break
	}
}

func TestKernelAssignedPortRange(t *testing.T) {
	for _, bad := range []string{"0:65535", "39000", "40000:39000", "039000:40000", "39000:65536", " 39000:40000"} {
		if _, _, err := ParsePortRange(bad); err == nil {
			t.Fatalf("accepted %q", bad)
		}
	}
	if _, err := listenWithinRange("tcp", "127.0.0.1:39000", "39000:40000"); err == nil {
		t.Fatal("explicit port combined with range")
	}
	l, err := listenWithinRange("tcp", "127.0.0.1:0", "1024:65535")
	if err != nil {
		t.Fatal(err)
	}
	a := l.Addr().(*net.TCPAddr)
	if a.Port < 1024 || !a.IP.IsLoopback() {
		t.Fatal(a)
	}
	if err = l.Close(); err != nil {
		t.Fatal(err)
	}
}
