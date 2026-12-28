package network

import (
	"bytes"
	"context"
	"fmt"
	"io"
	"net"
	"net/netip"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/pion/ice/v4"
	"github.com/pion/stun/v4"

	"norain.local/norain/internal/identity"
)

func address(t *testing.T, udp bool) string {
	t.Helper()
	if udp {
		p, e := net.ListenPacket("udp4", "127.0.0.1:0")
		if e != nil {
			t.Fatal(e)
		}
		defer p.Close()
		return p.LocalAddr().String()
	}
	l, e := net.Listen("tcp4", "127.0.0.1:0")
	if e != nil {
		t.Fatal(e)
	}
	defer l.Close()
	return l.Addr().String()
}

func group(t *testing.T, size int, star bool) ([]identity.Keys, identity.Roster) {
	t.Helper()
	keys := make([]identity.Keys, size)
	for i := range keys {
		a := ""
		if !star || i == 0 {
			a = address(t, false)
		}
		k, e := identity.Generate(fmt.Sprint("node", i), a)
		if e != nil {
			t.Fatal(e)
		}
		keys[i] = k
	}
	r, e := identity.Create(keys[0])
	if e != nil {
		t.Fatal(e)
	}
	for _, k := range keys[1:] {
		r, e = r.Invite(keys[0], k.Request())
		if e != nil {
			t.Fatal(e)
		}
	}
	return keys, r
}

func start(t *testing.T, k identity.Keys, r identity.Roster, opt Options) *Node {
	t.Helper()
	opt.Loopback = true
	n, e := Start(t.Context(), k, r, opt)
	if e != nil {
		t.Fatal(e)
	}
	t.Cleanup(n.Close)
	return n
}

func waitPath(t *testing.T, a, b *Node, prefix string, standby bool) {
	t.Helper()
	until := time.Now().Add(15 * time.Second)
	for time.Now().Before(until) {
		for _, s := range a.Status() {
			if s.IP == b.me.IP && strings.HasPrefix(s.Path, prefix) && (!standby || len(s.Candidates) > 1) {
				t.Logf("%s -> %s %s (%v)", a.me.IP, b.me.IP, s.Path, s.Candidates)
				return
			}
		}
		time.Sleep(100 * time.Millisecond)
	}
	t.Fatalf("want %s standby=%v, A=%+v B=%+v", prefix, standby, a.Status(), b.Status())
}

func ping(t *testing.T, a, b *Node) {
	t.Helper()
	if e := a.Tunnel.Ping(b.me.IP, 3*time.Second); e != nil {
		t.Fatalf("ping %s->%s: %v A=%+v B=%+v", a.me.IP, b.me.IP, e, a.Status(), b.Status())
	}
	t.Logf("ICMP echo %s -> %s OK", a.me.IP, b.me.IP)
}

func traffic(t *testing.T, a, b *Node) {
	t.Helper()
	target := netip.AddrPortFrom(b.me.IP, 23000)
	listen, e := b.Tunnel.Net.ListenTCPAddrPort(target)
	if e != nil {
		t.Fatal(e)
	}
	defer listen.Close()
	go func() {
		c, e := listen.Accept()
		if e == nil {
			defer c.Close()
			c.SetDeadline(time.Now().Add(12 * time.Second))
			io.Copy(c, c)
		}
	}()
	ctx, cancel := context.WithTimeout(t.Context(), 4*time.Second)
	defer cancel()
	c, e := a.Tunnel.Net.DialContextTCPAddrPort(ctx, target)
	if e != nil {
		t.Fatal(e)
	}
	defer c.Close()
	c.SetDeadline(time.Now().Add(12 * time.Second))
	payload := bytes.Repeat([]byte("norain-3"), 8192)
	out := make([]byte, len(payload))
	if _, e = c.Write(payload); e != nil {
		t.Fatal(e)
	}
	if _, e = io.ReadFull(c, out); e != nil || !bytes.Equal(out, payload) {
		t.Fatalf("TCP echo: %v", e)
	}
	u, e := b.Tunnel.Net.ListenUDPAddrPort(target)
	if e != nil {
		t.Fatal(e)
	}
	defer u.Close()
	u.SetDeadline(time.Now().Add(3 * time.Second))
	v, e := a.Tunnel.Net.DialUDPAddrPort(netip.AddrPort{}, target)
	if e != nil {
		t.Fatal(e)
	}
	defer v.Close()
	if _, e = v.Write(payload[:1200]); e != nil {
		t.Fatal(e)
	}
	n, src, e := u.ReadFrom(out)
	if e != nil || n != 1200 || !bytes.Equal(out[:n], payload[:1200]) || src.(*net.UDPAddr).AddrPort().Addr() != a.me.IP {
		t.Fatalf("UDP: n=%d src=%v err=%v", n, src, e)
	}
	t.Log("TCP 65536 bytes echo + UDP 1200 bytes verified")
}

func TestMesh(t *testing.T) {
	k, r := group(t, 3, false)
	a := start(t, k[0], r, Options{Family: "4"})
	b := start(t, k[1], r, Options{Family: "4"})
	c := start(t, k[2], r, Options{Family: "4"})
	for _, pair := range [][2]*Node{{a, b}, {b, a}, {a, c}, {c, a}, {b, c}, {c, b}} {
		waitPath(t, pair[0], pair[1], "direct/udp4", false)
		ping(t, pair[0], pair[1])
	}
	a.Close()
	t.Log("owner stopped")
	ping(t, b, c)
	traffic(t, c, b)
	c.Close()
	c = start(t, k[2], r, Options{Family: "4"})
	waitPath(t, c, b, "direct/udp4", false)
	ping(t, c, b)
}

// Drop actual UDP datagrams under Pion. The route selector never sees the switch.
type faultSocket struct {
	net.PacketConn
	drop *atomic.Bool
}

func (s faultSocket) WriteTo(b []byte, a net.Addr) (int, error) {
	if s.drop.Load() {
		return len(b), nil
	}
	return s.PacketConn.WriteTo(b, a)
}

func transport(t *testing.T, family string, drop *atomic.Bool) Options {
	addr := "127.0.0.1:0"
	if family == "6" {
		addr = "[::1]:0"
	}
	pc, e := net.ListenPacket("udp"+family, addr)
	if e != nil {
		t.Fatal(e)
	}
	mux := ice.NewUDPMuxDefault(ice.UDPMuxParams{UDPConn: faultSocket{pc, drop}})
	t.Cleanup(func() { mux.Close() })
	return Options{Family: family, mux: mux}
}

func TestIPv6(t *testing.T) {
	k, r := group(t, 2, false)
	a := start(t, k[0], r, transport(t, "6", new(atomic.Bool)))
	b := start(t, k[1], r, transport(t, "6", new(atomic.Bool)))
	waitPath(t, a, b, "direct/udp6", false)
	ping(t, a, b)
	traffic(t, a, b)
}

func TestRelay(t *testing.T) {
	k, r := group(t, 3, true)
	a := start(t, k[0], r, Options{Relay: address(t, true), Family: "4"})
	var drop atomic.Bool
	b := start(t, k[1], r, transport(t, "4", &drop))
	c := start(t, k[2], r, transport(t, "4", &drop))
	waitPath(t, b, c, "direct", true)
	ping(t, b, c)
	checkStream := persistentStream(t, b, c)
	checkStream("before")
	drop.Store(true)
	waitPath(t, b, c, "TURN", false)
	waitPath(t, c, b, "TURN", false)
	checkStream("relayed")
	ping(t, b, c)
	traffic(t, c, b)
	drop.Store(false)
	waitPath(t, b, c, "direct", true)
	waitPath(t, c, b, "direct", true)
	checkStream("restored")
	a.Close()
	ping(t, b, c)
}

// Deliberately keep the same client socket open through both path changes.
func persistentStream(t *testing.T, a, b *Node) func(string) {
	t.Helper()
	target := netip.AddrPortFrom(b.me.IP, 23001)
	listener, e := b.Tunnel.Net.ListenTCPAddrPort(target)
	if e != nil {
		t.Fatal(e)
	}
	t.Cleanup(func() { listener.Close() })
	go func() {
		conn, e := listener.Accept()
		if e != nil {
			return
		}
		defer conn.Close()
		conn.SetDeadline(time.Now().Add(time.Minute))
		io.Copy(conn, conn)
	}()
	ctx, cancel := context.WithTimeout(t.Context(), 4*time.Second)
	defer cancel()
	c, e := a.Tunnel.Net.DialContextTCPAddrPort(ctx, target)
	if e != nil {
		t.Fatal(e)
	}
	t.Cleanup(func() { c.Close() })
	return func(phase string) {
		t.Helper()
		c.SetDeadline(time.Now().Add(6 * time.Second))
		if _, e := io.WriteString(c, phase); e != nil {
			t.Fatal(e)
		}
		buf := make([]byte, len(phase))
		if _, e := io.ReadFull(c, buf); e != nil || string(buf) != phase {
			t.Fatalf("existing TCP socket %s: %v", phase, e)
		}
		t.Logf("existing TCP socket %s: %s OK", c.LocalAddr(), phase)
	}
}

func TestBinding(t *testing.T) {
	pc, e := net.ListenPacket("udp4", "127.0.0.1:0")
	if e != nil {
		t.Fatal(e)
	}
	defer pc.Close()
	go serveSTUN(pc)
	c, e := net.Dial("udp4", pc.LocalAddr().String())
	if e != nil {
		t.Fatal(e)
	}
	defer c.Close()
	c.SetDeadline(time.Now().Add(time.Second))
	req := stun.MustBuild(stun.TransactionID, stun.BindingRequest)
	if _, e = c.Write(req.Raw); e != nil {
		t.Fatal(e)
	}
	buf := make([]byte, 2048)
	n, e := c.Read(buf)
	if e != nil {
		t.Fatal(e)
	}
	m := &stun.Message{Raw: buf[:n]}
	var addr stun.XORMappedAddress
	if m.Decode() != nil || m.TransactionID != req.TransactionID || addr.GetFrom(m) != nil || addr.String() != c.LocalAddr().String() {
		t.Fatal("wrong mapped address")
	}
}
