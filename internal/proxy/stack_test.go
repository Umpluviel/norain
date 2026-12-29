package proxy

import (
	"bytes"
	"context"
	"io"
	"net"
	"net/netip"
	"norain.local/norain/internal/identity"
	"norain.local/norain/internal/network"
	"sync/atomic"
	"testing"
	"time"

	"golang.org/x/net/dns/dnsmessage"
)

func TestNetworkGrant(t *testing.T) {
	owner, _ := identity.Generate("A", "")
	peer, _ := identity.Generate("B", "")
	r, _ := identity.Create(owner)
	c := Config{Version: r.Version, WholeNetwork: true, Port: 1080}
	r, _ = r.Invite(owner, peer.Request())
	if !c.prune(r.Members[0], r) || len(c.Members) != 1 {
		t.Fatal("new member")
	}
	first := c.Members[peer.Device.ID()]
	r, _ = r.Remove(owner, "B")
	if !c.prune(r.Members[0], r) || len(c.Members) != 0 || c.Port == 0 {
		t.Fatal("revocation")
	}
	r, _ = r.Invite(owner, peer.Request())
	if !c.prune(r.Members[0], r) || c.Members[peer.Device.ID()] == first {
		t.Fatal("credential reuse")
	}
}
func TestGrantAfterRejoin(t *testing.T) {
	owner, _ := identity.Generate("A", "")
	peer, _ := identity.Generate("B", "")
	r, _ := identity.Create(owner)
	r, _ = r.Invite(owner, peer.Request())
	c := Config{Version: r.Version, Port: 1080, Members: map[string]Grant{peer.Device.ID(): {}}}
	if c.prune(r.Members[0], r) {
		t.Fatal("valid grant pruned")
	}
	r, _ = r.Remove(owner, "B")
	r, _ = r.Invite(owner, peer.Request())
	if !c.prune(r.Members[0], r) || c.Port != 0 || len(c.Members) != 0 {
		t.Fatal("grant restored after rejoin")
	}
}
func TestExitTargetUsesLearnedDomain(t *testing.T) {
	e := &Engine{cache: map[netip.Addr]mapping{}}
	name := dnsmessage.MustNewName("example.com.")
	res := dnsmessage.Resource{
		Header: dnsmessage.ResourceHeader{Name: name, Type: dnsmessage.TypeA, Class: dnsmessage.ClassINET, TTL: 60},
		Body:   &dnsmessage.AResource{A: [4]byte{198, 51, 100, 3}},
	}
	e.learn("example.com", []dnsmessage.Resource{res})
	dst := netip.MustParseAddrPort("198.51.100.3:443")
	e.mu.Lock()
	v := e.cache[dst.Addr()]
	e.mu.Unlock()
	if v.name != "example.com" || !time.Now().Before(v.until) {
		t.Fatalf("learned %+v", v)
	}
	if got := exitTarget(dst, v.name); got != "example.com:443" {
		t.Fatal(got)
	}
	if got := exitTarget(dst, ""); got != "198.51.100.3:443" {
		t.Fatal(got)
	}
}

func TestPolicy(t *testing.T) {
	p, e := Parse("DOMAIN,one.example,REJECT\nDOMAIN-SUFFIX,example,A\nIP-CIDR6,2001:db8::/32,REJECT\nIP-CIDR,1.2.3.0/24,A\nMATCH,DIRECT", func(s string) bool { return s == "A" })
	if e != nil {
		t.Fatal(e)
	}
	for _, v := range [][3]string{{"1.2.3.4", "one.example", "REJECT"}, {"2.2.2.2", "a.example", "A"}, {"1.2.3.9", "", "A"}, {"2001:db8::1", "", "REJECT"}, {"2.2.2.2", "badexample", "DIRECT"}} {
		if p.Decide(netip.MustParseAddr(v[0]), v[1]) != v[2] {
			t.Fatal(v)
		}
	}
	for _, v := range []string{"127.0.0.1", "10.66.0.2", "100.100.100.200", "169.254.169.254", "::1", "::ffff:127.0.0.1", "fd00::1"} {
		if Internet(netip.MustParseAddr(v)) {
			t.Fatal(v)
		}
	}
}
func TestSharedTUN(t *testing.T) {
	seed, e := net.Listen("tcp4", "127.0.0.1:0")
	if e != nil {
		t.Fatal(e)
	}
	k1, _ := identity.Generate("exit", seed.Addr().String())
	k2, _ := identity.Generate("user", "")
	seed.Close()
	r, _ := identity.Create(k1)
	r, _ = r.Invite(k1, k2.Request())
	a, e := network.Start(t.Context(), k1, r, network.Options{Loopback: true})
	if e != nil {
		t.Fatal(e)
	}
	defer a.Close()
	b, e := network.Start(t.Context(), k2, r, network.Options{Loopback: true})
	if e != nil {
		t.Fatal(e)
	}
	defer b.Close()
	until := time.Now().Add(10 * time.Second)
	for b.Status()[0].Path == "unreachable" && time.Now().Before(until) {
		time.Sleep(100 * time.Millisecond)
	}
	if e = b.Tunnel.Ping(a.Tunnel.IP, time.Second); e != nil {
		t.Fatal(e)
	}
	tcp, e := net.Listen("tcp4", "127.0.0.1:0")
	if e != nil {
		t.Fatal(e)
	}
	defer tcp.Close()
	go func() {
		for {
			c, e := tcp.Accept()
			if e != nil {
				return
			}
			go func() { defer c.Close(); io.Copy(c, c) }()
		}
	}()
	udp, e := net.ListenPacket("udp4", "127.0.0.1:0")
	if e != nil {
		t.Fatal(e)
	}
	defer udp.Close()
	go func() {
		buf := make([]byte, 4096)
		for {
			n, a, e := udp.ReadFrom(buf)
			if e != nil {
				return
			}
			udp.WriteTo(buf[:n], a)
		}
	}()
	var exitCalls, localCalls atomic.Int32
	fake := func(ctx context.Context, proto, dst string) (net.Conn, error) {
		if dst != "198.51.100.3:443" {
			t.Errorf("unexpected target %s", dst)
		}
		if proto == "tcp" {
			return net.Dial(proto, tcp.Addr().String())
		}
		return net.Dial(proto, udp.LocalAddr().String())
	}
	p, e := NewProvider(t.Context(), a.Tunnel, r, t.TempDir())
	if e != nil {
		t.Fatal(e)
	}
	defer p.Close()
	p.testDial = func(ctx context.Context, proto, dst string) (net.Conn, error) {
		exitCalls.Add(1)
		return fake(ctx, proto, dst)
	}
	if e = p.Configure(1080, "exit", "", []string{k2.Device.ID()}, Public{}); e != nil {
		t.Fatal(e)
	}
	x, ok := p.Advertise(k2.Device.ID())
	if !ok {
		t.Fatal("missing grant")
	}
	wrong := x
	wrong.Grant.Password = "incorrect"
	if c, e := wrong.Dial(t.Context(), b.Tunnel, "tcp", "198.51.100.3:443"); e == nil {
		c.Close()
		t.Fatal("bad password allowed")
	}
	available := atomic.Bool{}
	available.Store(true)
	policy, e := Parse("IP-CIDR,198.51.100.3/32,exit\nIP-CIDR,198.51.100.4/32,REJECT\nMATCH,DIRECT", func(string) bool { return true })
	if e != nil {
		t.Fatal(e)
	}
	engine, e := Run(t.Context(), b.Tunnel, policy, func(string) (Exit, bool) { return x, available.Load() }, func(ctx context.Context, proto, dst string) (net.Conn, error) {
		localCalls.Add(1)
		return net.Dial("tcp", tcp.Addr().String())
	})
	if e != nil {
		t.Fatal(e)
	}
	defer engine.Close()
	echo := func(proto, addr string, want bool) {
		t.Helper()
		ctx, cancel := context.WithTimeout(t.Context(), 4*time.Second)
		defer cancel()
		c, e := b.Tunnel.Dial(ctx, proto, netip.MustParseAddrPort(addr))
		if e != nil {
			t.Fatal(e)
		}
		defer c.Close()
		c.SetDeadline(time.Now().Add(3 * time.Second))
		data := bytes.Repeat([]byte("abcd"), 240)
		_, e = c.Write(data)
		buf := make([]byte, len(data))
		if e == nil {
			_, e = io.ReadFull(c, buf)
		}
		if (e == nil && bytes.Equal(data, buf)) != want {
			t.Fatalf("%s %s reply=%v %s", proto, addr, e, engine.Stats())
		}
	}
	echo("tcp", "198.51.100.3:443", true)
	echo("udp", "198.51.100.3:443", true)
	echo("tcp", "198.51.100.4:443", false)
	echo("tcp", "198.51.100.5:443", true)
	available.Store(false)
	echo("tcp", "198.51.100.3:443", false)
	if exitCalls.Load() != 2 || localCalls.Load() != 1 {
		t.Fatalf("exit=%d direct=%d", exitCalls.Load(), localCalls.Load())
	}
	if e = b.Tunnel.Ping(a.Tunnel.IP, time.Second); e != nil {
		t.Fatal(e)
	}
	checkCtx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	stream, err := x.Dial(checkCtx, b.Tunnel, "tcp", "198.51.100.3:443")
	if err != nil {
		t.Fatal(err)
	}
	defer stream.Close()
	if e = p.Configure(0, "", "", nil, Public{}); e != nil {
		t.Fatal(e)
	}
	stream.SetReadDeadline(time.Now().Add(time.Second))
	_, err = stream.Read(make([]byte, 1))
	if netErr, ok := err.(net.Error); err == nil || (ok && netErr.Timeout()) {
		t.Fatal("withdrawal retained stream", err)
	}
	if old, err := x.Dial(checkCtx, b.Tunnel, "tcp", "198.51.100.3:443"); err == nil {
		old.Close()
		t.Fatal("withdrawn port accepted traffic")
	}
	if e = p.Configure(1080, "exit", "", []string{k2.Device.ID()}, Public{}); e != nil {
		t.Fatal(e)
	}
	if grant, ok := p.Advertise(k2.Device.ID()); !ok || grant.Grant == x.Grant {
		t.Fatal("reissued exit credential reused")
	} else {
		if old, err := x.Dial(checkCtx, b.Tunnel, "tcp", "198.51.100.3:443"); err == nil {
			old.Close()
			t.Fatal("old grant reused after reissue")
		}
		fresh, err := grant.Dial(checkCtx, b.Tunnel, "tcp", "198.51.100.3:443")
		if err != nil {
			t.Fatal(err)
		}
		fresh.Close()
	}
	t.Log(engine.Stats())
}
