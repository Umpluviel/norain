//go:build linux && norain_tun_guest

package main

import (
	"context"
	"fmt"
	"net"
	"net/netip"
	"os"
	"time"

	dns "golang.org/x/net/dns/dnsmessage"
	"norain.local/norain/internal/netplane"
)

func testResolver() func() {
	l, err := net.ListenPacket("udp4", net.JoinHostPort(addrs[2], "53"))
	must(err)
	done := make(chan struct{})
	go func() {
		defer close(done)
		var b [2048]byte
		n, peer, e := l.ReadFrom(b[:])
		must(e)
		check(peer.(*net.UDPAddr).IP.String() == addrs[0], "resolver peer")
		var m dns.Message
		must(m.Unpack(b[:n]))
		check(len(m.Questions) == 1 && m.Questions[0].Name.String() == "tun.test." && m.Questions[0].Type == dns.TypeA, "unexpected DNS question")
		m.Response = true
		m.RecursionAvailable = true
		m.Answers = []dns.Resource{{Header: dns.ResourceHeader{Name: m.Questions[0].Name, Class: dns.ClassINET, Type: dns.TypeA, TTL: 10}, Body: &dns.AResource{A: [4]byte{198, 51, 100, 88}}}}
		raw, e := m.Pack()
		must(e)
		_, e = l.WriteTo(raw, peer)
		must(e)
	}()
	return func() { must(l.Close()); <-done }
}

func dnsProbe(ctx context.Context, cfg netplane.TUNConfig) {
	const original = "# isolated guest\nnameserver 127.0.0.1\noptions attempts:1\n"
	root, err := os.OpenRoot("/etc")
	must(err)
	defer root.Close()
	must(root.WriteFile("resolv.conf", []byte(original), 0644))
	cfg.DNS = []netip.Addr{netip.MustParseAddr(addrs[2])}
	must(cfg.Validate())
	change, err := netplane.ApplyResolver(root, "guest", cfg.DNS)
	must(err)

	lookup, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	ips, err := net.DefaultResolver.LookupNetIP(lookup, "ip4", "tun.test.")
	must(err)
	check(len(ips) == 1 && ips[0].String() == "198.51.100.88", "resolver answer")
	must(change.Restore())
	b, err := root.ReadFile("resolv.conf")
	must(err)
	check(string(b) == original, "resolver restoration")
	fmt.Println("CHECK resolver=guest-static via=nrp dns=10.77.42.2 answer=198.51.100.88 restored=byte-exact")
}
