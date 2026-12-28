package proxy

import (
	"context"
	"errors"
	"net"
	"net/netip"
	"slices"
	"testing"
	"time"

	"golang.org/x/net/dns/dnsmessage"
)

func dnsTestQuery(id uint16) []byte {
	m := dnsmessage.Message{Header: dnsmessage.Header{ID: id, RecursionDesired: true}, Questions: []dnsmessage.Question{{Name: dnsmessage.MustNewName("test.example."), Type: dnsmessage.TypeA, Class: dnsmessage.ClassINET}}}
	b, _ := m.Pack()
	return b
}

func fakeDNS(proto string, truncate, badID bool) net.Conn {
	client, server := net.Pipe()
	go func() {
		defer server.Close()
		server.SetDeadline(time.Now().Add(2 * time.Second))
		var b []byte
		if proto == "tcp" {
			b, _ = readDNSFrame(server)
		} else {
			b = make([]byte, 2048)
			n, _ := server.Read(b)
			b = b[:n]
		}
		var m dnsmessage.Message
		if m.Unpack(b) != nil {
			return
		}
		if badID {
			m.ID++
		}
		m.Response = true
		m.Truncated = truncate
		out, _ := m.Pack()
		if proto == "tcp" {
			_ = writeDNSFrame(server, out)
		} else {
			_, _ = server.Write(out)
		}
	}()
	return client
}

func dnsTestEngine(action string) *Engine {
	return &Engine{ctx: context.Background(), cache: make(map[netip.Addr]mapping), policy: Policy{Rules: []Rule{{Kind: "MATCH", Action: action}}}}
}

func TestDNSFallbackAndIsolation(t *testing.T) {
	for _, tc := range []struct {
		action, mode string
		want         []string
		code         dnsmessage.RCode
	}{
		{Direct, "local", []string{"udp 192.168.1.1:53"}, 0},
		{Reject, "blocked", nil, dnsmessage.RCodeNameError},
		{AutoExit, "badID", []string{"udp 1.1.1.1:53", "udp 8.8.8.8:53"}, 0},
		{AutoExit, "truncated", []string{"udp 1.1.1.1:53", "tcp 1.1.1.1:53"}, 0},
		{AutoExit, "offline", []string{"udp 1.1.1.1:53", "udp 8.8.8.8:53", "tcp 1.1.1.1:53", "tcp 8.8.8.8:53"}, dnsmessage.RCodeServerFailure},
	} {
		t.Run(tc.mode, func(t *testing.T) {
			e := dnsTestEngine(tc.action)
			var calls []string
			dial := func(_ context.Context, proto, address string) (net.Conn, error) {
				calls = append(calls, proto+" "+address)
				if tc.mode == "offline" {
					return nil, errors.New("offline")
				}
				return fakeDNS(proto, tc.mode == "truncated" && proto == "udp", tc.mode == "badID" && len(calls) == 1), nil
			}
			e.SetDNS(netip.MustParseAddr("198.18.0.53"), []netip.Addr{netip.MustParseAddr("192.168.1.1")}, dial)
			e.selectDial = dial
			var msg dnsmessage.Message
			if msg.Unpack(e.dnsResolve(e.ctx, dnsTestQuery(17))) != nil || !msg.Response || msg.ID != 17 || msg.RCode != tc.code || !slices.Equal(calls, tc.want) {
				t.Fatalf("calls=%v header=%v", calls, msg.Header)
			}
		})
	}
}

func TestDNSTCPPersistent(t *testing.T) {
	e := dnsTestEngine(AutoExit)
	e.selectDial = func(_ context.Context, proto, address string) (net.Conn, error) {
		return fakeDNS(proto, false, false), nil
	}
	client, server := net.Pipe()
	defer client.Close()
	client.SetDeadline(time.Now().Add(3 * time.Second))
	go func() { defer server.Close(); e.dnsServeTCP(server) }()
	for _, id := range []uint16{15, 16} {
		if err := writeDNSFrame(client, dnsTestQuery(id)); err != nil {
			t.Fatal(err)
		}
		b, err := readDNSFrame(client)
		var m dnsmessage.Message
		if err != nil || m.Unpack(b) != nil || !m.Response || m.ID != id || m.RCode != 0 {
			t.Fatalf("response %v %v", err, m.Header)
		}
	}
}
