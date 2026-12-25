package dnsroute

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"sync/atomic"
	"testing"
	"time"

	"github.com/quic-go/quic-go"
	dns "golang.org/x/net/dns/dnsmessage"
)

func reply(b []byte) []byte {
	var m dns.Message
	if m.Unpack(b) != nil || len(m.Questions) != 1 {
		return nil
	}
	q := m.Questions[0]
	h := dns.ResourceHeader{Name: q.Name, Class: q.Class, Type: q.Type, TTL: 10}
	var body dns.ResourceBody = &dns.AResource{A: [4]byte{127, 0, 0, 1}}
	if q.Type == dns.TypeAAAA {
		body = &dns.AAAAResource{AAAA: netip.IPv6Loopback().As16()}
	}
	m.Response = true
	m.Answers = []dns.Resource{{Header: h, Body: body}}
	out, _ := m.Pack()
	return out
}
func udpFixture(t *testing.T, fn func([]byte) []byte) string {
	t.Helper()
	c, err := net.ListenPacket("udp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	deferClose := make(chan struct{})
	go func() {
		defer close(deferClose)
		buf := make([]byte, 2048)
		for {
			n, addr, err := c.ReadFrom(buf)
			if err != nil {
				return
			}
			if data := fn(buf[:n]); data != nil {
				c.WriteTo(data, addr)
			}
		}
	}()
	t.Cleanup(func() { c.Close(); <-deferClose })
	return "udp://" + c.LocalAddr().String()
}

func TestTransports(t *testing.T) {
	https := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != "POST" || r.URL.Path != "/dns-query" || r.Header.Get("Content-Type") != "application/dns-message" {
			t.Error("DoH request")
			w.WriteHeader(400)
			return
		}
		b, _ := io.ReadAll(r.Body)
		w.Header().Set("Content-Type", "application/dns-message")
		w.Write(reply(b))
	}))
	defer https.Close()
	roots := x509.NewCertPool()
	roots.AddCert(https.Certificate())
	srv := &tls.Config{Certificates: https.TLS.Certificates, MinVersion: tls.VersionTLS13}
	for _, kind := range []string{"udp", "tcp", "tls", "https", "quic"} {
		t.Run(kind, func(t *testing.T) {
			ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
			defer cancel()
			var address string
			switch kind {
			case "https":
				address = https.URL
			case "udp":
				address = udpFixture(t, reply)
			case "tcp", "tls":
				l, err := net.Listen("tcp4", "127.0.0.1:0")
				if err != nil {
					t.Fatal(err)
				}
				if kind == "tls" {
					l = tls.NewListener(l, srv)
				}
				defer l.Close()
				address = kind + "://" + l.Addr().String()
				go func() {
					for range 2 {
						c, err := l.Accept()
						if err != nil {
							return
						}
						c.SetDeadline(time.Now().Add(4 * time.Second))
						b, err := readFrame(c, false)
						if err == nil {
							c.Write(frame(reply(b)))
						}
						c.Close()
					}
				}()
			case "quic":
				cfg := srv.Clone()
				cfg.NextProtos = []string{"doq"}
				l, err := quic.ListenAddr("127.0.0.1:0", cfg, nil)
				if err != nil {
					t.Fatal(err)
				}
				defer l.Close()
				address = "quic://" + l.Addr().String()
				go func() {
					for range 2 {
						c, err := l.Accept(ctx)
						if err != nil {
							return
						}
						st, err := c.AcceptStream(ctx)
						if err != nil {
							return
						}
						b, err := readFrame(st, true)
						if err != nil || b[0] != 0 || b[1] != 0 {
							return
						}
						st.Write(frame(reply(b)))
						st.Close()
					}
				}()
			}
			r, err := Parse([]string{"test " + address})
			if err != nil {
				t.Fatal(err)
			}
			r.tlsConfig.RootCAs = roots
			ips, err := r.LookupNetIP(ctx, "ip", "hello.test.")
			if err != nil || len(ips) != 2 || ips[0].String() != "127.0.0.1" || ips[1].String() != "::1" {
				t.Fatalf("%v %v", ips, err)
			}
		})
	}
}
func TestGroupBoundaries(t *testing.T) {
	var root, primary, backup atomic.Int32
	base := udpFixture(t, func(b []byte) []byte { root.Add(1); return reply(b) })
	first := udpFixture(t, func(b []byte) []byte {
		primary.Add(1)
		if b[len(b)-3] == 28 {
			return nil
		}
		out := reply(b)
		out[len(out)-1] = 2
		return out
	})
	second := udpFixture(t, func(b []byte) []byte { backup.Add(1); return reply(b) })
	r, err := Parse([]string{". " + base, "internal.test " + first, "internal.test " + second})
	if err != nil {
		t.Fatal(err)
	}
	r.timeout = 300 * time.Millisecond
	ips, err := r.LookupNetIP(t.Context(), "ip", "foo.internal.test")
	if err != nil || len(ips) != 2 || ips[0].String() != "127.0.0.1" || primary.Load() != 2 || backup.Load() != 2 || root.Load() != 0 {
		t.Fatalf("failover mixed responses %v %v", ips, err)
	}
	if _, err = r.LookupNetIP(t.Context(), "ip4", "notinternal.test"); err != nil || root.Load() != 1 {
		t.Fatal("not a label boundary")
	}
	bad := udpFixture(t, func(b []byte) []byte { out := reply(b); out[0] ^= 1; return out })
	r, _ = Parse([]string{". " + base, "internal.test " + bad, "internal.test " + second})
	if _, err = r.LookupNetIP(t.Context(), "ip4", "internal.test"); err == nil || backup.Load() != 2 || root.Load() != 1 {
		t.Fatal("invalid answer was retried")
	}
}
func TestFraming(t *testing.T) {
	q, _, b, err := question("example.test", dns.TypeA, true)
	if err != nil {
		t.Fatal(err)
	}
	f := frame(b)
	for i := 0; i < len(f); i++ {
		if _, err = readFrame(bytes.NewReader(f[:i]), false); err == nil {
			t.Fatal("accepted partial frame")
		}
	}
	both := append(frame(b), f...)
	r := bytes.NewReader(both)
	for range 2 {
		if out, err := readFrame(r, false); err != nil || !bytes.Equal(out, b) {
			t.Fatal("TCP framing")
		}
	}
	if _, err = readFrame(bytes.NewReader(both), true); err == nil {
		t.Fatal("DoQ extra frame")
	}
	out := reply(b)
	out[1] = 1
	if _, err = answers(out, q, 0); err == nil {
		t.Fatal("DoQ nonzero ID")
	}
}
