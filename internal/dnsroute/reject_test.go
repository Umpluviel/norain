package dnsroute

import (
	"context"
	"crypto/tls"
	"crypto/x509"

	"net/http/httptest"
	"sync/atomic"
	"testing"
	"time"

	"github.com/quic-go/quic-go"
)

func TestEncryptedDNSRejects(t *testing.T) {
	https := httptest.NewTLSServer(nil)
	defer https.Close()
	roots := x509.NewCertPool()
	roots.AddCert(https.Certificate())
	var fallback atomic.Int32
	backup := udpFixture(t, func(q []byte) []byte { fallback.Add(1); return reply(q) })
	for _, tc := range []string{"https-wrong-name", "tls-wrong-name", "quic-wrong-name", "quic-wrong-alpn", "quic-short", "quic-extra", "quic-id"} {
		t.Run(tc, func(t *testing.T) {
			ctx, cancel := context.WithTimeout(t.Context(), 6*time.Second)
			defer cancel()
			cfg := &tls.Config{Certificates: https.TLS.Certificates, MinVersion: tls.VersionTLS13}
			var target string
			sent := make(chan bool, 1)
			switch tc {
			case "https-wrong-name":
				target = https.URL + " wrong.test"
			case "tls-wrong-name":
				l, err := tls.Listen("tcp4", "127.0.0.1:0", cfg)
				if err != nil {
					t.Fatal(err)
				}
				defer l.Close()
				target = "tls://" + l.Addr().String() + " wrong.test"
				go func() {
					c, err := l.Accept()
					if err != nil {
						return
					}
					defer c.Close()
					c.(*tls.Conn).HandshakeContext(ctx)
				}()
			default:
				cfg.NextProtos = []string{"doq"}
				if tc == "quic-wrong-alpn" {
					cfg.NextProtos = []string{"not-doq"}
				}
				l, err := quic.ListenAddr("127.0.0.1:0", cfg, nil)
				if err != nil {
					t.Fatal(err)
				}
				defer l.Close()
				target = "quic://" + l.Addr().String()
				if tc == "quic-wrong-name" {
					target += " wrong.test"
				}
				go func() {
					c, err := l.Accept(ctx)
					if err != nil {
						return
					}
					st, err := c.AcceptStream(ctx)
					if err != nil {
						return
					}
					b, err := readFrame(st, true)
					if err != nil {
						return
					}
					data := frame(reply(b))
					switch tc {
					case "quic-short":
						data = data[:len(data)-1]
					case "quic-extra":
						data = append(data, 0)
					case "quic-id":
						data[3] = 1
					}
					_, err = st.Write(data)
					sent <- err == nil && st.Close() == nil
				}()
			}
			r, err := Parse([]string{". " + target, ". " + backup})
			if err != nil {
				t.Fatal(err)
			}
			r.tlsConfig.RootCAs = roots
			if ips, err := r.LookupNetIP(ctx, "ip4", "hello.test"); err == nil || err == ErrUnavailable || len(ips) != 0 || fallback.Load() != 0 || ctx.Err() != nil {
				t.Fatalf("expected rejection without fallback, got %v %v backup=%d", ips, err, fallback.Load())
			}
			switch tc {
			case "quic-short", "quic-extra", "quic-id":
				select {
				case ok := <-sent:
					if !ok {
						t.Fatal("failed to deliver malformed fixture")
					}
				case <-ctx.Done():
					t.Fatal("fixture not sent")
				}
			}
		})
	}
}
