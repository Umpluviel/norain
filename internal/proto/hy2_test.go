package proto

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"io"
	"net"
	"sync"
	"testing"
	"time"
)

type hyLab struct {
	Mode, Endpoint, Auth, SNI, TCP, UDP string
	Cert, Key, Nonce                    []byte
}

func testHY(t *testing.T) hyLab {
	t.Helper()
	tcp, closeTCP := startTCPEcho(t)
	t.Cleanup(closeTCP)
	udp, closeUDP := startUDPEcho(t)
	t.Cleanup(closeUDP)
	cert, key, err := GenerateTLS([]string{"hy.test"}, time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	return hyLab{TCP: tcp, UDP: udp, Endpoint: "127.0.0.1:0", SNI: "hy.test", Auth: hex.EncodeToString(hyNonce()), Cert: cert, Key: key}
}
func hyNonce() []byte { p := make([]byte, 64); rand.Read(p); return p }
func (h hyLab) clientTLS() *tls.Config {
	roots := x509.NewCertPool()
	roots.AppendCertsFromPEM(h.Cert)
	return &tls.Config{RootCAs: roots, ServerName: h.SNI, MinVersion: tls.VersionTLS13}
}
func (h *hyLab) start(t *testing.T, more ...string) func() {
	t.Helper()
	pair, err := tls.X509KeyPair(h.Cert, h.Key)
	if err != nil {
		t.Fatal(err)
	}
	cfg := &tls.Config{Certificates: []tls.Certificate{pair}}
	endpoint := h.Endpoint
	return hyStart(t, &h.Endpoint, func(ctx context.Context, ready func(string)) error {
		return ServeHysteria2Tunnel(ctx, endpoint, h.Auth, append([]string{h.TCP, h.UDP}, more...), cfg, ready)
	})
}
func hyStart(t *testing.T, addr *string, serve func(context.Context, func(string)) error) func() {
	t.Helper()
	ctx, cancel := context.WithCancel(t.Context())
	ready := make(chan string, 1)
	done := make(chan error, 1)
	go func() { done <- serve(ctx, func(s string) { ready <- s }) }()
	select {
	case *addr = <-ready:
	case err := <-done:
		cancel()
		t.Fatal("startup", err)
	case <-time.After(6 * time.Second):
		cancel()
		t.Fatal("startup timeout")
	}
	stop := sync.OnceFunc(func() {
		cancel()
		select {
		case err := <-done:
			if err != nil {
				t.Error(err)
			}
		case <-time.After(5 * time.Second):
			t.Error("shutdown timeout")
		}
	})
	t.Cleanup(stop)
	return stop
}

func hyEchoTCP(t *testing.T, c net.Conn) {
	t.Helper()
	defer c.Close()
	_ = c.SetDeadline(time.Now().Add(5 * time.Second))
	b := hyNonce()
	reply := make([]byte, len(b))
	if _, err := c.Write(b); err != nil {
		t.Fatal(err)
	}
	if _, err := io.ReadFull(c, reply); err != nil || !bytes.Equal(reply, b) {
		t.Fatal("echo mismatch", err)
	}
}
func hyEchoUDP(t *testing.T, c *Hysteria2UDP, dst string, n int) {
	t.Helper()
	data := make([]byte, n)
	rand.Read(data)
	if err := c.Send(data, dst); err != nil {
		t.Fatal(err)
	}
	timer := time.AfterFunc(5*time.Second, func() { _ = c.Close() })
	defer timer.Stop()
	b, src, err := c.Receive()
	if err != nil || src != dst || !bytes.Equal(b, data) {
		t.Fatal("UDP echo mismatch", err, len(b))
	}
}
func (h hyLab) exercise(t *testing.T) {
	t.Helper()
	for _, network := range []string{"tcp", "udp"} {
		t.Run(network, func(t *testing.T) {
			switch network {
			case "tcp":
				c, err := DialHysteria2Tunnel(t.Context(), h.Endpoint, h.TCP, h.Auth, h.clientTLS())
				if err != nil {
					t.Fatal(err)
				}
				hyEchoTCP(t, c)
			case "udp":
				c, err := DialHysteria2UDP(t.Context(), h.Endpoint, h.Auth, h.clientTLS())
				if err != nil {
					t.Fatal(err)
				}
				defer c.Close()
				hyEchoUDP(t, c, h.UDP, 64)
				hyEchoUDP(t, c, h.UDP, 2800)
			}
		})
	}
}
func (h hyLab) reject(t *testing.T) {
	t.Helper()
	for _, code := range []string{"AUTH_FAILED", "INVALID_TLS_CONFIG", "WRONG_CA"} {
		t.Run(code, func(t *testing.T) {
			auth := h.Auth
			cfg := h.clientTLS()
			want := code
			switch code {
			case "AUTH_FAILED":
				auth += "x"
			case "INVALID_TLS_CONFIG":
				cfg.ServerName = "wrong.test"
			case "WRONG_CA":
				cfg.RootCAs = x509.NewCertPool()
				want = "INVALID_TLS_CONFIG"
			}
			for _, network := range []string{"tcp", "udp"} {
				var err error
				if network == "tcp" {
					c, e := DialHysteria2Tunnel(t.Context(), h.Endpoint, h.TCP, auth, cfg)
					if e == nil {
						_ = c.Close()
					}
					err = e
				} else {
					c, e := DialHysteria2UDP(t.Context(), h.Endpoint, auth, cfg)
					if e == nil {
						_ = c.Close()
					}
					err = e
				}
				if err == nil || err.Error() != want {
					t.Errorf("%s: want %s got %v", network, want, err)
				}
			}
		})
	}
}

func TestHY2Standard(t *testing.T) {
	h := testHY(t)
	extra, end := startUDPEcho(t)
	defer end()
	stop := h.start(t, extra)
	h.reject(t)
	h.exercise(t)
	c, err := DialHysteria2UDP(t.Context(), h.Endpoint, h.Auth, h.clientTLS())
	if err != nil {
		t.Fatal(err)
	}
	hyEchoUDP(t, c, h.UDP, 37)
	hyEchoUDP(t, c, extra, 91)
	_ = c.Close()
	_ = c.Close()
	stop()
	h.start(t)
	h.exercise(t)
}

func TestHY2FixedForward(t *testing.T) {
	h := testHY(t)
	h.start(t)
	for _, network := range []string{"tcp", "udp"} {
		t.Run(network, func(t *testing.T) {
			o := HY2ForwardOptions{Listen: "127.0.0.1:0", Endpoint: h.Endpoint, Target: h.TCP, Network: network, Auth: h.Auth, TLS: h.clientTLS()}
			if network == "udp" {
				o.Target = h.UDP
			}
			var addr string
			hyStart(t, &addr, o.Serve)
			for range 2 {
				c, err := net.DialTimeout(network, addr, time.Second)
				if err != nil {
					t.Fatal(err)
				}
				hyEchoTCP(t, c)
			}
		})
	}
}

func TestHY2URI(t *testing.T) {
	raw, e := ExportHysteria2URI("u:p@abc?x#", "::1", 443, "lab.test", "示例")
	if e != nil {
		t.Fatal(e)
	}
	endpoint, p, sni, e := ParseHysteria2URI(raw)
	if e != nil || endpoint != "[::1]:443" || p != "u:p@abc?x#" || sni != "lab.test" {
		t.Fatal("URI roundtrip failed")
	}
	for _, uri := range []string{"hy2://test@localhost/?insecure=1", "hy2://test@localhost/?pinSHA256=a", "hy2://test@localhost/?sni=x&sni=y", "http://test@localhost", "hy2://localhost"} {
		if _, _, _, e := ParseHysteria2URI(uri); e == nil {
			t.Fatal("unsupported URI accepted")
		}
	}
}
