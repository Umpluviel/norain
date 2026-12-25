package proto

import (
	"bytes"
	"crypto/tls"
	"crypto/x509"
	"encoding/binary"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"
)

// This fixture has no dependency on the proxy server or its parsing helpers.
// Each connection can only reach a single local test echo service.
func TestForwardIndependentCONNECT(t *testing.T) {
	target, stop := startTCPEcho(t)
	defer stop()
	for _, scheme := range []string{"http", "https"} {
		t.Run(scheme, func(t *testing.T) {
			h := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if r.Method != http.MethodConnect || r.Host != target || r.RequestURI != target {
					w.WriteHeader(403)
					return
				}
				if r.Header.Get("Proxy-Authorization") != "Basic bGFiOnRlc3Q=" {
					w.WriteHeader(407)
					return
				}
				if scheme == "https" && (r.TLS == nil || r.TLS.Version != tls.VersionTLS13) {
					t.Error("TLS version")
					return
				}
				peer, e := net.DialTimeout("tcp4", target, time.Second)
				if e != nil {
					t.Error(e)
					return
				}
				defer peer.Close()
				c, buf, e := w.(http.Hijacker).Hijack()
				if e != nil {
					t.Error(e)
					return
				}
				defer c.Close()
				_ = c.SetDeadline(time.Now().Add(4 * time.Second))
				_ = peer.SetDeadline(time.Now().Add(4 * time.Second))
				_, _ = fmt.Fprint(c, "HTTP/1.1 200 Connection Established\r\n\r\n")
				data := make([]byte, 32768)
				if _, e = io.ReadFull(buf, data); e != nil {
					t.Error(e)
					return
				}
				if _, e = peer.Write(data); e != nil {
					t.Error(e)
					return
				}
				if _, e = io.CopyN(c, peer, int64(len(data))); e != nil {
					t.Error(e)
				}
			})
			srv := httptest.NewUnstartedServer(h)
			if scheme == "https" {
				srv.StartTLS()
			} else {
				srv.Start()
			}
			defer srv.Close()
			opt := DialOptions{Protocol: scheme, Endpoint: srv.Listener.Addr().String(), Target: target, Timeout: 4 * time.Second}
			denied := func(code string) {
				t.Helper()
				c, e := Dial(t.Context(), opt)
				if e == nil {
					c.Close()
					t.Fatal("accepted unexpected request")
				}
				if e.Error() != code {
					t.Fatalf("want %s got %v", code, e)
				}
			}
			if scheme == "https" {
				opt.TLSConfig = &tls.Config{RootCAs: x509.NewCertPool()}
				denied("IDENTITY_MISMATCH")
				opt.TLSConfig.RootCAs.AddCert(srv.Certificate())
			}
			denied("POLICY_DENIED")
			opt.Username = "lab"
			opt.Password = "test"
			opt.Target = "127.0.0.1:1"
			denied("POLICY_DENIED")
			opt.Target = target
			c, e := Dial(t.Context(), opt)
			if e != nil {
				t.Fatal(e)
			}
			defer c.Close()
			_ = c.SetDeadline(time.Now().Add(5 * time.Second))
			body := bytes.Repeat([]byte{0, 1, 127, 255}, 8192)
			if _, e = c.Write(body); e != nil {
				t.Fatal(e)
			}
			got := make([]byte, len(body))
			if _, e = io.ReadFull(c, got); e != nil || !bytes.Equal(body, got) {
				t.Fatalf("echo: %v", e)
			}
		})
	}
}

func fixtureSOCKSRequest(cmd byte, port int) []byte {
	return []byte{5, cmd, 0, 1, 127, 0, 0, 1, byte(port >> 8), byte(port)}
}

// Check the wire bytes in the opposite direction without using the
// implementation's server, parser or datagram encoder.
func TestForwardIndependentSOCKS(t *testing.T) {
	echo, stop := startTCPEcho(t)
	defer stop()
	target, e := net.ResolveTCPAddr("tcp4", echo)
	if e != nil {
		t.Fatal(e)
	}
	listener, e := net.Listen("tcp4", "127.0.0.1:0")
	if e != nil {
		t.Fatal(e)
	}
	defer listener.Close()
	relay, e := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if e != nil {
		t.Fatal(e)
	}
	defer relay.Close()
	opts := DialOptions{Protocol: "socks5", Endpoint: listener.Addr().String(), Target: echo, Timeout: 4 * time.Second}
	done := make(chan error, 1)
	serve := func(cmd byte) error {
		c, e := listener.Accept()
		if e != nil {
			return e
		}
		defer c.Close()
		_ = c.SetDeadline(time.Now().Add(4 * time.Second))
		b := make([]byte, 32)
		if _, e = io.ReadFull(c, b[:3]); e != nil || !bytes.Equal(b[:3], []byte{5, 1, 0}) {
			return fmt.Errorf("greeting: %v", e)
		}
		_, _ = c.Write([]byte{5, 0})
		want := fixtureSOCKSRequest(1, target.Port)
		if cmd == 3 {
			want = []byte{5, 3, 0, 1, 0, 0, 0, 0, 0, 0}
		}
		if _, e = io.ReadFull(c, b[:10]); e != nil || !bytes.Equal(b[:10], want) {
			return fmt.Errorf("command %d: %v", cmd, e)
		}
		if cmd == 3 {
			_, _ = c.Write(fixtureSOCKSRequest(0, relay.LocalAddr().(*net.UDPAddr).Port))
			_ = relay.SetDeadline(time.Now().Add(3 * time.Second))
			n, a, e := relay.ReadFromUDP(b)
			expected := append([]byte{0, 0, 0, 1, 127, 0, 0, 1, 0, 53}, []byte("udp")...)
			if e != nil || !bytes.Equal(b[:n], expected) {
				return fmt.Errorf("packet: %v", e)
			}
			_, e = relay.WriteToUDP(expected, a)
			return e
		}
		peer, e := net.DialTimeout("tcp4", echo, time.Second)
		if e != nil {
			return e
		}
		defer peer.Close()
		_ = peer.SetDeadline(time.Now().Add(3 * time.Second))
		_, _ = c.Write(fixtureSOCKSRequest(0, peer.LocalAddr().(*net.TCPAddr).Port))
		if _, e = io.CopyN(peer, c, 3); e != nil {
			return e
		}
		_, e = io.CopyN(c, peer, 3)
		return e
	}
	go func() { done <- serve(1) }()
	c, e := Dial(t.Context(), opts)
	if e != nil {
		t.Fatal(e)
	}
	defer c.Close()
	_ = c.SetDeadline(time.Now().Add(4 * time.Second))
	_, _ = c.Write([]byte("tcp"))
	b := make([]byte, 3)
	if _, e = io.ReadFull(c, b); e != nil || string(b) != "tcp" {
		t.Fatalf("TCP: %v", e)
	}
	if e = <-done; e != nil {
		t.Fatal(e)
	}
	go func() { done <- serve(3) }()
	u, e := DialSOCKS5UDP(t.Context(), opts)
	if e != nil {
		t.Fatal(e)
	}
	defer u.Close()
	if e = u.SendTo("127.0.0.1:53", []byte("udp")); e != nil {
		t.Fatal(e)
	}
	source, got, e := u.RecvFrom(4 * time.Second)
	if e != nil || source != "127.0.0.1:53" || string(got) != "udp" {
		t.Fatalf("UDP: %v", e)
	}
	if e = <-done; e != nil {
		t.Fatal(e)
	}
}

func TestForwardIndependentSOCKSCommands(t *testing.T) {
	echo, stop := startUDPEcho(t)
	defer stop()
	target, e := net.ResolveUDPAddr("udp4", echo)
	if e != nil {
		t.Fatal(e)
	}
	_, addr, shutdown := startServer(t, Options{Protocol: "socks5", Listen: "127.0.0.1:0", Allow: []string{echo}, EnableUDP: true})
	defer shutdown()
	for _, cmd := range []byte{2, 3} {
		c, e := net.DialTimeout("tcp4", addr, time.Second)
		if e != nil {
			t.Fatal(e)
		}
		defer c.Close()
		_ = c.SetDeadline(time.Now().Add(4 * time.Second))
		_, _ = c.Write([]byte{5, 1, 0})
		var b [32]byte
		if _, e = io.ReadFull(c, b[:2]); e != nil || b[0] != 5 || b[1] != 0 {
			t.Fatal("greeting", e)
		}
		_, _ = c.Write([]byte{5, cmd, 0, 1, 0, 0, 0, 0, 0, 0})
		if _, e = io.ReadFull(c, b[:10]); e != nil || b[0] != 5 || b[2] != 0 || b[3] != 1 {
			t.Fatal("reply", e)
		}
		if cmd == 2 {
			if b[1] != 7 {
				t.Fatal("BIND must be unsupported")
			}
			continue
		}
		if b[1] != 0 || !net.IP(b[4:8]).IsLoopback() {
			t.Fatal("invalid UDP relay")
		}
		u, e := net.DialUDP("udp4", nil, &net.UDPAddr{IP: net.IP(b[4:8]), Port: int(binary.BigEndian.Uint16(b[8:10]))})
		if e != nil {
			t.Fatal(e)
		}
		defer u.Close()
		_ = u.SetDeadline(time.Now().Add(3 * time.Second))
		packet := append(fixtureSOCKSRequest(0, target.Port), []byte("test")...)
		packet[0] = 0
		_, _ = u.Write(packet)
		n, e := u.Read(b[:])
		if e != nil || !bytes.Equal(b[:n], packet) {
			t.Fatalf("datagram mismatch: %v", e)
		}
	}
}
