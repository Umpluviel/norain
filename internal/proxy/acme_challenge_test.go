package proxy

import (
	"context"
	"crypto/tls"
	"errors"
	"io"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/mholt/acmez/v3"
	"github.com/mholt/acmez/v3/acme"
)

// The disposable offline Linux image contains the compiled test executables
// but no compiler. Run this test executable as a real hook in a temp folder.
func TestMain(m *testing.M) {
	if os.Getenv("NORAIN_TEST_ACME_HOOK") == "1" && filepath.Base(os.Args[0]) == "test hook.exe" {
		if len(os.Args) != 4 || (os.Args[1] != "present" && os.Args[1] != "cleanup") {
			os.Exit(2)
		}
		if os.WriteFile(os.Args[1], []byte(os.Args[2]+" "+os.Args[3]), 0600) != nil {
			os.Exit(3)
		}
		os.Exit(0)
	}
	os.Exit(m.Run())
}

func TestACMEDNSHookAndReadiness(t *testing.T) {
	dir := t.TempDir()
	hook := filepath.Join(dir, "test hook.exe")
	self, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	fixture, err := os.ReadFile(self)
	if err != nil {
		t.Fatal(err)
	}
	if err = os.WriteFile(hook, fixture, 0700); err != nil {
		t.Fatal(err)
	}
	t.Setenv("NORAIN_TEST_ACME_HOOK", "1")
	c := testChallenge("dns-01", "proxy.example.org")
	opt, err := normalizeTLSOptions(TLSOptions{Host: c.Identifier.Value, Bind: "192.0.2.44", Challenge: c.Type, AgreeTOS: true, DNSHook: hook})
	if err != nil {
		t.Fatal(err)
	}
	pool := &challengePool{lookupTXT: func(ctx context.Context, name string) ([]string, error) {
		if ctx.Err() != nil {
			t.Fatal("lookup attempted despite cancellation")
		}
		if name != c.DNS01TXTRecordName()+"." {
			t.Fatalf("unexpected lookup: %s", name)
		}
		return []string{"other", c.DNS01KeyAuthorization()}, nil
	}}
	s := newChallengeSolver(opt, pool)
	if err := s.Present(t.Context(), c); err != nil {
		t.Fatal(err)
	}
	if err := s.(acmez.Waiter).Wait(t.Context(), c); err != nil {
		t.Fatal(err)
	}
	if err := s.CleanUp(t.Context(), c); err != nil {
		t.Fatal(err)
	}
	for _, op := range []string{"present", "cleanup"} {
		data, err := os.ReadFile(filepath.Join(dir, op))
		if err != nil || string(data) != c.DNS01TXTRecordName()+" "+c.DNS01KeyAuthorization() {
			t.Fatal("incorrect DNS hook parameters or cwd", op, err)
		}
	}
	opt.DNSHookHash = "changed"
	if err := newChallengeSolver(opt, pool).Present(t.Context(), c); err == nil {
		t.Fatal("allowed modified DNS hook")
	}
}

func TestACMETLSValidationHandshake(t *testing.T) {
	for _, tc := range []struct{ host, sni string }{
		{"edge.example.org", "edge.example.org"},
		{"192.0.2.7", "7.2.0.192.in-addr.arpa"},
		{"2001:db8::1", "1.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.8.b.d.0.1.0.0.2.ip6.arpa"},
	} {
		t.Run(tc.host, func(t *testing.T) {
			pool, ln := loopbackChallenge(t, "443")
			c := testChallenge("tls-alpn-01", tc.host)
			opt := TLSOptions{Host: tc.host, Bind: "127.0.0.1", Challenge: c.Type, AgreeTOS: true}
			s := newChallengeSolver(opt, pool)
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			if err := s.Present(ctx, c); err != nil {
				t.Fatal(err)
			}
			defer s.CleanUp(ctx, c)
			for _, a := range []struct {
				sni, alpn string
				valid     bool
			}{
				{tc.sni, "http/1.1", false},
				{"wrong.example.org", "acme-tls/1", false},
				{tc.sni, "acme-tls/1", true},
			} {
				// Challenge certificates use a self-signed validation extension.
				// The public proxy certificate is verified separately.
				d := tls.Dialer{NetDialer: &net.Dialer{Timeout: 2 * time.Second}, Config: &tls.Config{
					InsecureSkipVerify: true, ServerName: a.sni, NextProtos: []string{a.alpn},
				}}
				conn, err := d.DialContext(ctx, "tcp", ln.Addr().String())
				if conn != nil {
					defer conn.Close()
				}
				if (err == nil) != a.valid {
					t.Fatalf("%v: %v", a, err)
				}
				if a.valid {
					cs := conn.(*tls.Conn).ConnectionState()
					if cs.NegotiatedProtocol != a.alpn || len(cs.PeerCertificates) != 1 ||
						cs.PeerCertificates[0].VerifyHostname(tc.host) != nil {
						t.Fatal("challenge certificate did not identify the selected host")
					}
				}
			}
			cancel()
			_ = ln.(*net.TCPListener).SetDeadline(time.Now().Add(time.Second))
			if conn, err := ln.Accept(); err == nil {
				conn.Close()
				t.Fatal("listener survived cancellation")
			} else if !errors.Is(err, net.ErrClosed) {
				t.Fatal("listener did not close", err)
			}
		})
	}
}

// Exercise the real solver and protocol on a spare loopback port, even on
// machines where another application owns 80/443.
func loopbackChallenge(t *testing.T, port string) (*challengePool, net.Listener) {
	t.Helper()
	ln, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })
	return &challengePool{listen: func(ctx context.Context, network, addr string) (net.Listener, error) {
		if network != "tcp" || addr != "127.0.0.1:"+port {
			t.Fatalf("unexpected ACME listener %s %s", network, addr)
		}
		return ln, nil
	}}, ln
}

func testChallenge(kind, host string) acme.Challenge {
	id := "dns"
	if net.ParseIP(host) != nil {
		id = "ip"
	}
	const token = "verify_001-abcdefghjkmn"
	return acme.Challenge{
		Type: kind, Identifier: acme.Identifier{Type: id, Value: host},
		Token: token, KeyAuthorization: token + ".testAccount",
	}
}

func TestACMEHTTPChallengeIsolation(t *testing.T) {
	pool, ln := loopbackChallenge(t, "80")
	c := testChallenge("http-01", "node.example.org")
	opt := TLSOptions{Host: c.Identifier.Value, Bind: "127.0.0.1", Challenge: c.Type, AgreeTOS: true}
	s := newChallengeSolver(opt, pool)
	if err := s.Present(t.Context(), testChallenge("http-01", "other.example.org")); err == nil {
		t.Fatal("accepted challenge for a different host")
	}
	if err := s.Present(t.Context(), c); err != nil {
		t.Fatal(err)
	}
	client := http.Client{Timeout: 3 * time.Second, Transport: &http.Transport{DisableKeepAlives: true}}
	for _, tc := range []struct {
		host, method, path string
		want               int
	}{
		{opt.Host, "GET", c.HTTP01ResourcePath(), 200},
		{"NODE.example.org:80", "GET", c.HTTP01ResourcePath(), 200},
		{opt.Host, "POST", c.HTTP01ResourcePath(), 404},
		{opt.Host, "GET", c.HTTP01ResourcePath() + "x", 404},
		{"other.example.org", "GET", c.HTTP01ResourcePath(), 404},
	} {
		req, err := http.NewRequestWithContext(t.Context(), tc.method, "http://"+ln.Addr().String()+tc.path, nil)
		if err != nil {
			t.Fatal(err)
		}
		req.Host = tc.host
		res, err := client.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		body, err := io.ReadAll(res.Body)
		res.Body.Close()
		if err != nil || res.StatusCode != tc.want || (string(body) == c.KeyAuthorization) != (tc.want == 200) {
			t.Fatalf("%+v returned status %d or wrong content: %v", tc, res.StatusCode, err)
		}
	}
	if err := s.CleanUp(t.Context(), c); err != nil {
		t.Fatal(err)
	}
	if conn, err := net.DialTimeout("tcp", ln.Addr().String(), time.Second); err == nil {
		conn.Close()
		t.Fatal("challenge listener still accepting connections")
	}
}
