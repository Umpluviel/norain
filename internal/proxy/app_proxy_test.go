package proxy

import (
	"bufio"
	"context"
	"encoding/base64"
	"io"
	"net"
	"net/http"
	"strings"
	"testing"
	"time"

	s "github.com/things-go/go-socks5/statute"
)

func appSocketPair(t *testing.T) (net.Conn, net.Conn) {
	t.Helper()
	ln, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	client, err := net.DialTimeout("tcp4", ln.Addr().String(), 3*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { client.Close() })
	server, err := ln.Accept()
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { server.Close() })
	client.SetDeadline(time.Now().Add(5 * time.Second))
	return client, server
}

func TestAppHTTPConnect(t *testing.T) {
	target, upstream := appSocketPair(t)
	client, _ := appSession(t, func(ctx context.Context, addr string) (net.Conn, error) {
		if addr != "site.invalid:443" {
			t.Errorf("wrong destination %q", addr)
		}
		return upstream, nil
	})
	basic := base64.StdEncoding.EncodeToString([]byte("guest:secret"))
	if _, err := io.WriteString(client, "CONNECT site.invalid:443 HTTP/1.1\r\nHost: site.invalid:443\r\nProxy-Authorization: Basic "+basic+"\r\n\r\nearly payload"); err != nil {
		t.Fatal(err)
	}
	r := bufio.NewReader(client)
	response, err := http.ReadResponse(r, &http.Request{Method: http.MethodConnect})
	if err != nil || response.StatusCode != 200 {
		t.Fatal("CONNECT failed", response, err)
	}
	expectAppBytes(t, target, "early payload")
	io.WriteString(target, "response")
	expectAppBytes(t, r, "response")
}

func TestAppRejectsBadHTTP(t *testing.T) {
	const auth = "Proxy-Authorization: Basic Z3Vlc3Q6c2VjcmV0\r\n"
	for _, tc := range []struct {
		name, target, headers string
		status                int
	}{
		{"missing", "host:443", "", 407},
		{"origin credentials", "host:443", "Authorization: Basic Z3Vlc3Q6c2VjcmV0\r\n", 407},
		{"other profile", "host:443", "Proxy-Authorization: Basic Z3Vlc3Q6b3RoZXI=\r\n", 407},
		{"repeated credentials", "host:443", auth + auth, 407},
		{"no port", "host", auth, 400},
		{"invalid port", "host:65536", auth, 400},
		{"zero port", "host:0", auth, 400},
		{"shared network", "198.19.42.2:443", auth, 403},
		{"mapped shared network", "[::ffff:198.19.42.2]:443", auth, 403},
		{"path", "host:443/path", auth, 400},
		{"nonempty body", "host:443", auth + "Content-Length: 3\r\n", 400},
		{"header limit", "host:443", auth + "X-Padding: " + strings.Repeat("a", 16<<10) + "\r\n", 400},
	} {
		t.Run(tc.name, func(t *testing.T) {
			client, _ := appSession(t, func(context.Context, string) (net.Conn, error) {
				t.Error("dialed without a valid handshake")
				return nil, io.EOF
			})
			io.WriteString(client, "CONNECT "+tc.target+" HTTP/1.1\r\nHost: host\r\n"+tc.headers+"\r\n")
			response, err := http.ReadResponse(bufio.NewReader(client), nil)
			if err != nil || response.StatusCode != tc.status {
				t.Fatal("unexpected response", response, err)
			}
			if tc.status == 407 && response.Header.Get("Proxy-Authenticate") == "" {
				t.Fatal("missing challenge")
			}
		})
	}
}

type appOffHostPeer struct{ net.Conn }

func (c appOffHostPeer) RemoteAddr() net.Addr {
	return &net.TCPAddr{IP: net.IPv4(192, 0, 2, 10), Port: 51000}
}

func TestAppRejectsNonLoopback(t *testing.T) {
	client, server := appSocketPair(t)
	io.WriteString(client, "CONNECT host:443 HTTP/1.1\r\nProxy-Authorization: Basic Z3Vlc3Q6c2VjcmV0\r\n\r\n")
	ServeAppConn(t.Context(), appOffHostPeer{server}, Grant{User: "guest", Password: "secret"}, func(context.Context, string) (net.Conn, error) {
		t.Error("accepted non-loopback client")
		return nil, io.EOF
	})
}

func TestAppSOCKSRequiresPassword(t *testing.T) {
	client, _ := appSession(t, func(context.Context, string) (net.Conn, error) {
		t.Error("dialed without a valid password")
		return nil, io.EOF
	})
	client.Write(append([]byte{5, 1, 2}, s.NewUserPassRequest(1, []byte("guest"), []byte("invalid")).Bytes()...))
	expectAppBytes(t, client, "\x05\x02\x01\x01")
}

func TestAppIndependentProfiles(t *testing.T) {
	var clients, targets [2]net.Conn
	var stops [2]context.CancelFunc
	for i := range clients {
		target, upstream := appSocketPair(t)
		targets[i] = target
		clients[i], stops[i] = appSession(t, func(ctx context.Context, addr string) (net.Conn, error) {
			if addr != "[2001:db8::1]:443" {
				t.Error("wrong IPv6 target", addr)
			}
			return upstream, nil
		})
		io.WriteString(clients[i], "CONNECT [2001:db8::1]:443 HTTP/1.1\r\nHost: [2001:db8::1]:443\r\nProxy-Authorization: Basic Z3Vlc3Q6c2VjcmV0\r\n\r\n")
		expectAppBytes(t, clients[i], "HTTP/1.1 200 Connection Established\r\n\r\n")
		io.WriteString(clients[i], string(rune('a'+i)))
	}
	expectAppBytes(t, targets[0], "a")
	expectAppBytes(t, targets[1], "b")
	stops[0]()
	if _, err := targets[0].Read(make([]byte, 1)); err != io.EOF {
		t.Fatal("first profile did not stop", err)
	}
	io.WriteString(targets[1], "still connected")
	expectAppBytes(t, clients[1], "still connected")
}

func appSession(t *testing.T, dial func(context.Context, string) (net.Conn, error)) (net.Conn, context.CancelFunc) {
	t.Helper()
	client, server := appSocketPair(t)
	ctx, cancel := context.WithCancel(t.Context())
	done := make(chan struct{})
	go func() {
		defer close(done)
		ServeAppConn(ctx, server, Grant{User: "guest", Password: "secret"}, dial)
	}()
	t.Cleanup(func() {
		cancel()
		select {
		case <-done:
		case <-time.After(3 * time.Second):
			t.Error("app proxy did not cancel")
		}
	})
	return client, cancel
}

func expectAppBytes(t *testing.T, r io.Reader, want string) {
	t.Helper()
	got := make([]byte, len(want))
	if _, err := io.ReadFull(r, got); err != nil || string(got) != want {
		t.Fatalf("got %q, want %q: %v", got, want, err)
	}
}

func TestAppSOCKSExitResolvesName(t *testing.T) {
	target, upstream := appSocketPair(t)
	client, cancel := appSession(t, func(ctx context.Context, addr string) (net.Conn, error) {
		if addr != "site.invalid:443" {
			t.Errorf("wrong destination %q", addr)
		}
		return upstream, nil
	})
	addr, _ := s.ParseAddrSpec("site.invalid:443")
	request := append([]byte{5, 2, 0, 2}, s.NewUserPassRequest(1, []byte("guest"), []byte("secret")).Bytes()...)
	request = append(request, (s.Request{Version: 5, Command: s.CommandConnect, DstAddr: addr}).Bytes()...)
	if _, err := client.Write(append(request, "early payload"...)); err != nil {
		t.Fatal(err)
	}
	expectAppBytes(t, client, "\x05\x02\x01\x00")
	result, err := s.ParseReply(client)
	if err != nil || result.Response != 0 {
		t.Fatalf("SOCKS reply %+v, %v", result, err)
	}
	expectAppBytes(t, target, "early payload")
	io.WriteString(target, "response")
	expectAppBytes(t, client, "response")
	cancel()
	for _, c := range []net.Conn{target, client} {
		if _, err := c.Read(make([]byte, 1)); err != io.EOF {
			t.Fatalf("canceled socket remains open: %v", err)
		}
	}
}
