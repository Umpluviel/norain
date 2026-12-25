package proto

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"
)

func TestAutoUpstreamFailurePolicy(t *testing.T) {
	for _, code := range []string{"AUTH_FAILED", "POLICY_DENIED", "INVALID_TLS_CONFIG", "IDENTITY_MISMATCH", "CHANNEL_FAILED", "INVALID_ARGUMENT"} {
		t.Run(code, func(t *testing.T) {
			a := autoUpstream{stats: new(ForwardStats), now: time.Now,
				hy2:    func(context.Context, string) (net.Conn, error) { return nil, errors.New(code) },
				trojan: func(context.Context, string) (net.Conn, error) { t.Fatal("unexpected fallback"); return nil, nil }}
			if _, err := a.dial(t.Context(), "example.test:80"); err == nil || err.Error() != code {
				t.Fatal(err)
			}
		})
	}
}
func TestAutoRecovery(t *testing.T) {
	clock := time.Now()
	hyCalls, tcpCalls := 0, 0
	a := autoUpstream{stats: new(ForwardStats), now: func() time.Time { return clock },
		hy2: func(context.Context, string) (net.Conn, error) {
			hyCalls++
			if hyCalls == 1 {
				return nil, errors.New("TARGET_UNAVAILABLE")
			}
			return nil, nil
		},
		trojan: func(context.Context, string) (net.Conn, error) { tcpCalls++; return nil, nil }}
	for i, step := range []time.Duration{0, 29 * time.Second, time.Second} {
		clock = clock.Add(step)
		if _, e := a.dial(t.Context(), "example.test:443"); e != nil {
			t.Fatal(e)
		}
		if i == 1 && hyCalls != 1 {
			t.Error("cooldown ignored")
		}
	}
	st := a.stats.Snapshot()
	if tcpCalls != 2 || hyCalls != 2 || st.Fallbacks != 2 || st.Paths["upstream"].Transport != "hy2" {
		t.Fatal(st)
	}
}

func TestNativeRouteSelection(t *testing.T) {
	f, e := localRules(t.Context(), ForwardOptions{SteamDirect: true, ServerDirect: true, RemoteEndpoint: "127.0.0.1:443"}, "auto")
	if e != nil {
		t.Fatal(e)
	}
	for _, target := range []string{"127.0.0.1:22", "store.steampowered.com:443", "cdn.steamcontent.com:80", "akamai.steamstatic.com:443"} {
		if !f(target) {
			t.Errorf("expected direct %s", target)
		}
	}
	for _, target := range []string{"127.0.0.2:22", "community.akamai.steamstatic.com:443", "steamcommunity.com:443", "notsteamcontent.com:80", "cdn.steamcontent.com.example:443", "chatgpt.com:443"} {
		if f(target) {
			t.Errorf("unexpected direct %s", target)
		}
	}
	off, e := localRules(t.Context(), ForwardOptions{}, "hy2")
	if e != nil || off("store.steampowered.com:443") {
		t.Fatal("direct must be opt-in")
	}
}

func TestNativeDirectMixed(t *testing.T) {
	origin := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Proxy-Authorization") != "" || r.Header.Get("X-Hop") != "" || r.RequestURI != "/payload" {
			t.Error("proxy headers or authority leaked")
		}
		io.Copy(w, r.Body)
	}))
	defer origin.Close()
	tlsOrigin := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { fmt.Fprint(w, "connect") }))
	defer tlsOrigin.Close()
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	stats := new(ForwardStats)
	ready := make(chan string, 1)
	done := make(chan error, 1)
	go func() {
		done <- ServeForward(ctx, ForwardOptions{Listen: "127.0.0.1:0", RemoteProtocol: "direct", Allow: []string{origin.Listener.Addr().String(), tlsOrigin.Listener.Addr().String()}, Stats: stats}, func(a string) { ready <- a })
	}()
	var addr string
	select {
	case addr = <-ready:
	case err := <-done:
		t.Fatal(err)
	case <-time.After(5 * time.Second):
		t.Fatal("proxy did not start")
	}
	for _, scheme := range []string{"http", "socks5", "connect"} {
		t.Run(scheme, func(t *testing.T) {
			endpoint, want := origin.URL+"/payload", "body"
			proxyScheme := scheme
			if scheme == "connect" {
				proxyScheme, endpoint, want = "http", tlsOrigin.URL, "connect"
			}
			p, _ := url.Parse(proxyScheme + "://" + addr)
			tr := tlsOrigin.Client().Transport.(*http.Transport).Clone()
			tr.Proxy = http.ProxyURL(p)
			tr.DisableKeepAlives = true
			defer tr.CloseIdleConnections()
			client := http.Client{Transport: tr, Timeout: 5 * time.Second}
			req, _ := http.NewRequest("POST", endpoint, strings.NewReader("body"))
			if scheme == "http" {
				req.Header.Set("Connection", "X-Hop")
				req.Header.Set("X-Hop", "private")
				req.Header.Set("Proxy-Authorization", "Basic dGVzdA==")
				req.Header.Set("Expect", "100-continue")
			}
			res, e := client.Do(req)
			if e != nil {
				t.Fatal(e)
			}
			defer res.Body.Close()
			b, e := io.ReadAll(res.Body)
			if e != nil || string(b) != want {
				t.Fatalf("response %d %q %v", res.StatusCode, b, e)
			}
		})
	}
	c, e := net.DialTimeout("tcp", addr, time.Second)
	if e != nil {
		t.Fatal(e)
	}
	c.SetDeadline(time.Now().Add(time.Second))
	fmt.Fprint(c, "GET http://denied.invalid/ HTTP/1.1\r\nHost: denied.invalid\r\n\r\n")
	b, _ := io.ReadAll(c)
	c.Close()
	if !strings.HasPrefix(string(b), "HTTP/1.1 403") {
		t.Fatalf("allow list %q", b)
	}
	if _, e = dialDirect(ctx, addr, addr); e == nil {
		t.Fatal("self-loop")
	}
	cancel()
	if e = <-done; e != nil {
		t.Fatal(e)
	}
	s := stats.Snapshot()
	if s.Paths["direct"].Connected != 3 || s.Denied != 1 || s.Active != 0 {
		t.Fatal(s)
	}
}
