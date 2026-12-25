package app

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"testing"
	"time"

	"norain.local/norain/internal/proto"
)

// Opt in with an absolute path to a trusted sing-box 1.14.4 installation.
// No external DNS or public targets. Each inbound has its own loopback origin.
type nativeObject = map[string]any

func nativeFreePort(t *testing.T) int {
	t.Helper()
	l, e := net.Listen("tcp4", "127.0.0.1:0")
	if e != nil {
		t.Fatal(e)
	}
	defer l.Close()
	return l.Addr().(*net.TCPAddr).Port
}

func nativePeer(t *testing.T, engine, dir, proto string, port int) func() {
	t.Helper()
	origin := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprint(w, proto)
	}))
	t.Cleanup(origin.Close)
	target := origin.Listener.Addr().(*net.TCPAddr)
	tls := nativeObject{"enabled": true, "certificate_path": filepath.Join(dir, "cert.pem"), "key_path": filepath.Join(dir, "key.pem")}
	if proto == "hysteria2" {
		tls["alpn"] = []string{"h3"}
	}
	inbound := nativeObject{"type": proto, "listen": "127.0.0.1", "listen_port": port, "users": []nativeObject{{"name": "fixture", "password": "test-only"}}, "tls": tls}
	doc := nativeObject{"inbounds": []nativeObject{inbound}, "outbounds": []nativeObject{{"type": "direct", "tag": "origin"}}, "route": nativeObject{"rules": []nativeObject{{"action": "route", "outbound": "origin", "override_address": "127.0.0.1", "override_port": target.Port}}}}
	data, _ := json.Marshal(doc)

	cmd := exec.CommandContext(t.Context(), engine, "run", "-c", "stdin")
	cmd.Stdin = bytes.NewReader(data)
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	done := make(chan struct{})
	go func() { cmd.Wait(); close(done) }()
	stop := func() { cmd.Process.Kill(); <-done }
	t.Cleanup(stop)
	select {
	case <-done:
		t.Fatal("peer exited", proto)
	case <-time.After(300 * time.Millisecond):
	}
	return stop
}

func TestNativeProxyInterop(t *testing.T) {
	engine := os.Getenv("NORAIN_TEST_SING_BOX")
	if !filepath.IsAbs(engine) {
		t.Skip("set NORAIN_TEST_SING_BOX for local interop")
	}
	dir := t.TempDir()
	cert, key, e := proto.GenerateTLS([]string{"rc3.test"}, time.Hour)
	if e != nil {
		t.Fatal(e)
	}
	ca := filepath.Join(dir, "cert.pem")
	if err := os.WriteFile(ca, cert, 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "key.pem"), key, 0600); err != nil {
		t.Fatal(err)
	}
	hp, tp := nativeFreePort(t), nativeFreePort(t)
	stopHY := nativePeer(t, engine, dir, "hysteria2", hp)
	stopTCP := nativePeer(t, engine, dir, "trojan", tp)
	t.Setenv("RC3_TEST_CREDENTIAL", "test-only")
	for _, protocol := range []string{"hy2", "trojan", "auto"} {
		t.Run(protocol, func(t *testing.T) {
			addr := func(port int) string { return fmt.Sprintf("127.0.0.1:%d", port) }
			opts := map[string]string{"--protocol": protocol, "--endpoint": addr(hp), "--sni": "rc3.test", "--pass-env": "RC3_TEST_CREDENTIAL", "--ca": ca, "--listen": addr(0), "--allow": "rc3.invalid:80", "--steam-direct": "true", "--server-direct": "true"}
			if protocol == "trojan" {
				opts["--endpoint"] = addr(tp)
			}
			if protocol == "auto" {
				opts["--fallback-endpoint"] = addr(tp)
			}
			ctx, cancel := context.WithCancel(t.Context())
			done := make(chan struct{})
			ready := make(chan string, 1)
			var err error
			var result Result
			go func() {
				defer close(done)
				result, err = serveProxyForward(ctx, "C1", opts, func(a string) { ready <- a })
			}()
			defer func() {
				cancel()
				<-done
				if err != nil {
					t.Errorf("forwarder: %v", err)
				}
				if protocol == "auto" && err == nil {
					st := result["stats"].(proto.ForwardSnapshot)
					if st.Fallbacks != 1 || st.Paths["upstream"].Transport != "hy2" {
						t.Errorf("unexpected stats %+v", st)
					}
				}
			}()
			var address string
			select {
			case <-done:
				t.Fatal(err)
			case address = <-ready:
			case <-time.After(5 * time.Second):
				t.Fatal("startup")
			}
			request := func(scheme, want string) {
				t.Helper()
				proxy, _ := url.Parse(scheme + "://" + address)
				transport := &http.Transport{Proxy: http.ProxyURL(proxy), DisableKeepAlives: true}
				defer transport.CloseIdleConnections()
				client := http.Client{Transport: transport, Timeout: 9 * time.Second}
				res, e := client.Get("http://rc3.invalid/payload")
				if e != nil {
					t.Fatal(e)
				}
				defer res.Body.Close()
				b, e := io.ReadAll(res.Body)
				if e != nil || string(b) != want {
					t.Fatalf("via %s want %s got %d %q err=%v", scheme, want, res.StatusCode, b, e)
				}
				t.Log(scheme, "via", want)
			}
			switch protocol {
			case "auto":
				request("http", "hysteria2")
				stopHY()
				request("socks5", "trojan")
				nativePeer(t, engine, dir, "hysteria2", hp)
				stopTCP()
				request("http", "hysteria2")
			case "hy2":
				request("http", "hysteria2")
				request("socks5", "hysteria2")
			case "trojan":
				request("http", "trojan")
				request("socks5", "trojan")
			}
		})
	}
}
