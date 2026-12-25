package app

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"norain.local/norain/internal/proto"
)

// Exercise the original --protocol hy2 entry point as a stock HTTP CONNECT
// client would, including a different root for the end-to-end TLS origin.
func TestHY2ProxyForwardCompatibility(t *testing.T) {
	home := t.TempDir()
	origin := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { _, _ = io.WriteString(w, "roundtrip") }))
	defer origin.Close()
	target := strings.TrimPrefix(origin.URL, "https://")
	cert, key, e := proto.GenerateTLS([]string{"127.0.0.1"}, time.Hour)
	if e != nil {
		t.Fatal(e)
	}
	ca := filepath.Join(home, "lab.pem")
	if e = os.WriteFile(ca, cert, 0600); e != nil {
		t.Fatal(e)
	}
	pair, e := tls.X509KeyPair(cert, key)
	if e != nil {
		t.Fatal(e)
	}
	ctx, cancel := context.WithCancel(t.Context())
	ready := make(chan string, 1)
	done := make(chan error, 1)
	go func() {
		done <- proto.ServeHysteria2Tunnel(ctx, "127.0.0.1:0", "test-secret", []string{target}, &tls.Config{Certificates: []tls.Certificate{pair}}, func(a string) { ready <- a })
	}()
	var endpoint string
	select {
	case endpoint = <-ready:
	case err := <-done:
		cancel()
		t.Fatal(err)
	case <-time.After(6 * time.Second):
		cancel()
		t.Fatal("startup timeout")
	}
	t.Cleanup(func() {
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
	out := run(t, "C1", 0, "proxy", "forward", "--home", home, "--protocol", "hy2", "--endpoint", endpoint, "--ca", ca, "--allow", target, "--pass", "test-secret", "--dry-run")
	if out["transport"] != "quic" || out["protocol"] != "hy2" || out["network_io"] != false || out["udp"] != false {
		t.Fatal("legacy entry point did not report QUIC")
	}
	help := run(t, "C1", 0, "--help", "--home", home)
	if s, _ := help["help"].(string); !strings.Contains(s, "--protocol hy2") || !strings.Contains(s, "Hysteria 2") {
		t.Error("missing protocol help")
	}
	proxy, _ := c17Forward(t, home, target, map[string]string{"--protocol": "hy2", "--endpoint": endpoint, "--pass": "test-secret", "--ca": ca})
	roots := x509.NewCertPool()
	roots.AddCert(origin.Certificate())
	for _, scheme := range []string{"http", "socks5"} {
		tr := &http.Transport{Proxy: http.ProxyURL(&url.URL{Scheme: scheme, Host: proxy}), DisableKeepAlives: true, TLSClientConfig: &tls.Config{RootCAs: roots, MinVersion: tls.VersionTLS13}}
		client := http.Client{Transport: tr, Timeout: 5 * time.Second}
		resp, e := client.Get(origin.URL)
		if e != nil {
			t.Fatal(scheme, e)
		}
		b, e := io.ReadAll(resp.Body)
		resp.Body.Close()
		tr.CloseIdleConnections()
		if e != nil || resp.StatusCode != 200 || string(b) != "roundtrip" {
			t.Fatal(scheme, "roundtrip failed", e)
		}
	}
}
