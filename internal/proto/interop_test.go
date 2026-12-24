package proto

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

// TestModeABCDPureGo covers modes A and C and a profile export/import round trip.
// Modes B and D still need an independent proxy server.
func TestModeABCDPureGo(t *testing.T) {
	serveTarget := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.WriteString(w, "NORAIN_PURE_GO_OK:"+r.URL.Path)
	})
	target := httptest.NewServer(serveTarget)
	defer target.Close()
	targetHostPort := target.Listener.Addr().String()

	// Mode A: Norain client and Norain HTTPS proxy.
	dir := t.TempDir()
	certPEM, keyPEM, err := GenerateTLS([]string{"127.0.0.1", "localhost"}, time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	certPath := filepath.Join(dir, "proxy.crt")
	keyPath := filepath.Join(dir, "proxy.key")
	if err := os.WriteFile(certPath, certPEM, 0644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(keyPath, keyPEM, 0600); err != nil {
		t.Fatal(err)
	}
	srvTLS, err := LoadServerTLS(certPath, keyPath)
	if err != nil {
		t.Fatal(err)
	}

	httpsProxy, httpsAddr, stopHTTPS := startServer(t, Options{
		Protocol:  ProtocolHTTPS,
		Listen:    "127.0.0.1:0",
		Allow:     []string{targetHostPort},
		TLSConfig: srvTLS,
	})
	defer stopHTTPS()

	clientTLS, err := LoadClientTLS(certPath, "127.0.0.1")
	if err != nil {
		t.Fatal(err)
	}
	// Dial through HTTPS proxy using Norain client (Mode A)
	conn, err := Dial(context.Background(), DialOptions{
		Protocol:  ProtocolHTTPS,
		Endpoint:  httpsAddr,
		Target:    targetHostPort,
		TLSConfig: clientTLS,
	})
	if err != nil {
		t.Fatalf("Mode A https dial failed: %v", err)
	}
	_, _ = io.WriteString(conn, "GET /mode-a HTTP/1.1\r\nHost: "+targetHostPort+"\r\nConnection: close\r\n\r\n")
	raw, _ := io.ReadAll(conn)
	conn.Close()
	if !strings.Contains(string(raw), "NORAIN_PURE_GO_OK:/mode-a") {
		t.Fatalf("Mode A unexpected response: %s", string(raw))
	}

	// A separate ephemeral identity lets net/http verify the HTTPS origin
	// inside the CONNECT tunnel without using the host's trust store.
	originCert, originKey, err := GenerateTLS([]string{"127.0.0.1"}, time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	pair, err := tls.X509KeyPair(originCert, originKey)
	if err != nil {
		t.Fatal(err)
	}
	origin := httptest.NewUnstartedServer(serveTarget)
	origin.TLS = &tls.Config{Certificates: []tls.Certificate{pair}, MinVersion: tls.VersionTLS13}
	origin.StartTLS()
	defer origin.Close()
	allow := []string{targetHostPort, origin.Listener.Addr().String()}
	httpProxy, httpAddr, stopHTTP := startServer(t, Options{
		Protocol: ProtocolHTTP,
		Listen:   "127.0.0.1:0",
		Allow:    allow,
	})
	defer stopHTTP()

	bundleDir := filepath.Join(dir, "mode-d")
	p, _, err := Import("url", []byte("http://"+httpAddr))
	if err != nil {
		t.Fatal(err)
	}
	res, err := ExportStandalone(bundleDir, p, allow, false)
	if err != nil || res["norain_runtime_required"] != false {
		t.Fatalf("Mode D export failed: %+v err=%v", res, err)
	}
	// Read ONLY exported client.url and manifest.json
	exportedURL := strings.TrimSpace(string(mustRead(t, filepath.Join(bundleDir, "client.url"))))
	var manifest map[string]any
	if err := json.Unmarshal(mustRead(t, filepath.Join(bundleDir, "manifest.json")), &manifest); err != nil {
		t.Fatal(err)
	}
	if manifest["norain_runtime_required"] != false {
		t.Fatalf("unexpected manifest: %+v", manifest)
	}
	pURL, err := url.Parse(exportedURL)
	if err != nil {
		t.Fatal(err)
	}
	if pURL.Scheme != "http" || pURL.Host != httpAddr {
		t.Fatalf("unexpected proxy URL: %q", exportedURL)
	}
	t.Run("ModeC_StandardClientCONNECT", func(t *testing.T) {
		roots := x509.NewCertPool()
		roots.AddCert(origin.Certificate())
		var status atomic.Int32
		transport := &http.Transport{
			Proxy:           http.ProxyURL(pURL),
			TLSClientConfig: &tls.Config{RootCAs: roots, MinVersion: tls.VersionTLS13},
			OnProxyConnectResponse: func(_ context.Context, _ *url.URL, _ *http.Request, resp *http.Response) error {
				status.Store(int32(resp.StatusCode))
				return nil
			},
		}
		defer transport.CloseIdleConnections()
		client := &http.Client{Transport: transport, Timeout: 5 * time.Second}
		resp, err := client.Get(origin.URL + "/mode-c")
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()
		body, err := io.ReadAll(resp.Body)
		if err != nil || status.Load() != http.StatusOK || resp.StatusCode != http.StatusOK ||
			resp.TLS == nil || len(resp.TLS.VerifiedChains) == 0 || string(body) != "NORAIN_PURE_GO_OK:/mode-c" {
			t.Fatalf("CONNECT %d, origin %d, body %q, error %v", status.Load(), resp.StatusCode, body, err)
		}

		// The existing loopback HTTPS listener is outside this proxy's allowlist.
		// Require a policy response before upstream dialing.
		before := httpsProxy.Stats().Total
		status.Store(0)
		blocked, err := client.Get("https://" + httpsAddr + "/forbidden")
		if blocked != nil {
			blocked.Body.Close()
		}
		if err == nil || status.Load() != http.StatusForbidden || httpProxy.Stats().Rejected != 1 ||
			httpsProxy.Stats().Total != before {
			t.Fatalf("disallowed CONNECT %d, error %v, stats %+v", status.Load(), err, httpProxy.Stats())
		}
	})

	// Re-import the URL into Norain with the same running proxy to check
	// the exported profile round trip.
	p2, _, err := Import("url", []byte(pURL.String()))
	if err != nil {
		t.Fatal(err)
	}
	c2, err := Dial(context.Background(), DialOptions{
		Protocol: p2.Protocol,
		Endpoint: p2.Endpoint(),
		Target:   targetHostPort,
	})
	if err != nil {
		t.Fatalf("connect from exported URL failed: %v", err)
	}
	_, _ = io.WriteString(c2, "GET /mode-d HTTP/1.1\r\nHost: "+targetHostPort+"\r\nConnection: close\r\n\r\n")
	raw2, _ := io.ReadAll(c2)
	c2.Close()
	if !strings.Contains(string(raw2), "NORAIN_PURE_GO_OK:/mode-d") {
		t.Fatalf("profile round trip: unexpected response: %s", string(raw2))
	}
}

func mustRead(t *testing.T, path string) []byte {
	t.Helper()
	b, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	return b
}
