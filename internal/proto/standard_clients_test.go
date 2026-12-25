package proto

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

// The client only uses net/http, including its built-in SOCKS5 implementation.
// Separate ephemeral roots distinguish TLS to the proxy from TLS to the origin.
func TestStandardProxyClients(t *testing.T) {
	upload := bytes.Repeat([]byte("upload\x00\xff"), 10000)
	download := bytes.Repeat([]byte("response\x00\x01"), 9000)
	var hits atomic.Int32
	origin := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		body, err := io.ReadAll(io.LimitReader(r.Body, int64(len(upload)+1)))
		if err != nil || r.Method != http.MethodPost || !bytes.Equal(body, upload) || r.Header.Get("Proxy-Authorization") != "" {
			t.Errorf("invalid origin request, %d bytes, err=%v", len(body), err)
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		_, _ = w.Write(download)
	}))
	defer origin.Close()
	var deniedHits atomic.Int32
	denied := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		deniedHits.Add(1)
		w.WriteHeader(http.StatusTeapot)
	}))
	defer denied.Close()

	for _, scheme := range []string{ProtocolHTTP, ProtocolHTTPS, ProtocolSOCKS5} {
		t.Run(scheme, func(t *testing.T) {
			opts := Options{Protocol: scheme, Listen: "127.0.0.1:0", Allow: []string{origin.Listener.Addr().String()}, Username: "fixture", Password: "fixture-only"}
			roots := x509.NewCertPool()
			roots.AddCert(origin.Certificate())
			roots.AddCert(denied.Certificate())
			if scheme == ProtocolHTTPS {
				cert, key, err := GenerateTLS([]string{"127.0.0.1"}, time.Hour)
				if err != nil {
					t.Fatal(err)
				}
				pair, err := tls.X509KeyPair(cert, key)
				if err != nil || !roots.AppendCertsFromPEM(cert) {
					t.Fatalf("test proxy certificate: %v", err)
				}
				opts.TLSConfig = &tls.Config{Certificates: []tls.Certificate{pair}, MinVersion: tls.VersionTLS13}
			}
			server, addr, stop := startServer(t, opts)
			defer stop()
			for _, tc := range []struct {
				name, target, password string
				wantStatus             int
				socksError             string
			}{
				{"authenticated", origin.URL, opts.Password, 200, ""},
				{"no-auth", origin.URL, "", 407, "no acceptable authentication methods"},
				{"blocked-target", denied.URL, opts.Password, 403, "connection not allowed by ruleset"},
			} {
				t.Run(tc.name, func(t *testing.T) {
					proxyURL := &url.URL{Scheme: scheme, Host: addr}
					if tc.password != "" {
						proxyURL.User = url.UserPassword(opts.Username, tc.password)
					}
					var status atomic.Int32
					transport := &http.Transport{
						Proxy: http.ProxyURL(proxyURL), DisableKeepAlives: true,
						TLSClientConfig: &tls.Config{RootCAs: roots, MinVersion: tls.VersionTLS13},
						OnProxyConnectResponse: func(_ context.Context, _ *url.URL, _ *http.Request, r *http.Response) error {
							status.Store(int32(r.StatusCode))
							return nil
						},
					}
					defer transport.CloseIdleConnections()
					client := &http.Client{Transport: transport, Timeout: 5 * time.Second}
					before := server.Stats()
					requests := hits.Load()
					resp, err := client.Post(tc.target, "application/octet-stream", bytes.NewReader(upload))
					if resp != nil {
						defer resp.Body.Close()
					}
					if scheme != ProtocolSOCKS5 && int(status.Load()) != tc.wantStatus {
						t.Fatalf("CONNECT status %d, want %d, err=%v", status.Load(), tc.wantStatus, err)
					}
					if tc.wantStatus != 200 {
						if err == nil || resp != nil || (scheme == ProtocolSOCKS5 && !strings.Contains(err.Error(), tc.socksError)) || hits.Load() != requests || deniedHits.Load() != 0 || server.Stats().Rejected != before.Rejected+1 {
							t.Fatalf("expected policy rejection, err=%v stats=%+v", err, server.Stats())
						}
						return
					}
					if err != nil {
						t.Fatal(err)
					}
					body, err := io.ReadAll(resp.Body)
					if err != nil || resp.StatusCode != 200 || resp.TLS == nil || len(resp.TLS.VerifiedChains) == 0 || !bytes.Equal(body, download) || hits.Load() != requests+1 {
						t.Fatalf("origin status=%d bytes=%d err=%v", resp.StatusCode, len(body), err)
					}
				})
			}
			deadline := time.Now().Add(3 * time.Second)
			for server.Stats().Active != 0 && time.Now().Before(deadline) {
				time.Sleep(10 * time.Millisecond)
			}
			stats := server.Stats()
			if stats.Active != 0 || stats.Total != 3 || stats.Rejected != 2 || stats.BytesTX == 0 || stats.BytesRX == 0 {
				t.Fatalf("unexpected final stats: %+v", stats)
			}
		})
	}
}
