package proto

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

// A stock net/http client uses absolute-form for a plain HTTP origin, even
// when its connection to the proxy itself uses TLS. Do not use our dialers.
func TestStandardAbsoluteHTTP(t *testing.T) {
	payload := bytes.Repeat([]byte("upload\x00\xff"), 1600)
	var deniedHits, hits atomic.Int32
	blocked := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { deniedHits.Add(1) }))
	defer blocked.Close()
	origin := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		if r.Header.Get("Proxy-Authorization") != "" || r.Header.Get("X-Hop") != "" {
			t.Error("hop header reached origin")
		}
		// Complete the upload before replying. Closing an HTTP/1 connection with
		// unread bytes can reset the stream before the client receives the 302.
		b, e := io.ReadAll(io.LimitReader(r.Body, int64(len(payload)+1)))
		if e != nil || !bytes.Equal(b, payload) || (r.RequestURI != "/upload?q=ok" && r.RequestURI != "/redirect") || r.Method != http.MethodPost || r.Header.Get("Authorization") != "Bearer lab-origin" {
			t.Error("invalid forwarded request")
			w.WriteHeader(400)
			return
		}
		if r.URL.Path == "/redirect" {
			http.Redirect(w, r, blocked.URL, http.StatusFound)
			return
		}
		// net/http can replace Connection with "close" for a one-shot request.
		// Emit the exact nominated response field so the proxy sees a real hop header.
		conn, rw, e := w.(http.Hijacker).Hijack()
		if e != nil {
			t.Error(e)
			return
		}
		defer conn.Close()
		_, _ = fmt.Fprintf(rw, "HTTP/1.1 200 OK\r\nConnection: X-Reply-Hop\r\nX-Reply-Hop: local\r\nProxy-Authenticate: test\r\nContent-Length: %d\r\n\r\n", len(b))
		_, _ = rw.Write(b)
		if e = rw.Flush(); e != nil {
			t.Error(e)
		}
	}))
	defer origin.Close()
	for _, scheme := range []string{"http", "https"} {
		t.Run(scheme, func(t *testing.T) {
			opts := Options{Protocol: scheme, Listen: "127.0.0.1:0", Allow: []string{strings.TrimPrefix(origin.URL, "http://")}, Username: "lab-user", Password: "lab-test"}
			roots := x509.NewCertPool()
			if scheme == "https" {
				cert, key, e := GenerateTLS([]string{"127.0.0.1"}, time.Hour)
				if e != nil {
					t.Fatal(e)
				}
				pair, e := tls.X509KeyPair(cert, key)
				if e != nil || !roots.AppendCertsFromPEM(cert) {
					t.Fatal("test certificate")
				}
				opts.TLSConfig = &tls.Config{Certificates: []tls.Certificate{pair}, MinVersion: tls.VersionTLS13}
			}
			_, addr, stop := startServer(t, opts)
			defer stop()
			for _, tc := range []struct {
				name, target, pass string
				want               int
			}{
				{"post", origin.URL + "/upload?q=ok", opts.Password, 200},
				{"missing-auth", origin.URL, "", 407},
				{"wrong-auth", origin.URL, "wrong", 407},
				{"blocked", blocked.URL, opts.Password, 403},
				{"redirect", origin.URL + "/redirect", opts.Password, 302},
				{"upgrade", origin.URL, opts.Password, 405},
			} {
				t.Run(tc.name, func(t *testing.T) {
					proxy := &url.URL{Scheme: scheme, Host: addr}
					if tc.pass != "" {
						proxy.User = url.UserPassword(opts.Username, tc.pass)
					}
					tr := &http.Transport{ExpectContinueTimeout: 2 * time.Second, Proxy: http.ProxyURL(proxy), TLSClientConfig: &tls.Config{RootCAs: roots, MinVersion: tls.VersionTLS13}, OnProxyConnectResponse: func(context.Context, *url.URL, *http.Request, *http.Response) error {
						t.Error("unexpected CONNECT")
						return http.ErrNotSupported
					}}
					defer tr.CloseIdleConnections()
					client := &http.Client{Transport: tr, Timeout: 5 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
					before := hits.Load()
					req, e := http.NewRequestWithContext(t.Context(), "POST", tc.target, bytes.NewReader(payload))
					if e != nil {
						t.Fatal(e)
					}
					// Let the proxy reject unauthorized requests before starting the upload.
					if tc.want >= 400 {
						req.Header.Set("Expect", "100-continue")
					}
					req.Header.Set("Authorization", "Bearer lab-origin")
					req.Header.Set("Connection", "X-Hop")
					req.Header.Set("X-Hop", "local")
					if tc.name == "upgrade" {
						req.Header.Set("Upgrade", "websocket")
						req.Header.Set("Connection", "Upgrade")
					}
					r, e := client.Do(req)
					if e != nil {
						t.Fatal(e)
					}
					defer r.Body.Close()
					b, e := io.ReadAll(r.Body)
					if e != nil || r.StatusCode != tc.want || deniedHits.Load() != 0 {
						t.Fatalf("status %d want %d, blocked hits %d, err %v", r.StatusCode, tc.want, deniedHits.Load(), e)
					}
					if tc.want == 200 || tc.want == 302 {
						before++
					}
					if hits.Load() != before {
						t.Fatal("unexpected origin request count")
					}
					if tc.want == 200 && (!bytes.Equal(b, payload) || r.Header.Get("Proxy-Authenticate") != "" || r.Header.Get("X-Reply-Hop") != "") {
						t.Fatalf("response bytes=%d proxy-auth=%t hop=%t", len(b), r.Header.Get("Proxy-Authenticate") != "", r.Header.Get("X-Reply-Hop") != "")
					}
					if tc.want == 302 && r.Header.Get("Location") != blocked.URL {
						t.Fatal("redirect was not returned unchanged")
					}
				})
			}
		})
	}
}
