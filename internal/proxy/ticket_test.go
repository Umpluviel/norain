package proxy

import (
	"bytes"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// Both services use the same test certificate, trusted only by this fixture.
// The SOCKS5 client stops after authentication, before any outbound request.
func TestPublicTicketLifecycle(t *testing.T) {
	p := &Provider{file: filepath.Join(t.TempDir(), "provider.key"), testTLSRoots: x509.NewCertPool()}
	web := httptest.NewTLSServer(http.HandlerFunc(p.subscription))
	defer web.Close()
	p.testTLSRoots.AddCert(web.Certificate())
	addr := web.Listener.Addr().(*net.TCPAddr)
	listener, err := tls.Listen("tcp", net.JoinHostPort(addr.IP.String(), "0"), web.TLS.Clone())
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	p.cfg = Config{
		Name: "Test", Port: 1080, Version: 1, Tickets: map[string]Ticket{},
		Public: Public{Host: addr.IP.String(), HTTPS: uint16(addr.Port), Port: uint16(listener.Addr().(*net.TCPAddr).Port)},
	}
	go NewServer(nil, nil, p.authorize).Serve(t.Context(), listener, true)
	client := web.Client()
	client.Timeout = 10 * time.Second
	download := func(url string, status int) []byte {
		t.Helper()
		if !strings.HasPrefix(url, web.URL+"/s/") {
			t.Fatal("subscription URL must point to the test HTTPS endpoint")
		}
		resp, err := client.Get(url)
		if err != nil {
			t.Fatal("failed to download subscription")
		}
		defer resp.Body.Close()
		body, err := io.ReadAll(resp.Body)
		if err != nil || resp.StatusCode != status || resp.Header.Get("Cache-Control") != "no-store" {
			t.Fatalf("subscription response status=%d, want %d with no-store", resp.StatusCode, status)
		}
		return body
	}
	checkExport := func(label, url string) Grant {
		t.Helper()
		local, err := p.ExportSubscription(label)
		if err != nil || !bytes.Equal(local, download(url, http.StatusOK)) {
			t.Fatal("export and HTTPS subscription differ")
		}
		var cfg struct {
			Proxies []struct{ Username, Password string }
		}
		if json.Unmarshal(local, &cfg) != nil || len(cfg.Proxies) != 1 {
			t.Fatal("expected one public exit")
		}
		return Grant{cfg.Proxies[0].Username, cfg.Proxies[0].Password}
	}
	auth := func(g Grant, want byte) {
		t.Helper()
		d := tls.Dialer{Config: &tls.Config{RootCAs: p.testTLSRoots, MinVersion: tls.VersionTLS12}}
		c, err := d.DialContext(t.Context(), "tcp", listener.Addr().String())
		if err != nil {
			t.Fatal(err)
		}
		defer c.Close()
		c.SetDeadline(time.Now().Add(5 * time.Second))
		var reply [2]byte
		if _, err := c.Write([]byte{5, 1, 2}); err != nil {
			t.Fatal(err)
		}
		if _, err := io.ReadFull(c, reply[:]); err != nil || reply != [2]byte{5, 2} {
			t.Fatal("SOCKS5 did not offer username/password authentication")
		}
		request := append([]byte{1, byte(len(g.User))}, g.User...)
		request = append(request, byte(len(g.Password)))
		request = append(request, g.Password...)
		if _, err := c.Write(request); err != nil {
			t.Fatal(err)
		}
		if _, err := io.ReadFull(c, reply[:]); err != nil || reply != [2]byte{1, want} {
			t.Fatalf("SOCKS5 authentication status=%d, want %d", reply[1], want)
		}
	}

	old, err := p.Issue(t.Context(), "phone")
	if err != nil {
		t.Fatal(err)
	}
	oldGrant := checkExport("phone", old)
	auth(oldGrant, 0)
	if _, err := p.Issue(t.Context(), "phone"); err == nil {
		t.Fatal("duplicate issuance replaced a live ticket")
	}
	second, err := p.Issue(t.Context(), "laptop")
	if err != nil {
		t.Fatal(err)
	}
	secondGrant := checkExport("laptop", second)

	// Force the durable write to fail even if the test runs as administrator.
	file := p.file
	p.file = filepath.Join(t.TempDir(), "absent", "provider.key")
	if _, err := p.Reissue(t.Context(), "phone"); err == nil {
		t.Fatal("reissue succeeded without persisting the replacement")
	}
	if err := p.Revoke("phone"); err == nil {
		t.Fatal("revocation succeeded without persisting the change")
	}
	p.file = file
	if checkExport("phone", old) != oldGrant {
		t.Fatal("failed update changed live credentials")
	}
	auth(oldGrant, 0)

	next, err := p.Reissue(t.Context(), "phone")
	if err != nil || next == old {
		t.Fatal("reissue must rotate the URL")
	}
	download(old, http.StatusNotFound)
	auth(oldGrant, 1)
	nextGrant := checkExport("phone", next)
	if nextGrant.User == oldGrant.User || nextGrant.Password == oldGrant.Password {
		t.Fatal("reissue must rotate both credentials")
	}
	auth(nextGrant, 0)
	if err := p.Revoke("phone"); err != nil {
		t.Fatal(err)
	}
	download(next, http.StatusNotFound)
	auth(nextGrant, 1)
	if _, err := p.ExportSubscription("phone"); err == nil {
		t.Fatal("revoked subscription was still exportable")
	}
	if _, err := p.Reissue(t.Context(), "phone"); err == nil {
		t.Fatal("reissue resurrected a revoked ticket")
	}
	if checkExport("laptop", second) != secondGrant {
		t.Fatal("unrelated ticket changed")
	}
	auth(secondGrant, 0)
}
