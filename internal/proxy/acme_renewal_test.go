package proxy

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"net"
	"os"
	"path/filepath"
	"testing"
	"time"

	"norain.local/norain/internal/identity"
	"norain.local/norain/internal/network/tunnel"
)

// Use an actual TLS handshake on both sides of a renewal. No privileged
// validation port, real DNS name or system transport is used.
func testLiveTLSRenewal(t *testing.T, opt TLSOptions, roots, onlyDirectory *x509.CertPool, account, chain, key []byte) {
	t.Helper()
	dir := t.TempDir()
	opt.Bind = "192.0.2.12"
	opt, err := normalizeTLSOptions(opt)
	if err != nil {
		t.Fatal(err)
	}
	me, err := identity.Generate("Node", "")
	if err != nil {
		t.Fatal(err)
	}
	r, err := identity.Create(me)
	if err != nil {
		t.Fatal(err)
	}
	ctx, stop := context.WithCancel(t.Context())
	p := &Provider{ctx: ctx, t: &tunnel.Tunnel{}, me: r.Members[0], roster: r, file: filepath.Join(dir, "provider.key"), testTLSRoots: roots, stop: stop}
	defer p.Close()
	p.cfg = Config{Version: r.Version, Name: "Node", Port: 1080, Public: opt.public(), Tickets: map[string]Ticket{"test": {Label: "test", Token: "private", Grant: Grant{User: "ticket", Password: "secret"}}}}
	if err = identity.Write(p.file, p.cfg); err != nil {
		t.Fatal(err)
	}
	if err = ValidateProvider(dir, r); err == nil {
		t.Fatal("accepted managed provider without its ACME credential")
	}
	p.certs.record = tlsRecord{Options: opt, Account: account, Chain: chain, Key: key, NextRenewal: time.Now().Add(-time.Minute)}
	if err = identity.Write(p.tlsFile(), p.certs.record); err != nil {
		t.Fatal(err)
	}
	if err = ValidateProvider(dir, r); err != nil {
		t.Fatal(err)
	}
	ssl, err := p.publicTLSConfig(p.cfg.Public)
	if err != nil {
		t.Fatal(err)
	}
	ln, err := tls.Listen("tcp4", "127.0.0.1:0", ssl)
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	handshake := func() []byte {
		t.Helper()
		done := make(chan error, 1)
		go func() {
			c, e := ln.Accept()
			if e == nil {
				defer c.Close()
				e = c.(*tls.Conn).HandshakeContext(ctx)
			}
			done <- e
		}()
		c, e := tls.DialWithDialer(&net.Dialer{Timeout: 4 * time.Second}, "tcp4", ln.Addr().String(), &tls.Config{RootCAs: roots, ServerName: opt.Host})
		if e != nil {
			t.Fatal(e)
		}
		defer c.Close()
		if e = <-done; e != nil {
			t.Fatal(e)
		}
		return c.ConnectionState().PeerCertificates[0].Raw
	}
	old := handshake()
	p.mu.Lock()
	p.scheduleRenewalLocked()
	p.mu.Unlock()
	deadline := time.Now().Add(10 * time.Second)
	for time.Now().Before(deadline) {
		status := p.TLSStatus()
		if status.LastResult == "已更新" || status.LastError != "" {
			break
		}
		time.Sleep(15 * time.Millisecond)
	}
	status := p.TLSStatus()
	if !status.Active || !status.Managed || status.Renewing || status.LastResult != "已更新" || status.LastError != "" || !status.NextRenewal.After(time.Now()) || !status.NextRenewal.Before(status.NotAfter) {
		t.Fatalf("renewal failed: %+v", status)
	}
	if bytes.Equal(old, handshake()) {
		t.Error("listener did not reload")
	}
	if p.Config().Tickets["test"].Token != "private" {
		t.Error("subscription revoked on renewal")
	}
	b, _ := json.Marshal(status)
	if bytes.Contains(b, []byte("private")) || bytes.Contains(b, []byte("PRIVATE KEY")) || bytes.Contains(b, []byte("secret")) {
		t.Error("control status contains secrets")
	}
	updated, err := readTLS(dir)
	if err != nil || !bytes.Equal(updated.Account, account) || bytes.Equal(updated.Chain, chain) {
		t.Fatalf("unexpected stored renewal: %v", err)
	}
	// An untrusted replacement cannot evict a healthy certificate or warrant
	// opening the listener again after the provider has been withdrawn.
	live := handshake()
	p.mu.Lock()
	p.testTLSRoots = onlyDirectory
	p.mu.Unlock()
	if err = p.RenewTLS(t.Context()); err != nil {
		t.Fatal(err)
	}
	deadline = time.Now().Add(10 * time.Second)
	for p.TLSStatus().Renewing && time.Now().Before(deadline) {
		time.Sleep(10 * time.Millisecond)
	}
	if s := p.TLSStatus(); s.LastError == "" || !s.Active || !bytes.Equal(live, handshake()) {
		t.Fatalf("failed renewal disrupted service: %+v", s)
	}
	if stored, e := readTLS(dir); e != nil || stored.LastError == "" || !bytes.Equal(stored.Chain, updated.Chain) {
		t.Fatal("failed renewal corrupted saved credentials", e)
	}
	if err = p.Configure(0, "", "", nil, Public{}); err != nil {
		t.Fatal(err)
	}
	if s := p.TLSStatus(); s.Managed || s.Active || !s.NextRenewal.IsZero() {
		t.Fatal("withdrawn provider still reports an active renewal", s)
	}
	if err = p.RenewTLS(t.Context()); err == nil {
		t.Fatal("renewal after withdrawal")
	}
	if err = os.WriteFile(p.tlsFile(), []byte("{}"), 0600); err != nil {
		t.Fatal(err)
	}
	if err = ValidateTLS(dir); err == nil {
		t.Fatal("accepted damaged ACME storage")
	}
}
