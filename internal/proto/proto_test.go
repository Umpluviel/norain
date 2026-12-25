package proto

import (
	"bytes"
	"context"
	"crypto/tls"
	"io"
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func startTCPEcho(t *testing.T) (string, func()) {
	t.Helper()
	ln, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func(conn net.Conn) {
				defer conn.Close()
				_, _ = io.Copy(conn, conn)
			}(c)
		}
	}()
	return ln.Addr().String(), func() { ln.Close() }
}

func startUDPEcho(t *testing.T) (string, func()) {
	t.Helper()
	pc, err := net.ListenPacket("udp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	go func() {
		buf := make([]byte, 65535)
		for {
			n, addr, err := pc.ReadFrom(buf)
			if err != nil {
				return
			}
			_, _ = pc.WriteTo(buf[:n], addr)
		}
	}()
	return pc.LocalAddr().String(), func() { pc.Close() }
}

func startServer(t *testing.T, opt Options) (*Server, string, func()) {
	t.Helper()
	srv, err := NewServer(opt)
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	ready := make(chan string, 1)
	done := make(chan error, 1)
	go func() {
		done <- srv.Serve(ctx, func(addr string) { ready <- addr })
	}()
	addr := <-ready
	return srv, addr, func() {
		cancel()
		if err := <-done; err != nil {
			t.Errorf("serve error: %v", err)
		}
	}
}

// A successful echo can arrive before the writing goroutine has published
// its counters. The server releases its active slot only after both relay
// directions return. All probes must already have closed their connections.
func settledStats(t *testing.T, srv *Server) Stats {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for {
		st := srv.Stats()
		if st.Active == 0 {
			return st
		}
		if time.Now().After(deadline) {
			t.Fatalf("relay did not finish: %+v", st)
		}
		time.Sleep(time.Millisecond)
	}
}

func TestHTTPConnectAndAuth(t *testing.T) {
	echoAddr, stopEcho := startTCPEcho(t)
	defer stopEcho()
	disallowedAddr, stopDisallowed := startTCPEcho(t)
	defer stopDisallowed()

	srv, proxyAddr, stopProxy := startServer(t, Options{
		Protocol: ProtocolHTTP,
		Listen:   "127.0.0.1:0",
		Allow:    []string{echoAddr},
		Username: "alice",
		Password: "secret",
	})
	defer stopProxy()

	// Valid auth + allowed target
	res, err := Probe(context.Background(), DialOptions{
		Protocol: ProtocolHTTP,
		Endpoint: proxyAddr,
		Target:   echoAddr,
		Username: "alice",
		Password: "secret",
	}, []byte("hello-http-connect"), false)
	if err != nil || !res.Match {
		t.Fatalf("expected match, got res=%+v err=%v", res, err)
	}

	// Wrong password -> POLICY_DENIED (407)
	if _, err := Probe(context.Background(), DialOptions{
		Protocol: ProtocolHTTP,
		Endpoint: proxyAddr,
		Target:   echoAddr,
		Username: "alice",
		Password: "wrong",
	}, []byte("x"), false); err == nil || err.Error() != "POLICY_DENIED" {
		t.Fatalf("expected POLICY_DENIED for bad auth, got %v", err)
	}

	// Disallowed target -> POLICY_DENIED (403)
	if _, err := Probe(context.Background(), DialOptions{
		Protocol: ProtocolHTTP,
		Endpoint: proxyAddr,
		Target:   disallowedAddr,
		Username: "alice",
		Password: "secret",
	}, []byte("x"), false); err == nil || err.Error() != "POLICY_DENIED" {
		t.Fatalf("expected POLICY_DENIED for disallowed target, got %v", err)
	}

	st := settledStats(t, srv)
	if st.Total < 3 || st.Rejected < 2 || st.BytesTX == 0 || st.BytesRX == 0 {
		t.Fatalf("unexpected stats: %+v", st)
	}
}

func TestHTTPSProxyTLS13(t *testing.T) {
	echoAddr, stopEcho := startTCPEcho(t)
	defer stopEcho()

	dir := t.TempDir()
	certPEM, keyPEM, err := GenerateTLS([]string{"127.0.0.1", "localhost"}, time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	certPath := filepath.Join(dir, "server.crt")
	keyPath := filepath.Join(dir, "server.key")
	_ = os.WriteFile(certPath, certPEM, 0644)
	_ = os.WriteFile(keyPath, keyPEM, 0600)

	tlsCfg, err := LoadServerTLS(certPath, keyPath)
	if err != nil {
		t.Fatal(err)
	}
	_, proxyAddr, stopProxy := startServer(t, Options{
		Protocol:  ProtocolHTTPS,
		Listen:    "127.0.0.1:0",
		Allow:     []string{echoAddr},
		TLSConfig: tlsCfg,
	})
	defer stopProxy()

	// Trusted CA succeeds over TLS 1.3
	res, err := Probe(context.Background(), DialOptions{
		Protocol: ProtocolHTTPS,
		Endpoint: proxyAddr,
		Target:   echoAddr,
		CAFile:   certPath,
	}, []byte("hello-https-tls13"), false)
	if err != nil || !res.Match || res.TLS != "TLS1.3" {
		t.Fatalf("https probe failed: res=%+v err=%v", res, err)
	}

	// Untrusted CA must fail with IDENTITY_MISMATCH
	otherCert, _, err := GenerateTLS([]string{"127.0.0.1"}, time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	otherPath := filepath.Join(dir, "other.crt")
	_ = os.WriteFile(otherPath, otherCert, 0644)
	if _, err := Probe(context.Background(), DialOptions{
		Protocol: ProtocolHTTPS,
		Endpoint: proxyAddr,
		Target:   echoAddr,
		CAFile:   otherPath,
	}, []byte("x"), false); err == nil || err.Error() != "IDENTITY_MISMATCH" {
		t.Fatalf("expected IDENTITY_MISMATCH for untrusted CA, got %v", err)
	}

	// Verify TLS 1.2 client is rejected
	clientCfg, err := LoadClientTLS(certPath, "127.0.0.1")
	if err != nil {
		t.Fatal(err)
	}
	clientCfg.MinVersion = tls.VersionTLS12
	clientCfg.MaxVersion = tls.VersionTLS12
	if c, err := tls.Dial("tcp", proxyAddr, clientCfg); err == nil {
		c.Close()
		t.Fatal("TLS 1.2 unexpectedly accepted")
	}
}

func TestSOCKS5TCPAndUDP(t *testing.T) {
	tcpEcho, stopTCP := startTCPEcho(t)
	defer stopTCP()
	udpEcho, stopUDP := startUDPEcho(t)
	defer stopUDP()
	disallowed, stopDis := startTCPEcho(t)
	defer stopDis()

	srv, proxyAddr, stopProxy := startServer(t, Options{
		Protocol:  ProtocolSOCKS5,
		Listen:    "127.0.0.1:0",
		Allow:     []string{tcpEcho, udpEcho},
		Username:  "u1",
		Password:  "p1",
		EnableUDP: true,
	})
	defer stopProxy()

	// TCP CONNECT
	res, err := Probe(context.Background(), DialOptions{
		Protocol: ProtocolSOCKS5,
		Endpoint: proxyAddr,
		Target:   tcpEcho,
		Username: "u1",
		Password: "p1",
	}, []byte("hello-socks5-tcp"), false)
	if err != nil || !res.Match || res.Transport != "TCP" {
		t.Fatalf("socks5 tcp failed: res=%+v err=%v", res, err)
	}

	// UDP ASSOCIATE
	ures, err := Probe(context.Background(), DialOptions{
		Protocol: ProtocolSOCKS5,
		Endpoint: proxyAddr,
		Target:   udpEcho,
		Username: "u1",
		Password: "p1",
	}, []byte("hello-socks5-udp"), true)
	if err != nil || !ures.Match || ures.Transport != "UDP" {
		t.Fatalf("socks5 udp failed: res=%+v err=%v", ures, err)
	}

	// Disallowed TCP target
	if _, err := Probe(context.Background(), DialOptions{
		Protocol: ProtocolSOCKS5,
		Endpoint: proxyAddr,
		Target:   disallowed,
		Username: "u1",
		Password: "p1",
	}, []byte("x"), false); err == nil || err.Error() != "POLICY_DENIED" {
		t.Fatalf("expected POLICY_DENIED, got %v", err)
	}

	// Bad credentials
	if _, err := Probe(context.Background(), DialOptions{
		Protocol: ProtocolSOCKS5,
		Endpoint: proxyAddr,
		Target:   tcpEcho,
		Username: "u1",
		Password: "bad",
	}, []byte("x"), false); err == nil || err.Error() != "POLICY_DENIED" {
		t.Fatalf("expected POLICY_DENIED for bad socks5 auth, got %v", err)
	}

	st := settledStats(t, srv)
	if !st.UDPEnabled || st.BytesTX == 0 || st.BytesRX == 0 {
		t.Fatalf("unexpected socks5 stats: %+v", st)
	}
}

func TestTCPForward(t *testing.T) {
	echoAddr, stopEcho := startTCPEcho(t)
	defer stopEcho()

	srv, fwdAddr, stopFwd := startServer(t, Options{
		Protocol: ProtocolTCP,
		Listen:   "127.0.0.1:0",
		Allow:    []string{echoAddr},
	})
	defer stopFwd()

	payload := bytes.Repeat([]byte("norain-tcp-"), 1024)
	res, err := Probe(context.Background(), DialOptions{
		Protocol: ProtocolTCP,
		Endpoint: fwdAddr,
	}, payload, false)
	if err != nil || !res.Match || res.BytesSent != len(payload) {
		t.Fatalf("tcp forward failed: res=%+v err=%v", res, err)
	}
	st := settledStats(t, srv)
	if st.BytesTX != uint64(len(payload)) || st.BytesRX != uint64(len(payload)) {
		t.Fatalf("incorrect relay counters: %+v", st)
	}
}

func TestImportExportAndStandalone(t *testing.T) {
	p := EndpointProfile{
		Name:     "lab-https",
		Protocol: ProtocolHTTPS,
		Host:     "127.0.0.1",
		Port:     18443,
		Username: "bob",
		Password: "pw",
		TLS:      true,
		CAFile:   "ca.crt",
	}
	// URL round-trip
	uStr, warn, err := Export("url", p)
	if err != nil || !strings.HasPrefix(uStr, "https://bob:pw@127.0.0.1:18443") || len(warn) == 0 {
		t.Fatalf("url export: %q warn=%v err=%v", uStr, warn, err)
	}
	p2, _, err := Import("url", []byte(uStr))
	if err != nil || p2.Protocol != ProtocolHTTPS || !p2.TLS || p2.Username != "bob" || p2.Password != "pw" {
		t.Fatalf("url import: %+v err=%v", p2, err)
	}

	// Mihomo round-trip
	mStr, _, err := Export("mihomo", p)
	if err != nil || !strings.Contains(mStr, "skip-cert-verify: false") {
		t.Fatalf("mihomo export: %s err=%v", mStr, err)
	}
	p3, _, err := Import("mihomo", []byte(mStr))
	if err != nil || p3.Protocol != ProtocolHTTPS || p3.Port != 18443 {
		t.Fatalf("mihomo import: %+v err=%v", p3, err)
	}

	// Reject skip-cert-verify: true
	insecure := strings.ReplaceAll(mStr, "skip-cert-verify: false", "skip-cert-verify: true")
	if _, _, err := Import("mihomo", []byte(insecure)); err == nil || err.Error() != "POLICY_DENIED" {
		t.Fatalf("expected POLICY_DENIED for skip-cert-verify:true, got %v", err)
	}

	// Reject TCP export to mihomo (no silent lossy conversion)
	if _, _, err := Export("mihomo", EndpointProfile{Protocol: ProtocolTCP, Host: "127.0.0.1", Port: 9000}); err == nil || err.Error() != "UNSUPPORTED" {
		t.Fatalf("expected UNSUPPORTED for tcp mihomo export, got %v", err)
	}

	// Mode D standalone bundle: dry-run writes nothing, real writes files
	outDir := filepath.Join(t.TempDir(), "mode-d")
	dryRes, err := ExportStandalone(outDir, p, []string{"127.0.0.1:8080"}, true)
	if err != nil || dryRes["applied"] != false {
		t.Fatalf("dry standalone failed: %+v err=%v", dryRes, err)
	}
	if _, err := os.Stat(outDir); !os.IsNotExist(err) {
		t.Fatal("dry-run created output dir")
	}
	res, err := ExportStandalone(outDir, p, []string{"127.0.0.1:8080"}, false)
	if err != nil || res["applied"] != true || res["norain_runtime_required"] != false {
		t.Fatalf("standalone export failed: %+v err=%v", res, err)
	}
	for _, fn := range []string{"README.md", "client.url", "mihomo.yaml", "endpoint.toml", "server.json", "manifest.json"} {
		if _, err := os.Stat(filepath.Join(outDir, fn)); err != nil {
			t.Fatalf("missing exported file %s: %v", fn, err)
		}
	}
}
