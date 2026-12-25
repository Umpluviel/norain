package nrp

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"io"
	"net"
	"os"
	"path/filepath"
	"testing"
	"time"
)

// TestC04C09TCPIdentity exercises the actual TCP exit with disposable identities.
// No DNS, external target or installed node is required.
func TestC04C09TCPIdentity(t *testing.T) {
	root := filepath.Join(t.TempDir(), "lab")
	if _, err := Init(root); err != nil {
		t.Fatal(err)
	}
	load := func(id string) *Node {
		t.Helper()
		n, err := Load(filepath.Join(root, id))
		if err != nil {
			t.Fatal(err)
		}
		return n
	}
	c, s := load("C1"), load("S1")
	target, err := net.ListenTCP("tcp4", &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	defer target.Close()
	dst := target.Addr().String()
	policy := TCPPolicy{Allow: map[string][]string{"C1": {dst}, "S2": {dst}}}
	// Observe the negotiated TLS version and verified peer on the server too.
	observed := make(chan tls.ConnectionState, 1)
	s.Config.VerifyConnection = func(cs tls.ConnectionState) error {
		select {
		case observed <- cs:
		default:
		}
		return nil
	}
	ctx, stop := context.WithCancel(t.Context())
	defer stop()
	ready, done := make(chan Address, 1), make(chan error, 1)
	go func() {
		done <- ServeHostTCP(ctx, s, Host, 0, func(a Address) { ready <- a }, policy)
	}()
	var exit Address
	select {
	case exit = <-ready:
	case err := <-done:
		t.Fatalf("startup failed: %v", err)
	case <-time.After(10 * time.Second):
		t.Fatal("startup timeout")
	}
	defer func() {
		stop()
		select {
		case err := <-done:
			if err != nil {
				t.Error(err)
			}
		case <-time.After(10 * time.Second):
			t.Error("shutdown timeout")
		}
	}()
	request, err := Call(c, exit, Object{"action": "grant_submit", "grant_action": "tcp_connect", "ttl_seconds": 300})
	if err != nil {
		t.Fatal(err)
	}
	grant, _ := request["grant"].(map[string]any)
	if _, err := Call(s, exit, Object{"action": "grant_approve", "id": grant["id"]}); err != nil {
		t.Fatal(err)
	}
	select {
	case <-observed: // discard the control-plane handshake
	default:
	}
	t.Run("mutual-TLS13", func(t *testing.T) {
		conn, err := DialTCP(ctx, c, exit, dst)
		if err != nil {
			t.Fatal(err)
		}
		defer conn.Close()
		secure, ok := conn.(*tls.Conn)
		if !ok {
			t.Fatal("expected TLS connection")
		}
		check := func(state tls.ConnectionState, peer *Node) {
			t.Helper()
			// Server VerifyConnection runs before HandshakeComplete is set.
			if state.Version != tls.VersionTLS13 || state.DidResume ||
				len(state.VerifiedChains) == 0 || len(state.VerifiedChains[0]) == 0 {
				t.Fatalf("missing verified TLS 1.3 handshake with %s", peer.Device)
			}
			leaf := state.VerifiedChains[0][0]
			role, err := CertRole(leaf)
			if err != nil || role != peer.RoleName() || leaf.Subject.CommonName != peer.Device || leaf.VerifyHostname(peer.Device) != nil {
				t.Fatalf("wrong peer identity or role for %s", peer.Device)
			}
		}
		check(secure.ConnectionState(), s)
		select {
		case state := <-observed:
			check(state, c)
		default:
			t.Fatal("missing server handshake")
		}
		deadline := time.Now().Add(5 * time.Second)
		_ = target.SetDeadline(deadline)
		up, err := target.AcceptTCP()
		if err != nil {
			t.Fatal(err)
		}
		defer up.Close()
		_ = up.SetDeadline(deadline)
		_ = conn.SetDeadline(deadline)
		for _, pair := range [][2]net.Conn{{conn, up}, {up, conn}} {
			if _, err := io.WriteString(pair[0], "NRP"); err != nil {
				t.Fatal(err)
			}
			var b [3]byte
			if _, err := io.ReadFull(pair[1], b[:]); err != nil || string(b[:]) != "NRP" {
				t.Fatalf("payload=%q err=%v", b, err)
			}
		}
	})
	reject := func(t *testing.T, client *Node, addr Address, code string) {
		t.Helper()
		conn, err := DialTCP(ctx, client, addr, dst)
		if conn != nil {
			conn.Close()
			t.Fatal("unexpected accepted TCP stream")
		}
		if err == nil || (code != "" && err.Error() != code) {
			t.Fatalf("expected refusal %q, got %v", code, err)
		}
	}
	t.Run("wrong-server-name", func(t *testing.T) {
		addr := exit
		addr.Device = "S2"
		reject(t, c, addr, "IDENTITY_MISMATCH")
	})
	t.Run("wrong-exit-role", func(t *testing.T) {
		_, clientAddr := startNode(t, root, "C2")
		reject(t, c, clientAddr, "IDENTITY_MISMATCH")
	})
	t.Run("wrong-initiator-role", func(t *testing.T) {
		_, err := Call(load("S2"), exit, Object{"action": "tcp_connect", "target": dst})
		if err == nil || err.Error() != "POLICY_DENIED" {
			t.Fatalf("expected server role refusal, got %v", err)
		}
	})
	t.Run("untrusted-exit", func(t *testing.T) {
		client := load("C1")
		client.Config.RootCAs = x509.NewCertPool()
		reject(t, client, exit, "IDENTITY_MISMATCH")
	})
	t.Run("expired-exit", func(t *testing.T) {
		client := load("C1")
		client.Config.Time = func() time.Time { return time.Now().Add(72 * time.Hour) }
		reject(t, client, exit, "IDENTITY_MISMATCH")
	})
	t.Run("missing-client-certificate", func(t *testing.T) {
		client := load("C1")
		client.Config.Certificates = nil
		reject(t, client, exit, "")
	})
	t.Run("TLS12-only", func(t *testing.T) {
		client := load("C1")
		client.Config.MinVersion, client.Config.MaxVersion = tls.VersionTLS12, tls.VersionTLS12
		reject(t, client, exit, "TARGET_UNAVAILABLE")
	})
	t.Run("corrupt-trust", func(t *testing.T) {
		for _, n := range []*Node{c, s} {
			if err := os.WriteFile(n.trustPath(), []byte("null"), 0600); err != nil {
				t.Fatal(err)
			}
			reject(t, c, exit, "")
			if err := os.Remove(n.trustPath()); err != nil {
				t.Fatal(err)
			}
		}
	})
	t.Run("revoked-client", func(t *testing.T) {
		if _, err := s.RevokeFingerprint(c.Fingerprint); err != nil {
			t.Fatal(err)
		}
		reject(t, c, exit, "CHANNEL_FAILED")
		if err := os.Remove(s.trustPath()); err != nil {
			t.Fatal(err)
		}
	})
	t.Run("revoked-exit", func(t *testing.T) {
		if _, err := c.RevokeFingerprint(s.Fingerprint); err != nil {
			t.Fatal(err)
		}
		reject(t, c, exit, "IDENTITY_MISMATCH")
	})
	// The successful call above drained the only expected connection.
	_ = target.SetDeadline(time.Now().Add(150 * time.Millisecond))
	if unexpected, err := target.AcceptTCP(); err == nil {
		unexpected.Close()
		t.Fatal("rejected identity reached the target")
	} else if e, ok := err.(net.Error); !ok || !e.Timeout() {
		t.Fatalf("unexpected target error: %v", err)
	}
}
