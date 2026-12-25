package app

import (
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"testing"

	"norain.local/norain/internal/nrp"
)

func c03Request(t *testing.T) (*nrp.Node, []byte) {
	t.Helper()
	n, err := c17Local(t.TempDir(), "C2")
	if err != nil {
		t.Fatal(err)
	}
	csr, err := x509.CreateCertificateRequest(rand.Reader, &x509.CertificateRequest{Subject: pkix.Name{CommonName: "C2"}}, n.Config.Certificates[0].PrivateKey)
	if err != nil {
		t.Fatal(err)
	}
	return n, csr
}

func c03Issue(t *testing.T, csr []byte) (string, string, []byte) {
	t.Helper()
	req, err := x509.ParseCertificateRequest(csr)
	if err != nil || req.CheckSignature() != nil || req.Subject.CommonName != "C2" {
		t.Fatal("invalid C2 CSR")
	}
	issue, err := c17Issuer()
	if err != nil {
		t.Fatal(err)
	}
	makeHome := func(id, role string, serial int64) string {
		t.Helper()
		n, err := c17Local(t.TempDir(), id)
		if err != nil {
			t.Fatal(err)
		}
		cert, err := x509.ParseCertificate(n.Config.Certificates[0].Certificate[0])
		if err != nil {
			t.Fatal(err)
		}
		b, err := issue(id, role, serial, cert.PublicKey)
		if err != nil {
			t.Fatal(err)
		}
		if err := c17Bind(n, b); err != nil {
			t.Fatal(err)
		}
		return n.Home
	}
	b, err := issue("C2", "client", 4, req.PublicKey)
	if err != nil {
		t.Fatal(err)
	}
	signed, err := json.Marshal(b)
	if err != nil {
		t.Fatal(err)
	}
	return makeHome("S1", "server", 2), makeHome("C1", "client", 3), signed
}

func c03Install(t *testing.T, n *nrp.Node, signed []byte) {
	t.Helper()
	var b c17Bundle
	if err := json.Unmarshal(signed, &b); err != nil {
		t.Fatal(err)
	}
	if err := c17Bind(n, b); err != nil {
		t.Fatal(err)
	}
}

func c03Start(t *testing.T, home, id, role string) (*nrp.Node, nrp.Address) {
	t.Helper()
	// The node cleanup runs before this assertion and before TempDir removal.
	t.Cleanup(func() {
		if _, err := os.Stat(filepath.Join(home, "runtime.json")); !os.IsNotExist(err) {
			t.Errorf("C03 %s runtime not cleaned up: %v", id, err)
			return
		}
		fmt.Fprintf(os.Stderr, "C03 os=%s id=%s runtime_removed=true\n", runtime.GOOS, id)
	})
	n, a := c17Node(t, home, nrp.TCPPolicy{})
	leaf, err := x509.ParseCertificate(n.Config.Certificates[0].Certificate[0])
	if err != nil {
		t.Fatal(err)
	}
	certRole, err := nrp.CertRole(leaf)
	if err != nil || leaf.Subject.CommonName != id || certRole != role || n.RoleName() != role || n.Device != id || a.Device != id || a.Host != nrp.Host {
		t.Fatalf("C03 %s identity or role mismatch", id)
	}
	return n, a
}

func c03Register(t *testing.T, c *nrp.Node, a nrp.Address, locator string) {
	t.Helper()
	reply, err := nrp.Call(c, a, nrp.Object{"action": "connect", "locator": locator})
	if err != nil || reply["registered"] != c.Device || reply["locator"] != "S1" {
		t.Fatalf("C03 %s registration failed: %v", c.Device, err)
	}
	fmt.Fprintf(os.Stderr, "C03 os=%s id=%s registered=S1\n", runtime.GOOS, c.Device)
}

func c03Check(t *testing.T, n *nrp.Node, self, peer nrp.Address, wantRole string) {
	t.Helper()
	status, err := nrp.Call(n, peer, nrp.Object{"action": "status"})
	if err != nil || status["device"] != peer.Device || status["role"] != wantRole || status["state"] != "running" || status["tls"] != "TLS1.3" {
		t.Fatalf("C03 %s to %s status or role mismatch: %v", n.Device, peer.Device, err)
	}
	probe, err := nrp.Call(n, self, nrp.Object{"action": "probe", "target": peer.Device})
	if err != nil || probe["target"] != peer.Device || probe["state"] != "running" || probe["path"] != "direct" || probe["tls"] != "TLS1.3" {
		t.Fatalf("C03 %s to %s probe failed: %v", n.Device, peer.Device, err)
	}
	fmt.Fprintf(os.Stderr, "C03 os=%s id=%s role=%s peer=%s peer_role=%s status=running probe=ok tls=TLS1.3\n", runtime.GOOS, n.Device, n.RoleName(), peer.Device, wantRole)
}

func TestC03ClientServerRoles(t *testing.T) {
	n, csr := c03Request(t)
	sh, ch, signed := c03Issue(t, csr)
	c03Install(t, n, signed)
	s, sa := c03Start(t, sh, "S1", "server")
	c1, a1 := c03Start(t, ch, "C1", "client")
	c2, a2 := c03Start(t, n.Home, "C2", "client")
	locator := fmt.Sprintf("S1@%d", sa.Port)
	c03Register(t, c1, a1, locator)
	c03Register(t, c2, a2, locator)
	c03Check(t, c2, a2, sa, "server")
	c03Check(t, s, sa, a2, "client")
	c03Check(t, c1, a1, sa, "server")
}
