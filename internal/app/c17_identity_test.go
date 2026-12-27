package app

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"encoding/pem"
	"errors"
	"math/big"
	"os"
	"path/filepath"
	"testing"
	"time"

	"norain.local/norain/internal/nrp"
)

// Only public material crosses the authenticated test channel.
type c17Bundle struct {
	Network  string
	CA, Leaf []byte
}

// Generate local keys with the same OS protection as a disposable NRP lab.
func c17Local(home, device string) (*nrp.Node, error) {
	files, err := os.ReadDir(home)
	if err != nil {
		return nil, err
	}
	if len(files) != 0 {
		return nil, errors.New("C17 requires an empty test directory")
	}
	tmp, err := os.MkdirTemp(home, ".c17-*")
	if err != nil {
		return nil, err
	}
	defer os.RemoveAll(tmp)
	lab := filepath.Join(tmp, "lab")
	if _, err := nrp.Init(lab); err != nil {
		return nil, err
	}
	for _, name := range []string{"device.key", "ca.crt", "device.crt", "identity.json", "files"} {
		if err := os.Rename(filepath.Join(lab, device, name), filepath.Join(home, name)); err != nil {
			return nil, err
		}
	}
	return nrp.Load(home)
}

func c17CreateServer(home string) ([]byte, error) {
	n, err := c17Local(home, "S1")
	if err != nil {
		return nil, err
	}
	return x509.CreateCertificateRequest(rand.Reader, &x509.CertificateRequest{Subject: pkix.Name{CommonName: "S1"}}, n.Config.Certificates[0].PrivateKey)
}

func c17CreateClient(home string, csr []byte) ([]byte, error) {
	req, err := x509.ParseCertificateRequest(csr)
	if err != nil || req.CheckSignature() != nil || req.Subject.CommonName != "S1" {
		return nil, errors.New("invalid C17 server CSR")
	}
	n, err := c17Local(home, "C1")
	if err != nil {
		return nil, err
	}
	client, err := x509.ParseCertificate(n.Config.Certificates[0].Certificate[0])
	if err != nil {
		return nil, err
	}
	issue, err := c17Issuer()
	if err != nil {
		return nil, err
	}
	a, err := issue("C1", "client", 2, client.PublicKey)
	if err != nil {
		return nil, err
	}
	b, err := issue("S1", "server", 3, req.PublicKey)
	if err != nil {
		return nil, err
	}
	if err := c17Bind(n, a); err != nil {
		return nil, err
	}
	return json.Marshal(b)
}

func c17Issuer() (func(string, string, int64, any) (c17Bundle, error), error) {
	return c17IssuerDuration(2 * time.Hour)
}

func c17IssuerDuration(lifetime time.Duration) (func(string, string, int64, any) (c17Bundle, error), error) {
	issuer, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, err
	}
	network := nrp.ID()
	now := time.Now()
	ca := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "Norain Lab " + network},
		NotBefore: now.Add(-5 * time.Minute), NotAfter: now.Add(lifetime), IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign}
	root, err := x509.CreateCertificate(rand.Reader, ca, ca, &issuer.PublicKey, issuer)
	if err != nil {
		return nil, err
	}
	issue := func(name, role string, serial int64, pub any) (c17Bundle, error) {
		leaf := &x509.Certificate{SerialNumber: big.NewInt(serial), Subject: pkix.Name{CommonName: name, OrganizationalUnit: []string{role}},
			DNSNames: []string{name}, NotBefore: ca.NotBefore, NotAfter: ca.NotAfter, KeyUsage: x509.KeyUsageDigitalSignature,
			ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth, x509.ExtKeyUsageServerAuth}}
		der, err := x509.CreateCertificate(rand.Reader, leaf, ca, pub, issuer)
		return c17Bundle{network, root, der}, err
	}
	return issue, nil
}

func c17InstallServer(home string, signed []byte) error {
	var b c17Bundle
	if err := json.Unmarshal(signed, &b); err != nil {
		return err
	}
	n, err := nrp.Load(home)
	if err != nil {
		return err
	}
	if n.Device != "S1" || !n.IsServer() {
		return errors.New("unexpected C17 server identity")
	}
	return c17Bind(n, b)
}

func c17Bind(n *nrp.Node, b c17Bundle) error {
	root, err := x509.ParseCertificate(b.CA)
	if err != nil || len(b.Network) != 32 || root.Subject.CommonName != "Norain Lab "+b.Network || root.CheckSignatureFrom(root) != nil {
		return errors.New("invalid C17 test CA")
	}
	leaf, err := x509.ParseCertificate(b.Leaf)
	if err != nil {
		return err
	}
	local, err := x509.ParseCertificate(n.Config.Certificates[0].Certificate[0])
	if err != nil {
		return err
	}
	role, err := nrp.CertRole(leaf)
	if err != nil || role != n.RoleName() || leaf.IsCA || leaf.Subject.CommonName != n.Device || !bytes.Equal(local.RawSubjectPublicKeyInfo, leaf.RawSubjectPublicKeyInfo) {
		return errors.New("C17 identity mismatch")
	}
	pool := x509.NewCertPool()
	pool.AddCert(root)
	for _, usage := range []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth, x509.ExtKeyUsageServerAuth} {
		if _, err := leaf.Verify(x509.VerifyOptions{DNSName: n.Device, Roots: pool, KeyUsages: []x509.ExtKeyUsage{usage}}); err != nil {
			return err
		}
	}
	for name, der := range map[string][]byte{"ca.crt": b.CA, "device.crt": b.Leaf} {
		if err := os.WriteFile(filepath.Join(n.Home, name), pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), 0600); err != nil {
			return err
		}
	}
	n.Identity.Network = b.Network
	if err := nrp.Save(filepath.Join(n.Home, "identity.json"), n.Identity); err != nil {
		return err
	}
	_, err = nrp.Load(n.Home)
	return err
}

func TestC17DisposableIdentities(t *testing.T) {
	a, b := t.TempDir(), t.TempDir()
	csr, err := c17CreateServer(b)
	if err != nil {
		t.Fatal(err)
	}
	signed, err := c17CreateClient(a, csr)
	if err != nil {
		t.Fatal(err)
	}
	if err := c17InstallServer(b, signed); err != nil {
		t.Fatal(err)
	}
	c, err := nrp.Load(a)
	if err != nil {
		t.Fatal(err)
	}
	s, err := nrp.Load(b)
	if err != nil {
		t.Fatal(err)
	}
	if c.Network != s.Network || !c.IsClient() || !s.IsServer() || c.Fingerprint == s.Fingerprint {
		t.Fatal("incorrect C17 identity binding")
	}
	other := t.TempDir()
	if _, err := c17CreateServer(other); err != nil {
		t.Fatal(err)
	}
	if c17InstallServer(other, signed) == nil {
		t.Fatal("accepted certificate issued for another key")
	}
	csr[len(csr)-1] ^= 1
	if _, err := c17CreateClient(t.TempDir(), csr); err == nil {
		t.Fatal("accepted invalid CSR")
	}
}
