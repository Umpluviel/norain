package nrp

// Fixed-pair deployments can opt in to same-key certificate refresh. The CA
// signing key remains on the server; only CSRs and public certificates move.
// Managed membership/rotation continues to use its existing coordinator path.
import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"encoding/pem"
	"errors"
	"math/big"
	"os"
	"path/filepath"
	"slices"
	"time"
)

const DeviceCertificateLifetime = 180 * 24 * time.Hour
const CertificateRenewBefore = 30 * 24 * time.Hour

type CertificateRefreshPolicy struct {
	Network, Device, Role string
	KeySHA256, CASHA256   string
	Fingerprints          []string
}

func digestHex(b []byte) string { return fmtHex(sha256.Sum256(b)) }
func fmtHex(b [32]byte) string {
	const h = "0123456789abcdef"
	out := make([]byte, 64)
	for i, v := range b {
		out[i*2] = h[v>>4]
		out[i*2+1] = h[v&15]
	}
	return string(out)
}
func publicKeyDigest(key any) (string, error) {
	b, e := x509.MarshalPKIXPublicKey(key)
	return digestHex(b), e
}
func parsePEMCertificate(data []byte) (*x509.Certificate, error) {
	b, rest := pem.Decode(data)
	if b == nil || b.Type != "CERTIFICATE" || len(bytes.TrimSpace(rest)) != 0 {
		return nil, errors.New("INVALID_CERTIFICATE")
	}
	return x509.ParseCertificate(b.Bytes)
}

func identityForRefresh(home string) (Identity, tls.Certificate, *x509.Certificate, error) {
	var id Identity
	b, e := os.ReadFile(filepath.Join(home, "identity.json"))
	if e != nil {
		return id, tls.Certificate{}, nil, e
	}
	if json.Unmarshal(b, &id) != nil || !ValidDeviceID(id.Device) || len(id.Network) != 32 || id.Coordinator != "" {
		return id, tls.Certificate{}, nil, errors.New("FIXED_PAIR_IDENTITY_REQUIRED")
	}
	pair, e := loadKey(home)
	if e != nil {
		return id, pair, nil, e
	}
	leaf, e := x509.ParseCertificate(pair.Certificate[0])
	if e != nil {
		return id, pair, nil, e
	}
	role, e := CertRole(leaf)
	if e != nil || leaf.Subject.CommonName != id.Device || role != id.Role {
		return id, pair, nil, errors.New("IDENTITY_MISMATCH")
	}
	return id, pair, leaf, nil
}

func CertificateRequest(home string) ([]byte, Object, error) {
	id, pair, leaf, e := identityForRefresh(home)
	if e != nil {
		return nil, nil, e
	}
	csr, e := x509.CreateCertificateRequest(rand.Reader, &x509.CertificateRequest{Subject: pkix.Name{CommonName: id.Device}}, pair.PrivateKey)
	if e != nil {
		return nil, nil, e
	}
	pin, e := publicKeyDigest(leaf.PublicKey)
	return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE REQUEST", Bytes: csr}), Object{"network": id.Network, "device": id.Device, "role": id.Role, "key_sha256": pin, "fingerprint": digestHex(leaf.Raw), "not_after": leaf.NotAfter}, e
}

// SignRefreshRequest accepts only the exact configured CSR public key and
// device role. Each root and leaf has at most 180 days validity. The root key
// is retained while its self-signed certificate is refreshed before expiry.
func SignRefreshRequest(dir, network, device, role, pin string, request []byte, force bool) ([]byte, []byte, error) {
	if len(network) != 32 || !ValidDeviceID(device) || (role != "server" && role != "client") || len(pin) != 64 {
		return nil, nil, errors.New("INVALID_ARGUMENT")
	}
	b, rest := pem.Decode(request)
	if b == nil || len(bytes.TrimSpace(rest)) != 0 {
		return nil, nil, errors.New("INVALID_CSR")
	}
	csr, e := x509.ParseCertificateRequest(b.Bytes)
	if e != nil || csr.CheckSignature() != nil || csr.Subject.CommonName != device {
		return nil, nil, errors.New("INVALID_CSR")
	}
	actual, e := publicKeyDigest(csr.PublicKey)
	if e != nil || actual != pin {
		return nil, nil, errors.New("IDENTITY_MISMATCH")
	}
	if e = os.MkdirAll(dir, 0700); e != nil {
		return nil, nil, e
	}
	lock, e := lockNode(filepath.Join(dir, "sign.lock"))
	if e != nil {
		return nil, nil, e
	}
	defer lock.Close()
	keyPath, rootPath := filepath.Join(dir, "ca.key"), filepath.Join(dir, "ca.crt")
	var key *ecdsa.PrivateKey
	if data, err := os.ReadFile(keyPath); err == nil {
		block, _ := pem.Decode(data)
		if block == nil {
			return nil, nil, errors.New("INVALID_CA")
		}
		plain, err := unprotectKey(block.Bytes)
		if err != nil {
			return nil, nil, err
		}
		defer clear(plain)
		parsed, err := x509.ParsePKCS8PrivateKey(plain)
		if err != nil {
			return nil, nil, err
		}
		var ok bool
		key, ok = parsed.(*ecdsa.PrivateKey)
		if !ok {
			return nil, nil, errors.New("INVALID_CA")
		}
	} else if os.IsNotExist(err) {
		key, e = ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		if e != nil {
			return nil, nil, e
		}
		plain, err := x509.MarshalPKCS8PrivateKey(key)
		if err != nil {
			return nil, nil, err
		}
		protected, err := protectKey(plain)
		clear(plain)
		if err != nil {
			return nil, nil, err
		}
		defer clear(protected)
		if e = writeFileAtomic(keyPath, pem.EncodeToMemory(&pem.Block{Type: "NORAIN PROTECTED CA KEY", Bytes: protected}), 0600); e != nil {
			return nil, nil, e
		}
	} else {
		return nil, nil, err
	}
	now := time.Now().UTC()
	rootPEM, _ := os.ReadFile(rootPath)
	root, _ := parsePEMCertificate(rootPEM)
	if root == nil || force || time.Until(root.NotAfter) <= CertificateRenewBefore {
		serial, _ := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 128))
		start := now.Add(-30 * time.Second)
		template := &x509.Certificate{SerialNumber: serial, Subject: pkix.Name{CommonName: "Norain Lab " + network}, NotBefore: start, NotAfter: start.Add(DeviceCertificateLifetime), IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign | x509.KeyUsageCRLSign}
		der, err := x509.CreateCertificate(rand.Reader, template, template, &key.PublicKey, key)
		if err != nil {
			return nil, nil, err
		}
		rootPEM = pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
		root, _ = x509.ParseCertificate(der)
		if e = writeFileAtomic(rootPath, rootPEM, 0600); e != nil {
			return nil, nil, e
		}
	}
	rootPin, _ := publicKeyDigest(root.PublicKey)
	keyPin, _ := publicKeyDigest(&key.PublicKey)
	if root.Subject.CommonName != "Norain Lab "+network || rootPin != keyPin || root.CheckSignatureFrom(root) != nil {
		return nil, nil, errors.New("IDENTITY_MISMATCH")
	}
	path := filepath.Join(dir, device+".crt")
	if data, err := os.ReadFile(path); err == nil && !force {
		if old, err := parsePEMCertificate(data); err == nil {
			oldPin, _ := publicKeyDigest(old.PublicKey)
			oldRole, _ := CertRole(old)
			if oldPin == pin && oldRole == role && old.Subject.CommonName == device && old.CheckSignatureFrom(root) == nil && time.Until(old.NotAfter) > CertificateRenewBefore {
				return data, rootPEM, nil
			}
		}
	}
	serial, _ := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 128))
	start := now.Add(-30 * time.Second)
	until := minTime(start.Add(DeviceCertificateLifetime), root.NotAfter)
	leaf := &x509.Certificate{SerialNumber: serial, Subject: pkix.Name{CommonName: device, OrganizationalUnit: []string{role}}, DNSNames: []string{device}, NotBefore: start, NotAfter: until, KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth, x509.ExtKeyUsageClientAuth}}
	der, e := x509.CreateCertificate(rand.Reader, leaf, root, csr.PublicKey, key)
	if e != nil {
		return nil, nil, e
	}
	leafPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	if e = writeFileAtomic(path, leafPEM, 0600); e != nil {
		return nil, nil, e
	}
	return leafPEM, rootPEM, nil
}
func minTime(a, b time.Time) time.Time {
	if a.Before(b) {
		return a
	}
	return b
}

func InstallRefreshedCertificate(home string, leafPEM, rootPEM []byte, bootstrap bool) (Object, error) {
	id, _, old, e := identityForRefresh(home)
	if e != nil {
		return nil, e
	}
	lock, e := lockNode(filepath.Join(home, "certificate.lock"))
	if e != nil {
		return nil, e
	}
	defer lock.Close()
	var runtimeLock *os.File
	if bootstrap {
		runtimeLock, e = lockNode(filepath.Join(home, "runtime.lock"))
		if e != nil {
			return nil, e
		}
		defer runtimeLock.Close()
	}
	leaf, e := parsePEMCertificate(leafPEM)
	if e != nil {
		return nil, e
	}
	root, e := parsePEMCertificate(rootPEM)
	if e != nil {
		return nil, e
	}
	pin, _ := publicKeyDigest(leaf.PublicKey)
	oldPin, _ := publicKeyDigest(old.PublicKey)
	rootPin, _ := publicKeyDigest(root.PublicKey)
	role, e := CertRole(leaf)
	if e != nil || pin != oldPin || role != id.Role || leaf.Subject.CommonName != id.Device || root.Subject.CommonName != "Norain Lab "+id.Network || root.CheckSignatureFrom(root) != nil || leaf.NotAfter.Sub(leaf.NotBefore) > DeviceCertificateLifetime || root.NotAfter.Sub(root.NotBefore) > DeviceCertificateLifetime {
		return nil, errors.New("IDENTITY_MISMATCH")
	}
	pool := x509.NewCertPool()
	pool.AddCert(root)
	if _, e = leaf.Verify(x509.VerifyOptions{Roots: pool, DNSName: id.Device}); e != nil {
		return nil, e
	}
	policyPath := filepath.Join(home, "certificate-refresh.json")
	policy := CertificateRefreshPolicy{Network: id.Network, Device: id.Device, Role: id.Role, KeySHA256: pin, CASHA256: rootPin}
	if data, err := os.ReadFile(policyPath); err == nil {
		if bootstrap || json.Unmarshal(data, &policy) != nil || policy.Network != id.Network || policy.Device != id.Device || policy.Role != id.Role || policy.KeySHA256 != pin || policy.CASHA256 != rootPin {
			return nil, errors.New("IDENTITY_MISMATCH")
		}
	} else if !os.IsNotExist(err) {
		return nil, err
	} else if !bootstrap {
		return nil, errors.New("REFRESH_NOT_CONFIGURED")
	}
	for _, fp := range []string{digestHex(old.Raw), digestHex(leaf.Raw)} {
		if !slices.Contains(policy.Fingerprints, fp) {
			policy.Fingerprints = append(policy.Fingerprints, fp)
		}
	}
	oldRoot, e := os.ReadFile(filepath.Join(home, "ca.crt"))
	if e != nil {
		return nil, e
	}
	oldLeaf, e := os.ReadFile(filepath.Join(home, "device.crt"))
	if e != nil {
		return nil, e
	}
	if !bootstrap && bytes.Equal(oldRoot, rootPEM) && bytes.Equal(oldLeaf, leafPEM) {
		return Object{"device": id.Device, "not_before": leaf.NotBefore, "not_after": leaf.NotAfter, "validity_days": leaf.NotAfter.Sub(leaf.NotBefore).Hours() / 24, "fingerprint": digestHex(leaf.Raw), "key_sha256": pin, "certificate_refreshed": false}, nil
	}
	if e = writeFileAtomic(filepath.Join(home, "ca.crt"), rootPEM, 0600); e != nil {
		return nil, e
	}
	if e = writeFileAtomic(filepath.Join(home, "device.crt"), leafPEM, 0600); e != nil {
		_ = writeFileAtomic(filepath.Join(home, "ca.crt"), oldRoot, 0600)
		return nil, e
	}
	if e = Save(policyPath, policy); e != nil {
		_ = writeFileAtomic(filepath.Join(home, "ca.crt"), oldRoot, 0600)
		_ = writeFileAtomic(filepath.Join(home, "device.crt"), oldLeaf, 0600)
		return nil, e
	}
	return Object{"device": id.Device, "not_before": leaf.NotBefore, "not_after": leaf.NotAfter, "validity_days": leaf.NotAfter.Sub(leaf.NotBefore).Hours() / 24, "fingerprint": digestHex(leaf.Raw), "key_sha256": pin, "certificate_refreshed": !bytes.Equal(oldLeaf, leafPEM)}, nil
}

func (n *Node) currentTLSConfig() (*tls.Config, error) {
	cfg := n.Config.Clone()
	if !n.certificateRefresh {
		return cfg, nil
	}
	b, e := os.ReadFile(filepath.Join(n.Home, "certificate-refresh.json"))
	if e != nil {
		return nil, e
	}
	var policy CertificateRefreshPolicy
	if json.Unmarshal(b, &policy) != nil || n.Coordinator != "" || policy.Network != n.Network || policy.Device != n.Device {
		return nil, errors.New("IDENTITY_MISMATCH")
	}
	id, pair, leaf, e := identityForRefresh(n.Home)
	if e != nil {
		return nil, e
	}
	rootPEM, e := os.ReadFile(filepath.Join(n.Home, "ca.crt"))
	if e != nil {
		return nil, e
	}
	root, e := parsePEMCertificate(rootPEM)
	if e != nil {
		return nil, e
	}
	pin, _ := publicKeyDigest(leaf.PublicKey)
	rootPin, _ := publicKeyDigest(root.PublicKey)
	if id.Network != n.Network || policy.Role != id.Role || pin != policy.KeySHA256 || rootPin != policy.CASHA256 {
		return nil, errors.New("IDENTITY_MISMATCH")
	}
	pool := x509.NewCertPool()
	pool.AddCert(root)
	if _, e = leaf.Verify(x509.VerifyOptions{Roots: pool, DNSName: n.Device}); e != nil {
		return nil, e
	}
	cfg.Certificates = []tls.Certificate{pair}
	cfg.RootCAs = pool
	cfg.ClientCAs = pool
	cfg.GetConfigForClient = nil
	return cfg, nil
}

func (n *Node) certificateOwnerMatches(fp string) bool {
	if fp == n.Fingerprint {
		return true
	}
	if !n.certificateRefresh {
		return false
	}
	if _, e := n.currentTLSConfig(); e != nil {
		return false
	}
	b, e := os.ReadFile(filepath.Join(n.Home, "certificate-refresh.json"))
	var p CertificateRefreshPolicy
	return e == nil && json.Unmarshal(b, &p) == nil && slices.Contains(p.Fingerprints, fp)
}

// OperationOwner remains stable across a same-key managed certificate refresh.
// Unmanaged identities keep their existing certificate-bound ownership.
func (n *Node) OperationOwner() (string, error) {
	if !n.certificateRefresh {
		return n.Fingerprint, nil
	}
	if _, err := n.currentTLSConfig(); err != nil {
		return "", err
	}
	b, err := os.ReadFile(filepath.Join(n.Home, "certificate-refresh.json"))
	if err != nil {
		return "", err
	}
	var p CertificateRefreshPolicy
	if json.Unmarshal(b, &p) != nil {
		return "", errors.New("INVALID_SETTINGS")
	}
	return p.KeySHA256, nil
}
