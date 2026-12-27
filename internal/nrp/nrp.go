package nrp

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"math/big"
	"net"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"time"
	"unicode/utf8"

	"norain.local/norain/internal/statefile"
)

const MaxControl = 16384
const Host = "127.0.0.1"

var Roles = []string{"S1", "S2", "C1", "C2", "C3"}

type Identity struct {
	Coordinator string `json:"coordinator,omitempty"`
	Network     string `json:"network"`
	Device      string `json:"device"`
	Role        string `json:"role,omitempty"`
}
type Object = map[string]any

func ID() string { var b [16]byte; rand.Read(b[:]); return hex.EncodeToString(b[:]) }
func Save(path string, v any) error {
	data, err := json.MarshalIndent(v, "", "  ")
	if err != nil {
		return err
	}
	f, err := os.CreateTemp(filepath.Dir(path), ".tmp-*")
	if err != nil {
		return err
	}
	defer os.Remove(f.Name())
	_, err = f.Write(data)
	if err == nil {
		err = f.Sync()
	}
	e := f.Close()
	if err != nil {
		return err
	}
	if e != nil {
		return e
	}
	return statefile.Replace(f.Name(), path)
}
func Init(root string) (Identity, error) {
	id := Identity{Network: ID()}
	if err := os.Mkdir(root, 0700); err != nil {
		return id, err
	}
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return id, err
	}
	now := time.Now()
	ca := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "Norain Lab " + id.Network}, IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign, NotBefore: now.Add(-time.Minute), NotAfter: now.Add(48 * time.Hour)}
	der, err := x509.CreateCertificate(rand.Reader, ca, ca, &key.PublicKey, key)
	if err != nil {
		return id, err
	}
	for i, role := range Roles {
		dir := filepath.Join(root, role)
		if err = os.MkdirAll(filepath.Join(dir, "files"), 0700); err != nil {
			return id, err
		}
		priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		if err != nil {
			return id, err
		}
		roleName := InferDeviceRole(role)
		cert := &x509.Certificate{SerialNumber: big.NewInt(int64(i + 2)), Subject: pkix.Name{CommonName: role, OrganizationalUnit: []string{roleName}}, DNSNames: []string{role}, NotBefore: ca.NotBefore, NotAfter: ca.NotAfter, KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth, x509.ExtKeyUsageClientAuth}}
		leaf, err := x509.CreateCertificate(rand.Reader, cert, ca, &priv.PublicKey, key)
		if err != nil {
			return id, err
		}
		secret, err := x509.MarshalPKCS8PrivateKey(priv)
		if err != nil {
			return id, err
		}
		plain := pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: secret})
		clear(secret)
		protected, err := protectKey(plain)
		if err == nil {
			err = os.WriteFile(filepath.Join(dir, "device.key"), protected, 0600)
		}
		clear(plain)
		clear(protected)
		if err != nil {
			return id, err
		}
		for name, block := range map[string]*pem.Block{"device.crt": {Type: "CERTIFICATE", Bytes: leaf}, "ca.crt": {Type: "CERTIFICATE", Bytes: der}} {
			if err = os.WriteFile(filepath.Join(dir, name), pem.EncodeToMemory(block), 0600); err != nil {
				return id, err
			}
		}
		if err = Save(filepath.Join(dir, "identity.json"), Identity{Network: id.Network, Device: role, Role: roleName}); err != nil {
			return id, err
		}
	}
	if err = os.WriteFile(filepath.Join(root, "owner.token"), []byte(ID()+"\n"), 0600); err != nil {
		return id, err
	}
	return id, nil
}

// CertRole extracts the canonical device role ("server" or "client") from a certificate's
// Subject.OrganizationalUnit, rejecting conflicting or unrecognized role OUs.
func CertRole(cert *x509.Certificate) (string, error) {
	if cert == nil {
		return "", nil
	}
	var found string
	for _, ou := range cert.Subject.OrganizationalUnit {
		r := strings.ToLower(strings.TrimSpace(ou))
		if r == "" {
			continue
		}
		if r != "server" && r != "client" {
			return "", errors.New("IDENTITY_MISMATCH")
		}
		if found != "" && found != r {
			return "", errors.New("IDENTITY_MISMATCH")
		}
		found = r
	}
	return found, nil
}

// RoleName returns the node's role ("server" or "client"), preferring explicit
// identity or certificate metadata and falling back to naming conventions.
func (n *Node) RoleName() string {
	if n == nil {
		return "client"
	}
	switch strings.ToLower(strings.TrimSpace(n.Identity.Role)) {
	case "server":
		return "server"
	case "client":
		return "client"
	}
	if n.Config != nil && len(n.Config.Certificates) > 0 && len(n.Config.Certificates[0].Certificate) > 0 {
		if leaf, err := x509.ParseCertificate(n.Config.Certificates[0].Certificate[0]); err == nil {
			if r, err := CertRole(leaf); err == nil && r != "" {
				return r
			}
		}
	}
	return InferDeviceRole(n.Device)
}

func (n *Node) IsServer() bool { return n.RoleName() == "server" }
func (n *Node) IsClient() bool { return !n.IsServer() }

// InferDeviceRole returns the canonical role ("server" or "client") inferred from deviceID naming conventions.
func InferDeviceRole(deviceID string) string {
	if deviceID == "" {
		return "client"
	}
	// Legacy lab convention: S1, S2, ...
	if len(deviceID) >= 2 && deviceID[0] == 'S' && deviceID[1] >= '0' && deviceID[1] <= '9' {
		return "server"
	}
	lower := strings.ToLower(deviceID)
	if strings.HasPrefix(lower, "srv-") || strings.HasPrefix(lower, "srv_") ||
		strings.HasPrefix(lower, "server-") || strings.HasPrefix(lower, "server_") ||
		strings.HasPrefix(lower, "relay-") || strings.HasPrefix(lower, "relay_") {
		return "server"
	}
	return "client"
}

// SetOwnerToken writes an owner token file inside home for admin claim/handover authorization.
func SetOwnerToken(home, token string) error {
	token = strings.TrimSpace(token)
	if token == "" {
		return errors.New("INVALID_ARGUMENT")
	}
	if err := os.MkdirAll(home, 0700); err != nil {
		return err
	}
	return writeFileAtomic(filepath.Join(home, "owner.token"), []byte(token+"\n"), 0600)
}

// ReadOwnerToken reads the configured owner token from NORAIN_OWNER_TOKEN,
// home/owner.token, or parent(home)/owner.token.
func ReadOwnerToken(home string) (string, error) {
	if tok := strings.TrimSpace(os.Getenv("NORAIN_OWNER_TOKEN")); tok != "" {
		return tok, nil
	}
	candidates := []string{filepath.Join(home, "owner.token")}
	if parent := filepath.Dir(home); parent != "" && parent != home {
		candidates = append(candidates, filepath.Join(parent, "owner.token"))
	}
	for _, p := range candidates {
		b, err := os.ReadFile(p)
		if err == nil {
			if tok := strings.TrimSpace(string(b)); tok != "" {
				return tok, nil
			}
		}
	}
	return "", os.ErrNotExist
}

type Node struct {
	certificateRefresh bool
	outboundInterface  string
	Identity
	Home        string
	Config      *tls.Config
	Fingerprint string
}

func KeyStorage() string { return keyStorage }

func loadKey(home string) (tls.Certificate, error) {
	var zero tls.Certificate
	path := filepath.Join(home, "device.key")
	info, err := os.Lstat(path)
	if err != nil {
		return zero, err
	}
	if !info.Mode().IsRegular() || info.Size() > 65536 || info.Size() < 1 || runtime.GOOS == "linux" && info.Mode().Perm()&0077 != 0 {
		return zero, errors.New("UNSAFE_KEY_FILE")
	}
	f, err := os.Open(path)
	if err != nil {
		return zero, err
	}
	defer f.Close()
	current, err := f.Stat()
	if err != nil || !os.SameFile(info, current) {
		return zero, errors.New("UNSAFE_KEY_FILE")
	}
	data, err := io.ReadAll(io.LimitReader(f, 65537))
	if err != nil {
		return zero, err
	}
	defer clear(data)
	if len(data) > 65536 {
		return zero, errors.New("UNSAFE_KEY_FILE")
	}
	plain, err := unprotectKey(data)
	if err != nil {
		return zero, err
	}
	defer clear(plain)
	cert, err := os.ReadFile(filepath.Join(home, "device.crt"))
	if err != nil {
		return zero, err
	}
	pair, err := tls.X509KeyPair(cert, plain)
	if err != nil {
		return zero, errors.New("IDENTITY_MISMATCH")
	}
	return pair, nil
}

func Load(home string) (*Node, error) {
	n := &Node{Home: home}
	b, err := os.ReadFile(filepath.Join(home, "identity.json"))
	if err != nil {
		return nil, err
	}
	if err = json.Unmarshal(b, &n.Identity); err != nil {
		return nil, err
	}
	if !ValidDeviceID(n.Device) || len(n.Network) != 32 {
		return nil, errors.New("IDENTITY_MISMATCH")
	}
	identRole := strings.ToLower(strings.TrimSpace(n.Identity.Role))
	if identRole != "" && identRole != "server" && identRole != "client" {
		return nil, errors.New("IDENTITY_MISMATCH")
	}
	k, err := loadKey(home)
	if err != nil {
		return nil, err
	}
	b, err = os.ReadFile(filepath.Join(home, "ca.crt"))
	if err != nil {
		return nil, err
	}
	pool := x509.NewCertPool()
	if !pool.AppendCertsFromPEM(b) {
		return nil, errors.New("INVALID_CA")
	}
	leaf, err := x509.ParseCertificate(k.Certificate[0])
	if err != nil {
		return nil, err
	}
	if _, err = leaf.Verify(x509.VerifyOptions{Roots: pool, DNSName: n.Device}); err != nil || leaf.Subject.CommonName != n.Device || leaf.Issuer.CommonName != "Norain Lab "+n.Network {
		return nil, errors.New("IDENTITY_MISMATCH")
	}
	certRole, err := CertRole(leaf)
	if err != nil {
		return nil, err
	}
	if certRole != "" {
		if identRole != "" && identRole != certRole {
			return nil, errors.New("IDENTITY_MISMATCH")
		}
		n.Identity.Role = certRole
	} else if identRole != "" {
		n.Identity.Role = identRole
	}
	n.Fingerprint = fmt.Sprintf("%x", sha256.Sum256(leaf.Raw))
	n.Config = &tls.Config{Certificates: []tls.Certificate{k}, RootCAs: pool, ClientCAs: pool, MinVersion: tls.VersionTLS13, MaxVersion: tls.VersionTLS13, ClientAuth: tls.RequireAndVerifyClientCert, SessionTicketsDisabled: true}
	if err = n.configureMembership(); err != nil {
		return nil, err
	}
	if _, e := os.Stat(filepath.Join(home, "certificate-refresh.json")); e == nil {
		n.certificateRefresh = true
		if _, e = n.currentTLSConfig(); e != nil {
			return nil, e
		}
		n.Config.GetConfigForClient = func(*tls.ClientHelloInfo) (*tls.Config, error) { return n.currentTLSConfig() }
	} else if !os.IsNotExist(e) {
		return nil, e
	}
	return n, nil
}
func Write(w io.Writer, b []byte, max int) error {
	if len(b) == 0 || len(b) > max {
		return errors.New("INVALID_LENGTH")
	}
	if err := binary.Write(w, binary.BigEndian, uint32(len(b))); err != nil {
		return err
	}
	n, err := w.Write(b)
	if err == nil && n != len(b) {
		return io.ErrShortWrite
	}
	return err
}
func Read(r io.Reader, max int) ([]byte, error) {
	var n uint32
	if err := binary.Read(r, binary.BigEndian, &n); err != nil {
		return nil, err
	}
	if n == 0 || int(n) > max {
		return nil, errors.New("INVALID_LENGTH")
	}
	b := make([]byte, n)
	_, err := io.ReadFull(r, b)
	return b, err
}
func Send(w io.Writer, v any) error {
	b, err := json.Marshal(v)
	if err != nil {
		return err
	}
	return Write(w, b, MaxControl)
}
func Receive(r io.Reader) (Object, error) {
	b, err := Read(r, MaxControl)
	if err != nil {
		return nil, err
	}
	if !utf8.Valid(b) {
		return nil, errors.New("INVALID_FRAME")
	}
	decoder := json.NewDecoder(bytes.NewReader(b))
	decoder.UseNumber()
	if err := checkValue(decoder, 0); err != nil {
		return nil, errors.New("INVALID_FRAME")
	}
	var obj Object
	if json.Unmarshal(b, &obj) != nil || obj == nil {
		return nil, errors.New("INVALID_FRAME")
	}
	return obj, nil
}

// Reject ambiguous objects before decoding into a map, including escaped duplicate keys.
func checkValue(d *json.Decoder, depth int) error {
	if depth > 32 {
		return errors.New("INVALID_FRAME")
	}
	t, err := d.Token()
	if err != nil {
		return err
	}
	open, ok := t.(json.Delim)
	if !ok {
		return nil
	}
	if open != '{' && open != '[' {
		return errors.New("INVALID_FRAME")
	}
	keys := map[string]bool{}
	for d.More() {
		if open == '{' {
			key, err := d.Token()
			if err != nil {
				return err
			}
			s, ok := key.(string)
			if !ok || keys[s] {
				return errors.New("INVALID_FRAME")
			}
			keys[s] = true
		}
		if err := checkValue(d, depth+1); err != nil {
			return err
		}
	}
	_, err = d.Token()
	return err
}
func (n *Node) Dial(name string, port int) (*tls.Conn, error) {
	return n.DialHost(name, Host, port)
}

func (n *Node) DialHost(name, host string, port int) (*tls.Conn, error) {
	if host == "" {
		host = Host
	}
	cfg, err := n.currentTLSConfig()
	if err != nil {
		return nil, err
	}
	cfg.ServerName = name
	dialer, err := n.tcpDialer(host, 5*time.Second)
	if err != nil {
		return nil, err
	}
	conn, err := tls.DialWithDialer(dialer, "tcp", net.JoinHostPort(host, fmt.Sprintf("%d", port)), cfg)
	if err != nil {
		return nil, err
	}
	conn.SetDeadline(time.Now().Add(10 * time.Second))
	return conn, nil
}
