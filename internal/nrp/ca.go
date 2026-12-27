package nrp

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"math/big"
	"net"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"time"
)

var deviceIDPattern = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]{0,31}$`)

var (
	protectKeyFunc   = protectKey
	unprotectKeyFunc = unprotectKey
)

func writeFileAtomic(path string, data []byte, perm os.FileMode) error {
	f, err := os.CreateTemp(filepath.Dir(path), ".tmp-*")
	if err != nil {
		return err
	}
	tmp := f.Name()
	defer os.Remove(tmp)
	if err := f.Chmod(perm); err != nil {
		f.Close()
		return err
	}
	if _, err := f.Write(data); err != nil {
		f.Close()
		return err
	}
	if err := f.Sync(); err != nil {
		f.Close()
		return err
	}
	if err := f.Close(); err != nil {
		return err
	}
	return os.Rename(tmp, path)
}

func ValidDeviceID(id string) bool {
	return deviceIDPattern.MatchString(id)
}

type IssuedDevice struct {
	DisplayName string     `json:"display_name,omitempty"`
	Note        string     `json:"note,omitempty"`
	RemovedAt   *time.Time `json:"removed_at,omitempty"`
	ReplacedBy  string     `json:"replaced_by,omitempty"`
	Replaces    string     `json:"replaces,omitempty"`
	Device      string     `json:"device"`
	Role        string     `json:"role"`
	Serial      int64      `json:"serial"`
	Fingerprint string     `json:"fingerprint"`
	IssuedAt    time.Time  `json:"issued_at"`
	RotatedAt   time.Time  `json:"rotated_at,omitempty"`
}

type CAState struct {
	Network    string                  `json:"network"`
	NextSerial int64                   `json:"next_serial"`
	Devices    map[string]IssuedDevice `json:"devices,omitempty"`
}

// InitCA creates a persistent CA directory for production multi-host issuance and key rotation.
func InitCA(caDir string) (CAState, error) {
	if _, err := os.Lstat(caDir); err == nil {
		return CAState{}, errors.New("ALREADY_EXISTS")
	}
	if err := os.MkdirAll(caDir, 0700); err != nil {
		return CAState{}, err
	}
	st := CAState{Network: ID(), NextSerial: 2, Devices: map[string]IssuedDevice{}}
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return CAState{}, err
	}
	now := time.Now()
	ca := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "Norain Lab " + st.Network},
		IsCA:                  true,
		BasicConstraintsValid: true,
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
		NotBefore:             now.Add(-time.Minute),
		NotAfter:              now.AddDate(1, 0, 0),
	}
	der, err := x509.CreateCertificate(rand.Reader, ca, ca, &key.PublicKey, key)
	if err != nil {
		return CAState{}, err
	}
	secret, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		return CAState{}, err
	}
	plain := pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: secret})
	clear(secret)
	defer clear(plain)
	protected, err := protectKeyFunc(plain)
	if err != nil {
		return CAState{}, err
	}
	defer clear(protected)
	if err := writeFileAtomic(filepath.Join(caDir, "ca.key"), protected, 0600); err != nil {
		return CAState{}, err
	}
	if err := writeFileAtomic(filepath.Join(caDir, "ca.crt"), pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), 0644); err != nil {
		return CAState{}, err
	}
	if err := Save(filepath.Join(caDir, "ca.json"), st); err != nil {
		return CAState{}, err
	}
	if _, _, _, _, err := loadCA(caDir); err != nil {
		return CAState{}, err
	}
	return st, nil
}

func loadCA(caDir string) (CAState, *x509.Certificate, *ecdsa.PrivateKey, []byte, error) {
	var st CAState
	b, err := os.ReadFile(filepath.Join(caDir, "ca.json"))
	if err != nil {
		return st, nil, nil, nil, err
	}
	if err := json.Unmarshal(b, &st); err != nil {
		return st, nil, nil, nil, errors.New("INVALID_CA")
	}
	if st.Devices == nil {
		st.Devices = map[string]IssuedDevice{}
	}
	certPEM, err := os.ReadFile(filepath.Join(caDir, "ca.crt"))
	if err != nil {
		return st, nil, nil, nil, err
	}
	block, _ := pem.Decode(certPEM)
	if block == nil {
		return st, nil, nil, nil, errors.New("INVALID_CA")
	}
	caCert, err := x509.ParseCertificate(block.Bytes)
	if err != nil {
		return st, nil, nil, nil, errors.New("INVALID_CA")
	}
	keyData, err := os.ReadFile(filepath.Join(caDir, "ca.key"))
	if err != nil {
		return st, nil, nil, nil, err
	}
	plain, err := unprotectKeyFunc(keyData)
	if err != nil {
		return st, nil, nil, nil, err
	}
	defer clear(plain)
	kBlock, _ := pem.Decode(plain)
	if kBlock == nil {
		return st, nil, nil, nil, errors.New("INVALID_CA")
	}
	parsed, err := x509.ParsePKCS8PrivateKey(kBlock.Bytes)
	if err != nil {
		return st, nil, nil, nil, errors.New("INVALID_CA")
	}
	ecKey, ok := parsed.(*ecdsa.PrivateKey)
	if !ok {
		return st, nil, nil, nil, errors.New("INVALID_CA")
	}
	return st, caCert, ecKey, certPEM, nil
}

// IssueDevice creates a new device home directory with an ECDSA P-256 identity signed by caDir,
// inferring the device role from deviceID naming conventions.
func IssueDevice(caDir, home, deviceID string, hosts []string, validDays int) (Object, error) {
	return IssueDeviceWithRole(caDir, home, deviceID, "", hosts, validDays)
}

// IssueDeviceWithRole creates a new device home directory with an ECDSA P-256 identity signed by caDir
// and explicitly binds role ("server" or "client") in ca.json, the X.509 leaf OU, and identity.json.
func IssueDeviceWithRole(caDir, home, deviceID, role string, hosts []string, validDays int) (Object, error) {
	if !ValidDeviceID(deviceID) {
		return nil, errors.New("INVALID_ARGUMENT")
	}
	role = strings.ToLower(strings.TrimSpace(role))
	if role == "" {
		role = InferDeviceRole(deviceID)
	} else if role != "server" && role != "client" {
		return nil, errors.New("INVALID_ARGUMENT")
	}
	if validDays <= 0 || validDays > 365 {
		validDays = 30
	}
	lock, err := lockNode(filepath.Join(caDir, "issue.lock"))
	if err != nil {
		return nil, err
	}
	defer lock.Close()
	st, caCert, caKey, caPEM, err := loadCA(caDir)
	if err != nil {
		return nil, err
	}
	// Existing identities may be renewed only through RotateKey, never reissued by name.
	for id := range st.Devices {
		if strings.EqualFold(id, deviceID) {
			return nil, errors.New("ALREADY_EXISTS")
		}
	}
	if err := os.MkdirAll(filepath.Join(home, "files"), 0700); err != nil {
		return nil, err
	}
	serial := st.NextSerial
	fp, err := writeLeafIdentity(home, st.Network, deviceID, role, serial, hosts, validDays, caCert, caKey, caPEM)
	if err != nil {
		return nil, err
	}
	st.NextSerial++
	st.Devices[deviceID] = IssuedDevice{
		Device:      deviceID,
		Role:        role,
		Serial:      serial,
		Fingerprint: fp,
		IssuedAt:    time.Now().UTC(),
	}
	if err := Save(filepath.Join(caDir, "ca.json"), st); err != nil {
		return nil, err
	}
	return Object{
		"device":      deviceID,
		"role":        role,
		"network":     st.Network,
		"fingerprint": fp,
		"valid_days":  validDays,
		"key_storage": KeyStorage(),
	}, nil
}

// RotateKey issues a fresh keypair and certificate for an existing device, optionally revoking the old fingerprint.
func RotateKey(caDir, home string, hosts []string, validDays int, revokeOld bool) (Object, error) {
	node, err := Load(home)
	if err != nil {
		return nil, err
	}
	lock, err := lockNode(filepath.Join(caDir, "issue.lock"))
	if err != nil {
		return nil, err
	}
	defer lock.Close()
	oldFP := node.Fingerprint
	if validDays <= 0 || validDays > 365 {
		validDays = 30
	}
	st, caCert, caKey, caPEM, err := loadCA(caDir)
	if err != nil {
		return nil, err
	}
	if st.Network != node.Network {
		return nil, errors.New("IDENTITY_MISMATCH")
	}
	role := node.RoleName()
	if rec, ok := st.Devices[node.Device]; !ok || rec.RemovedAt != nil || rec.Fingerprint != node.Fingerprint || rec.Role != "" && rec.Role != role {
		return nil, errors.New("IDENTITY_MISMATCH")
	}
	oldSettings, hasSettings, err := node.readSettingsForMigration()
	if err != nil {
		return nil, err
	}
	oldKey, err := os.ReadFile(filepath.Join(home, "device.key"))
	if err != nil {
		return nil, err
	}
	defer clear(oldKey)
	oldCert, err := os.ReadFile(filepath.Join(home, "device.crt"))
	if err != nil {
		return nil, err
	}
	oldCA, err := os.ReadFile(filepath.Join(home, "ca.crt"))
	if err != nil {
		return nil, err
	}
	oldIdent, err := os.ReadFile(filepath.Join(home, "identity.json"))
	if err != nil {
		return nil, err
	}
	rollback := func() {
		_ = writeFileAtomic(filepath.Join(home, "device.key"), oldKey, 0600)
		_ = writeFileAtomic(filepath.Join(home, "device.crt"), oldCert, 0600)
		_ = writeFileAtomic(filepath.Join(home, "ca.crt"), oldCA, 0600)
		_ = writeFileAtomic(filepath.Join(home, "identity.json"), oldIdent, 0600)
		if hasSettings {
			_ = node.saveSettingsState(oldSettings)
		}
	}
	serial := st.NextSerial
	newFP, err := writeLeafIdentity(home, st.Network, node.Device, role, serial, hosts, validDays, caCert, caKey, caPEM)
	if err != nil {
		rollback()
		return nil, err
	}
	if hasSettings {
		migrated := oldSettings
		migrated.Owner = newFP
		if err := node.saveSettingsState(migrated); err != nil {
			rollback()
			return nil, err
		}
		reloaded, err := Load(home)
		if err != nil {
			rollback()
			return nil, err
		}
		if _, err := reloaded.readState(); err != nil {
			rollback()
			return nil, err
		}
	}
	st.NextSerial++
	now := time.Now().UTC()
	issuedAt := now
	if prev, ok := st.Devices[node.Device]; ok && !prev.IssuedAt.IsZero() {
		issuedAt = prev.IssuedAt
	}
	previous := st.Devices[node.Device]
	st.Devices[node.Device] = IssuedDevice{
		DisplayName: previous.DisplayName, Note: previous.Note, Replaces: previous.Replaces,
		Device:      node.Device,
		Role:        role,
		Serial:      serial,
		Fingerprint: newFP,
		IssuedAt:    issuedAt,
		RotatedAt:   now,
	}
	if err := Save(filepath.Join(caDir, "ca.json"), st); err != nil {
		rollback()
		return nil, err
	}
	if revokeOld {
		if _, err := node.RevokeFingerprint(oldFP); err != nil {
			rollback()
			return nil, err
		}
	}
	return Object{
		"device":          node.Device,
		"role":            role,
		"network":         node.Network,
		"old_fingerprint": oldFP,
		"new_fingerprint": newFP,
		"revoked_old":     revokeOld,
		"key_storage":     KeyStorage(),
	}, nil
}

func writeLeafIdentity(home, network, deviceID, role string, serial int64, hosts []string, validDays int, caCert *x509.Certificate, caKey *ecdsa.PrivateKey, caPEM []byte) (string, error) {
	if role != "server" && role != "client" {
		role = InferDeviceRole(deviceID)
	}
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return "", err
	}
	now := time.Now()
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(serial),
		Subject:      pkix.Name{CommonName: deviceID, OrganizationalUnit: []string{role}},
		DNSNames:     []string{deviceID},
		IPAddresses:  []net.IP{net.ParseIP("127.0.0.1")},
		NotBefore:    now.Add(-time.Minute),
		NotAfter:     now.AddDate(0, 0, validDays),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth, x509.ExtKeyUsageClientAuth},
	}
	for _, h := range hosts {
		if ip := net.ParseIP(h); ip != nil {
			tmpl.IPAddresses = append(tmpl.IPAddresses, ip)
		} else if h != "" && h != deviceID {
			tmpl.DNSNames = append(tmpl.DNSNames, h)
		}
	}
	leaf, err := x509.CreateCertificate(rand.Reader, tmpl, caCert, &priv.PublicKey, caKey)
	if err != nil {
		return "", err
	}
	return installLeaf(home, network, deviceID, role, priv, leaf, caPEM)
}
func installLeaf(home, network, deviceID, role string, priv *ecdsa.PrivateKey, leaf, caPEM []byte) (string, error) {
	secret, err := x509.MarshalPKCS8PrivateKey(priv)
	if err != nil {
		return "", err
	}
	plain := pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: secret})
	clear(secret)
	defer clear(plain)
	protected, err := protectKeyFunc(plain)
	if err != nil {
		return "", err
	}
	defer clear(protected)
	if err := writeFileAtomic(filepath.Join(home, "device.key"), protected, 0600); err != nil {
		return "", err
	}
	if err := writeFileAtomic(filepath.Join(home, "device.crt"), pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: leaf}), 0600); err != nil {
		return "", err
	}
	if err := writeFileAtomic(filepath.Join(home, "ca.crt"), caPEM, 0600); err != nil {
		return "", err
	}
	id := Identity{Network: network, Device: deviceID, Role: role}
	if _, e := os.Stat(filepath.Join(home, "authority", "ca.json")); e == nil && role == "server" {
		id.Coordinator = deviceID
	}
	if m, e := joinedCoordinator(home, network); e == nil && role == "client" {
		id.Coordinator = m
	}
	if err := Save(filepath.Join(home, "identity.json"), id); err != nil {
		return "", err
	}
	reloaded, err := Load(home)
	if err != nil {
		return "", err
	}
	fp := fmt.Sprintf("%x", sha256.Sum256(leaf))
	if reloaded.Fingerprint != fp || reloaded.RoleName() != role {
		return "", errors.New("IDENTITY_MISMATCH")
	}
	return fp, nil
}
