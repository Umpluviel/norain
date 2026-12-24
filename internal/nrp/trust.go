package nrp

import (
	"bytes"
	"crypto/sha256"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"time"
)

type TrustStore struct {
	Revoked []string `json:"revoked"`
}

func (n *Node) trustPath() string { return filepath.Join(n.Home, "trust.json") }

func (n *Node) ReadTrust() (TrustStore, error) {
	b, err := os.ReadFile(n.trustPath())
	if errors.Is(err, os.ErrNotExist) {
		return TrustStore{Revoked: []string{}}, nil
	}
	if err != nil {
		return TrustStore{}, err
	}
	trimmed := bytes.TrimSpace(b)
	if len(trimmed) == 0 || bytes.Equal(trimmed, []byte("null")) {
		return TrustStore{}, errors.New("INVALID_SETTINGS")
	}
	var ts TrustStore
	dec := json.NewDecoder(bytes.NewReader(trimmed))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&ts); err != nil {
		return TrustStore{}, errors.New("INVALID_SETTINGS")
	}
	if err := dec.Decode(&struct{}{}); !errors.Is(err, io.EOF) {
		return TrustStore{}, errors.New("INVALID_SETTINGS")
	}
	if ts.Revoked == nil {
		ts.Revoked = []string{}
	}
	return ts, nil
}

func (n *Node) RevokeFingerprint(fp string) (TrustStore, error) {
	fp = strings.ToLower(strings.TrimSpace(fp))
	if len(fp) != 64 {
		return TrustStore{}, errors.New("INVALID_ARGUMENT")
	}
	ts, err := n.ReadTrust()
	if err != nil {
		return TrustStore{}, err
	}
	if !slices.Contains(ts.Revoked, fp) {
		ts.Revoked = append(ts.Revoked, fp)
		slices.Sort(ts.Revoked)
	}
	if err := Save(n.trustPath(), ts); err != nil {
		return TrustStore{}, err
	}
	return ts, nil
}

func (n *Node) CheckRevoked(certRaw []byte) (bool, error) {
	ts, err := n.ReadTrust()
	if err != nil {
		return false, err
	}
	if len(ts.Revoked) == 0 {
		return false, nil
	}
	fp := fmt.Sprintf("%x", sha256.Sum256(certRaw))
	return slices.Contains(ts.Revoked, fp), nil
}

func (n *Node) IsRevoked(certRaw []byte) bool {
	revoked, err := n.CheckRevoked(certRaw)
	if err != nil {
		return true
	}
	return revoked
}

func (n *Node) SecurityStatus() Object {
	ts, err := n.ReadTrust()
	revoked := ts.Revoked
	if revoked == nil {
		revoked = []string{}
	}
	out := Object{
		"device":        n.Device,
		"network":       n.Network,
		"fingerprint":   n.Fingerprint,
		"key_storage":   KeyStorage(),
		"tls_version":   "TLS1.3",
		"mtls":          true,
		"early_data":    false,
		"e2e_relay":     true,
		"revoked_count": len(revoked),
		"revoked":       revoked,
	}
	if err != nil {
		out["trust_error"] = err.Error()
	}
	if n.Config != nil && len(n.Config.Certificates) > 0 && len(n.Config.Certificates[0].Certificate) > 0 {
		if leaf, err := x509.ParseCertificate(n.Config.Certificates[0].Certificate[0]); err == nil {
			out["cert_not_after"] = leaf.NotAfter.UTC().Format(time.RFC3339)
			out["hours_remaining"] = int(time.Until(leaf.NotAfter).Hours())
		}
	}
	return out
}
