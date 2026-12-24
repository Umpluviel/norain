package nrp

import (
	"bytes"
	"os"
	"path/filepath"
	"testing"

	"norain.local/norain/internal/config"
)

func TestPersistentCAIssueAndKeyRotate(t *testing.T) {
	tmp := t.TempDir()
	caDir := filepath.Join(tmp, "ca")
	st, err := InitCA(caDir)
	if err != nil || len(st.Network) != 32 {
		t.Fatalf("InitCA failed: %+v err=%v", st, err)
	}

	devHome := filepath.Join(tmp, "srv-tokyo-01")
	issued, err := IssueDevice(caDir, devHome, "srv-tokyo-01", []string{"10.0.0.10", "srv.example.org"}, 30)
	if err != nil || issued["device"] != "srv-tokyo-01" {
		t.Fatalf("IssueDevice failed: %+v err=%v", issued, err)
	}

	n1, err := Load(devHome)
	if err != nil || n1.Device != "srv-tokyo-01" || n1.Network != st.Network {
		t.Fatalf("Load custom device failed: %+v err=%v", n1, err)
	}

	rot, err := RotateKey(caDir, devHome, []string{"10.0.0.10"}, 30, true)
	if err != nil || rot["old_fingerprint"] == rot["new_fingerprint"] || rot["revoked_old"] != true {
		t.Fatalf("RotateKey failed: %+v err=%v", rot, err)
	}

	n2, err := Load(devHome)
	if err != nil || n2.Fingerprint != rot["new_fingerprint"] {
		t.Fatalf("Load after rotate failed: %+v err=%v", n2, err)
	}
	ts, err := n2.ReadTrust()
	if err != nil || len(ts.Revoked) != 1 || ts.Revoked[0] != n1.Fingerprint {
		t.Fatalf("old fingerprint not revoked: %+v err=%v", ts, err)
	}
}

func TestProtectKeyDoesNotAliasAndCAWritesBeforeZeroing(t *testing.T) {
	// 1. Verify protectKey returns an independent copy so zeroing input does not corrupt output.
	raw := []byte("-----BEGIN PRIVATE KEY-----\ntest-secret\n-----END PRIVATE KEY-----\n")
	want := append([]byte(nil), raw...)
	protected, err := protectKey(raw)
	if err != nil {
		t.Fatalf("protectKey failed: %v", err)
	}
	clear(raw)
	plain, err := unprotectKey(protected)
	if err != nil {
		t.Fatalf("unprotectKey failed: %v", err)
	}
	if !bytes.Equal(plain, want) {
		t.Fatalf("unprotectKey returned corrupted key after zeroing input")
	}

	// 2. Simulate an aliasing protectKey (the Linux B01 bug) to verify InitCA writes before zeroing.
	origProtect := protectKeyFunc
	origUnprotect := unprotectKeyFunc
	t.Cleanup(func() {
		protectKeyFunc = origProtect
		unprotectKeyFunc = origUnprotect
	})
	protectKeyFunc = func(b []byte) ([]byte, error) { return b, nil }
	unprotectKeyFunc = func(b []byte) ([]byte, error) { return b, nil }

	caDir := filepath.Join(t.TempDir(), "ca-alias")
	st, err := InitCA(caDir)
	if err != nil || len(st.Network) != 32 {
		t.Fatalf("InitCA with aliasing protectKey failed: %+v err=%v", st, err)
	}
	caKeyBytes, err := os.ReadFile(filepath.Join(caDir, "ca.key"))
	if err != nil {
		t.Fatalf("read ca.key: %v", err)
	}
	if !bytes.Contains(caKeyBytes, []byte("BEGIN PRIVATE KEY")) {
		t.Fatalf("ca.key was wiped before write: %q", caKeyBytes)
	}
	if _, _, _, _, err := loadCA(caDir); err != nil {
		t.Fatalf("loadCA after InitCA failed: %v", err)
	}
}

func TestRotateKeyMigratesSettings(t *testing.T) {
	tmp := t.TempDir()
	caDir := filepath.Join(tmp, "ca")
	if _, err := InitCA(caDir); err != nil {
		t.Fatalf("InitCA: %v", err)
	}
	devHome := filepath.Join(tmp, "S1")
	if _, err := IssueDevice(caDir, devHome, "S1", []string{"127.0.0.1"}, 30); err != nil {
		t.Fatalf("IssueDevice: %v", err)
	}
	n1, err := Load(devHome)
	if err != nil {
		t.Fatalf("Load before apply: %v", err)
	}

	vals := config.Defaults()
	vals["network.directory_ttl"] = int64(120)
	vals["policy.blocked_devices"] = []string{"C2"}
	if res, err := n1.Configure("apply", vals, "op-pre-rotate", false); err != nil || res["applied"] != true {
		t.Fatalf("Configure apply failed: %+v err=%v", res, err)
	}

	rot, err := RotateKey(caDir, devHome, []string{"127.0.0.1"}, 30, true)
	if err != nil {
		t.Fatalf("RotateKey with settings failed: %v", err)
	}
	if rot["old_fingerprint"] == rot["new_fingerprint"] {
		t.Fatalf("fingerprint did not change: %+v", rot)
	}

	n2, err := Load(devHome)
	if err != nil {
		t.Fatalf("Load after rotate: %v", err)
	}
	shown, err := n2.Configure("show", nil, "", false)
	if err != nil {
		t.Fatalf("Configure show after rotate failed: %v", err)
	}
	st, ok := shown["settings"].(Settings)
	if !ok || st.TTL != 120 || len(st.Blocked) != 1 || st.Blocked[0] != "C2" {
		t.Fatalf("unexpected settings after rotate: %+v", shown)
	}
	if shown["revision"] != 1 || shown["rollback_available"] != true {
		t.Fatalf("unexpected revision/rollback after rotate: %+v", shown)
	}
	if res, err := n2.Configure("rollback", nil, "op-post-rotate-undo", false); err != nil || res["applied"] != true {
		t.Fatalf("Configure rollback after rotate failed: %+v err=%v", res, err)
	}
}

func TestRotateKeyRollbackOnFailure(t *testing.T) {
	tmp := t.TempDir()
	caDir := filepath.Join(tmp, "ca")
	if _, err := InitCA(caDir); err != nil {
		t.Fatalf("InitCA: %v", err)
	}
	devHome := filepath.Join(tmp, "S1")
	if _, err := IssueDevice(caDir, devHome, "S1", []string{"127.0.0.1"}, 30); err != nil {
		t.Fatalf("IssueDevice: %v", err)
	}
	n1, err := Load(devHome)
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	vals := config.Defaults()
	vals["network.directory_ttl"] = int64(90)
	if _, err := n1.Configure("apply", vals, "op-before-fail", false); err != nil {
		t.Fatalf("Configure apply: %v", err)
	}

	// Corrupt trust.json so revokeOld fails after key/settings migration, triggering rollback.
	if err := os.WriteFile(filepath.Join(devHome, "trust.json"), []byte("{not-json"), 0600); err != nil {
		t.Fatalf("write corrupt trust.json: %v", err)
	}
	if _, err := RotateKey(caDir, devHome, []string{"127.0.0.1"}, 30, true); err == nil {
		t.Fatalf("expected RotateKey to fail on corrupt trust.json")
	}

	// Original identity and settings must still be intact and readable.
	nAfter, err := Load(devHome)
	if err != nil {
		t.Fatalf("Load after failed rotate: %v", err)
	}
	if nAfter.Fingerprint != n1.Fingerprint {
		t.Fatalf("fingerprint not rolled back: got %s want %s", nAfter.Fingerprint, n1.Fingerprint)
	}
	shown, err := nAfter.Configure("show", nil, "", false)
	if err != nil {
		t.Fatalf("settings not rolled back: %v", err)
	}
	st := shown["settings"].(Settings)
	if st.TTL != 90 {
		t.Fatalf("unexpected TTL after rollback: %d", st.TTL)
	}
}

func TestTrustErrorHandling(t *testing.T) {
	tmp := t.TempDir()
	caDir := filepath.Join(tmp, "ca")
	if _, err := InitCA(caDir); err != nil {
		t.Fatalf("InitCA: %v", err)
	}
	devHome := filepath.Join(tmp, "C1")
	if _, err := IssueDevice(caDir, devHome, "C1", nil, 30); err != nil {
		t.Fatalf("IssueDevice: %v", err)
	}
	n, err := Load(devHome)
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	certRaw := n.Config.Certificates[0].Certificate[0]

	// Missing trust.json is treated as an empty revocation list.
	ts, err := n.ReadTrust()
	if err != nil || len(ts.Revoked) != 0 {
		t.Fatalf("missing trust.json should return empty list: %+v err=%v", ts, err)
	}
	if n.IsRevoked(certRaw) {
		t.Fatalf("missing trust.json should not mark cert as revoked")
	}
	status := n.SecurityStatus()
	if _, hasErr := status["trust_error"]; hasErr {
		t.Fatalf("unexpected trust_error when trust.json is missing: %+v", status)
	}

	// Corrupt trust.json must surface an error and fail closed in IsRevoked.
	if err := os.WriteFile(n.trustPath(), []byte("{corrupt"), 0600); err != nil {
		t.Fatalf("write corrupt trust.json: %v", err)
	}
	if _, err := n.ReadTrust(); err == nil {
		t.Fatalf("expected error on corrupt trust.json")
	}
	if _, err := n.CheckRevoked(certRaw); err == nil {
		t.Fatalf("expected CheckRevoked error on corrupt trust.json")
	}
	if !n.IsRevoked(certRaw) {
		t.Fatalf("IsRevoked must fail closed when trust.json is corrupt")
	}
	status = n.SecurityStatus()
	if status["trust_error"] == nil || status["trust_error"] == "" {
		t.Fatalf("SecurityStatus must surface trust_error on corrupt trust.json: %+v", status)
	}

	// Null JSON must also be rejected rather than treated as empty.
	if err := os.WriteFile(n.trustPath(), []byte("null"), 0600); err != nil {
		t.Fatalf("write null trust.json: %v", err)
	}
	if _, err := n.ReadTrust(); err == nil {
		t.Fatalf("expected error on null trust.json")
	}
}
