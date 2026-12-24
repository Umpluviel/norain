package app

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestB04UninstallDoesNotInvokeInstall(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "inst-target")
	// Directory does not exist yet; if Install ran before Uninstall, it would create
	// the directory and copy the binary before removing it (or fail/mutate state).
	out := run(t, "C1", 0, "uninstall", "--dir", dir, "--no-env")
	if out["action"] != "uninstall" {
		t.Fatalf("expected action=uninstall, got %v", out["action"])
	}
	if _, err := os.Stat(dir); !os.IsNotExist(err) {
		t.Fatalf("uninstall should not create install dir %s", dir)
	}
	// Also verify dry-run uninstall does not report action=install
	dry := run(t, "C1", 0, "uninstall", "--dir", dir, "--no-env", "--dry-run")
	if dry["action"] != "uninstall" {
		t.Fatalf("expected dry-run action=uninstall, got %v", dry["action"])
	}
}

func TestB05CustomProductionDeviceIDs(t *testing.T) {
	base := t.TempDir()
	caDir := filepath.Join(base, "ca")
	srvHome := filepath.Join(base, "srv-tokyo-01")
	cliHome := filepath.Join(base, "laptop-alice")

	run(t, "S1", 0, "ca", "init", "--ca-dir", caDir)
	run(t, "S1", 0, "ca", "issue", "srv-tokyo-01", "--ca-dir", caDir, "--home", srvHome)
	run(t, "C1", 0, "ca", "issue", "laptop-alice", "--ca-dir", caDir, "--home", cliHome)

	srvID := run(t, "S1", 0, "identity", "show", "--home", srvHome)
	if srvID["device"] != "srv-tokyo-01" {
		t.Fatalf("expected device=srv-tokyo-01, got %v", srvID["device"])
	}
	cliID := run(t, "C1", 0, "identity", "show", "--home", cliHome)
	if cliID["device"] != "laptop-alice" {
		t.Fatalf("expected device=laptop-alice, got %v", cliID["device"])
	}

	// Mismatched roles must still be rejected with IDENTITY_MISMATCH (exit 4).
	bad1 := run(t, "C1", 4, "identity", "show", "--home", srvHome)
	if bad1["error"] != "IDENTITY_MISMATCH" {
		t.Fatalf("expected IDENTITY_MISMATCH for C1 on server home, got %v", bad1)
	}
	bad2 := run(t, "S1", 4, "identity", "show", "--home", cliHome)
	if bad2["error"] != "IDENTITY_MISMATCH" {
		t.Fatalf("expected IDENTITY_MISMATCH for S1 on client home, got %v", bad2)
	}
}

func TestS02ModuleSwitchDefaultHome(t *testing.T) {
	tmp := t.TempDir()
	t.Chdir(tmp)

	// Disable proxy using default home (no --home flag).
	run(t, "C1", 0, "module", "disable", "proxy")

	// Explicit --home pointing to .lab/C1 must block with MODULE_DISABLED (exit 5).
	explicitHome := filepath.Join(".lab", "C1")
	outExplicit := run(t, "C1", 5, "proxy", "status", "--home", explicitHome)
	if outExplicit["error"] != "MODULE_DISABLED" {
		t.Fatalf("explicit home expected MODULE_DISABLED, got %v", outExplicit)
	}

	// Omitted --home must also block identically with MODULE_DISABLED (exit 5).
	outDefault := run(t, "C1", 5, "proxy", "status")
	if outDefault["error"] != "MODULE_DISABLED" {
		t.Fatalf("default home expected MODULE_DISABLED, got %v", outDefault)
	}
}

func TestS12DebugOutWrittenOnFailure(t *testing.T) {
	base := t.TempDir()
	missingHome := filepath.Join(base, "nonexistent-node")
	outFile := filepath.Join(base, "debug-fail.json")

	res := run(t, "C1", 0, "debug", "C2", "--home", missingHome, "--out", outFile)
	if res["ok"] != false {
		t.Fatalf("expected ok=false on missing home, got %v", res["ok"])
	}
	if res["exported"] != outFile {
		t.Fatalf("expected exported=%s, got %v", outFile, res["exported"])
	}
	raw, err := os.ReadFile(outFile)
	if err != nil {
		t.Fatalf("expected debug --out file to be written on failure: %v", err)
	}
	var doc map[string]any
	if err := json.Unmarshal(raw, &doc); err != nil {
		t.Fatalf("invalid json in debug --out: %v", err)
	}
	if doc["redacted"] != true || doc["ok"] != false {
		t.Fatalf("unexpected exported debug payload: %v", doc)
	}
	if doc["source_alias"] != "node-src" || doc["target_alias"] != "node-dst" {
		t.Fatalf("expected redacted aliases, got %v", doc)
	}
}

func TestS14ScanDryRunSkipsDNS(t *testing.T) {
	home := filepath.Join(t.TempDir(), "C1")
	run(t, "C1", 0, "module", "enable", "scan", "--home", home)

	out := run(t, "C1", 0, "scan", "ports", "nonexistent.invalid.norain.test", "--ports", "80,443", "--home", home, "--dry-run")
	if out["applied"] != false || out["network_io"] != false {
		t.Fatalf("expected dry-run applied=false network_io=false, got %v", out)
	}
	if out["public_target"] != true {
		t.Fatalf("expected public_target=true for non-localhost hostname in dry-run, got %v", out["public_target"])
	}

	// Localhost in dry-run must remain non-public without DNS lookup.
	localOut := run(t, "C1", 0, "scan", "ports", "localhost", "--ports", "80", "--home", home, "--dry-run")
	if localOut["public_target"] != false {
		t.Fatalf("expected public_target=false for localhost, got %v", localOut["public_target"])
	}
}

func TestS15ErrorHintLanguageFollowsHome(t *testing.T) {
	home := filepath.Join(t.TempDir(), "lang-en")
	run(t, "C1", 0, "language", "en", "--home", home)

	var buf bytes.Buffer
	code := Render(&buf, "C1", []string{"identity", "show", "--home", home, "--json"})
	if code != 4 {
		t.Fatalf("expected exit 4 for missing identity, got %d: %s", code, buf.String())
	}
	var out Result
	if err := json.Unmarshal(buf.Bytes(), &out); err != nil {
		t.Fatal(err)
	}
	hint, _ := out["hint"].(string)
	if !strings.Contains(hint, "Check") {
		t.Fatalf("expected English hint when --home has language=en, got %q", hint)
	}
}
