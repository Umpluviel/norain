package app

import (
	"os"
	"path/filepath"
	"testing"
)

func TestM03ProductionCLIParityAndDomainPreservation(t *testing.T) {
	base := t.TempDir()
	caDir := filepath.Join(base, "ca")
	alphaHome := filepath.Join(base, "node-alpha")
	betaHome := filepath.Join(base, "node-beta")
	srvHome := filepath.Join(base, "srv-tokyo-01")
	aliceHome := filepath.Join(base, "laptop-alice")

	run(t, "S1", 0, "ca", "init", "--ca-dir", caDir)

	// Invalid --role must be rejected (exit 2 INVALID_ARGUMENT).
	run(t, "S1", 2, "ca", "issue", "node-alpha", "--ca-dir", caDir, "--home", alphaHome, "--role", "admin")

	// Issue non-prefix IDs with explicit --role server / client, plus prefix IDs.
	issAlpha := run(t, "S1", 0, "ca", "issue", "node-alpha", "--ca-dir", caDir, "--home", alphaHome, "--role", "server")
	if issAlpha["role"] != "server" || issAlpha["device"] != "node-alpha" {
		t.Fatalf("unexpected ca issue result for node-alpha: %+v", issAlpha)
	}
	issBeta := run(t, "C1", 0, "ca", "issue", "node-beta", "--ca-dir", caDir, "--home", betaHome, "--role", "client")
	if issBeta["role"] != "client" || issBeta["device"] != "node-beta" {
		t.Fatalf("unexpected ca issue result for node-beta: %+v", issBeta)
	}
	run(t, "S1", 0, "ca", "issue", "srv-tokyo-01", "--ca-dir", caDir, "--home", srvHome)
	run(t, "C1", 0, "ca", "issue", "laptop-alice", "--ca-dir", caDir, "--home", aliceHome)

	// identity show reports trusted bound role and enforces role matching.
	idAlpha := run(t, "S1", 0, "identity", "show", "--home", alphaHome)
	if idAlpha["device"] != "node-alpha" || idAlpha["role"] != "server" {
		t.Fatalf("unexpected identity show for node-alpha: %+v", idAlpha)
	}
	idBeta := run(t, "C1", 0, "identity", "show", "--home", betaHome)
	if idBeta["device"] != "node-beta" || idBeta["role"] != "client" {
		t.Fatalf("unexpected identity show for node-beta: %+v", idBeta)
	}
	run(t, "C1", 4, "identity", "show", "--home", alphaHome)
	run(t, "S1", 4, "identity", "show", "--home", betaHome)

	// key rotate preserves non-prefix server role.
	rot := run(t, "S1", 0, "key", "rotate", "--ca-dir", caDir, "--home", alphaHome)
	if rot["role"] != "server" {
		t.Fatalf("key rotate did not preserve role=server: %+v", rot)
	}
	idAlphaAfter := run(t, "S1", 0, "identity", "show", "--home", alphaHome)
	if idAlphaAfter["role"] != "server" {
		t.Fatalf("role lost after key rotate: %+v", idAlphaAfter)
	}

	// config set accepts production IDs in policy.blocked_devices, and route explain preserves domain names.
	cfgPath := filepath.Join(base, "prod.toml")
	if err := os.WriteFile(cfgPath, []byte("[network]\nlocators = []\nidentity_ref = \"keystore:prod-1\"\nrelay = \"auto\"\nlisten_port = 0\ndirectory_ttl = 60\n\n[features]\nproxy = true\nmesh = false\ntransfer = true\n\n[access]\ncc_requests = true\nsc_management = false\nrsc_management = false\nscreen_view = false\ntraffic_stats = false\n\n[policy]\ndefault = \"direct\"\nblocked_devices = [\"laptop-alice\", \"node-beta\"]\n"), 0600); err != nil {
		t.Fatal(err)
	}
	run(t, "S1", 0, "config", "set", "policy.blocked_devices=laptop-alice,workstation-bob", "--config", cfgPath)

	reDomain := run(t, "C1", 0, "route", "explain", "example.com", "--config", cfgPath)
	if reDomain["action"] != "direct" {
		t.Fatalf("route explain cleared domain example.com or blocked it: %+v", reDomain)
	}
	reProd := run(t, "C1", 0, "route", "explain", "laptop-alice", "--config", cfgPath)
	if reProd["action"] != "block" || reProd["matched_rule"] != "block-laptop-alice" {
		t.Fatalf("route explain failed to block production device laptop-alice: %+v", reProd)
	}
	reLab := run(t, "S1", 0, "route", "explain", "C3", "--config", filepath.Join("..", "..", "configs", "server.toml"))
	if reLab["action"] != "block" || reLab["matched_rule"] != "block-C3" {
		t.Fatalf("route explain lab C3 mismatch: %+v", reLab)
	}
}
