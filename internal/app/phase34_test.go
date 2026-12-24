package app

import (
	"os"
	"path/filepath"
	"testing"
)

func TestPhase34CLICommands(t *testing.T) {
	root := filepath.Join(t.TempDir(), "lab")
	run(t, "S1", 0, "lab", "init", "--home", root, "--yes")

	// security status, trust list, trust revoke
	sec := run(t, "C1", 0, "security", "status", "--home", filepath.Join(root, "C1"))
	if sec["tls_version"] != "TLS1.3" || sec["mtls"] != true || sec["early_data"] != false {
		t.Fatalf("unexpected security status: %+v", sec)
	}
	c2 := run(t, "C2", 0, "identity", "show", "--home", filepath.Join(root, "C2"))
	run(t, "C1", 0, "trust", "revoke", c2["sha256"].(string), "--home", filepath.Join(root, "C1"), "--dry-run")
	rev := run(t, "C1", 0, "trust", "revoke", c2["sha256"].(string), "--home", filepath.Join(root, "C1"))
	if rev["applied"] != true {
		t.Fatalf("revoke failed: %+v", rev)
	}
	tl := run(t, "C1", 0, "trust", "list", "--home", filepath.Join(root, "C1"))
	if len(tl["revoked"].([]any)) != 1 {
		t.Fatalf("expected 1 revoked fingerprint: %+v", tl)
	}

	// route explain & block status
	re := run(t, "S1", 0, "route", "explain", "C3", "--config", filepath.Join("..", "..", "configs", "server.toml"))
	if re["action"] != "block" {
		t.Fatalf("expected C3 blocked by server.toml, got %+v", re)
	}
	bs := run(t, "S1", 0, "block", "status", "--home", filepath.Join(root, "S1"))
	if bs["network_io"] != false {
		t.Fatalf("unexpected block status: %+v", bs)
	}

	// remote check
	rc := run(t, "C1", 0, "remote", "check", "C2", "--home", filepath.Join(root, "C1"))
	if rc["public_fallback"] != false || rc["auto_open_ports"] != false {
		t.Fatalf("unsafe remote check: %+v", rc)
	}

	// speedtest dry-run & latency run
	spDry := run(t, "C1", 0, "speedtest", "S1", "--profile", "quick", "--dry-run")
	if spDry["status"] != "dry_run" {
		t.Fatalf("speedtest dry-run failed: %+v", spDry)
	}
	spLat := run(t, "C1", 0, "speedtest", "S1", "--profile", "latency", "--direction", "upload")
	if spLat["status"] != "completed" {
		t.Fatalf("speedtest latency failed: %+v", spLat)
	}

	// transfer send via CLI (Chinese file + path escape rejection)
	srcFile := filepath.Join(t.TempDir(), "文档.txt")
	_ = os.WriteFile(srcFile, []byte("norain-file-transfer"), 0600)
	destRoot := filepath.Join(t.TempDir(), "recv")
	run(t, "C1", 0, "transfer", "send", srcFile, "目录/文档.txt", "--dest-root", destRoot, "--dry-run")
	tx := run(t, "C1", 0, "transfer", "send", srcFile, "目录/文档.txt", "--dest-root", destRoot)
	if tx["status"] != "completed" {
		t.Fatalf("transfer send failed: %+v", tx)
	}
	run(t, "C1", 3, "transfer", "send", srcFile, "../escape.txt", "--dest-root", destRoot)

	// token status & disabled serve
	ts := run(t, "S1", 0, "token", "status")
	if ts["enabled"] != false || ts["listening"] != false {
		t.Fatalf("unexpected token status: %+v", ts)
	}
	run(t, "S1", 5, "token", "serve")
	run(t, "S1", 0, "token", "serve", "--enable", "--dry-run")

	// protocol capabilities
	pc := run(t, "C1", 0, "protocol", "capabilities", "SOCKS5")
	if pc["status"] != "native-lab" {
		t.Fatalf("unexpected protocol capabilities: %+v", pc)
	}
}
