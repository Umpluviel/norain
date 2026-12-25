package app

import (
	"os"
	"path/filepath"
	"testing"
)

func TestTCPExitStartupPreview(t *testing.T) {
	home := t.TempDir()
	path := filepath.Join(home, "exit.json")
	if err := os.WriteFile(path, []byte(`{"allow":{"C1":["127.0.0.1:8080"]},"max_sessions":8,"idle_seconds":60}`), 0600); err != nil {
		t.Fatal(err)
	}
	args := []string{"start", "--home", home, "--tcp-exit", path, "--dry-run"}
	result, err := Execute("S1", args)
	if err != nil || result["tcp_exit_enabled"] != true || result["network_io"] != false || result["applied"] != false {
		t.Fatalf("preview: %v %v", result, err)
	}
	if _, err := Execute("C1", args); err == nil || err.Error() != "POLICY_DENIED" {
		t.Fatalf("unexpected client result: %v", err)
	}
	if _, err := Execute("S1", []string{"status", "--tcp-exit", path, "--dry-run"}); err == nil {
		t.Fatal("accepted startup flag on status")
	}
	if result["relay_enabled"] != true {
		t.Fatalf("default relay: %v", result)
	}
	disabled, err := Execute("S1", append(args, "--no-relay"))
	if err != nil || disabled["relay_enabled"] != false || disabled["tcp_exit_enabled"] != true {
		t.Fatalf("relay opt-out: %v, %v", disabled, err)
	}
	if _, err := Execute("C1", []string{"start", "--no-relay", "--dry-run"}); err == nil {
		t.Fatal("accepted server flag on client")
	}
	if _, err := Execute("S1", []string{"stop", "--no-relay", "--dry-run"}); err == nil {
		t.Fatal("accepted no-relay on stop")
	}
	if err := os.WriteFile(path, []byte(`{"allow":{}}`), 0600); err != nil {
		t.Fatal(err)
	}
	if _, err := Execute("S1", args); err == nil {
		t.Fatal("accepted empty allow list")
	}
	if entries, err := os.ReadDir(home); err != nil || len(entries) != 1 {
		t.Fatalf("unexpected preview writes: %v, %v", entries, err)
	}
}
