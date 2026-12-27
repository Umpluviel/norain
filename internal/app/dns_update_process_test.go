package app

import (
	"path/filepath"
	"testing"

	"norain.local/norain/internal/config"
)

func TestDNSUpdatePreservesProcessesAndPreset(t *testing.T) {
	dir := t.TempDir()
	live, candidate := filepath.Join(dir, "live.toml"), filepath.Join(dir, "candidate.toml")
	v := config.Defaults()
	v["policy.processes"] = []string{"browser 12345 browser.exe"}
	v["policy.routes"] = []string{"1 direct old.test 443 app:browser"}
	v["policy.preset"] = "global"
	v["policy.exit"] = "S1"
	if err := config.SaveTOML(live, v); err != nil {
		t.Fatal(err)
	}
	next := config.Defaults()
	for k, x := range v {
		next[k] = x
	}
	next["policy.processes"] = []string{"browser 12346 browser.exe"} // Candidate cannot retarget the live process.
	next["policy.routes"] = []string{"1 direct new.test 443 app:browser"}
	next["policy.preset"] = "split"
	if err := config.SaveTOML(candidate, next); err != nil {
		t.Fatal(err)
	}
	if _, err := dnsCommand(t.Context(), []string{"update", "--config", live, "--candidate", candidate}); err != nil {
		t.Fatal(err)
	}
	loaded, err := config.Load(live)
	if err != nil {
		t.Fatal(err)
	}
	processes, err := loaded.Processes()
	if err != nil || len(processes) != 1 || processes[0].PID != 12345 || loaded["policy.preset"] != "split" {
		t.Fatalf("process or preset changed unexpectedly: %+v %v", processes, err)
	}
	if _, err := dnsCommand(t.Context(), []string{"rollback", "--config", live}); err != nil {
		t.Fatal(err)
	}
	loaded, err = config.Load(live)
	if err != nil || len(loaded.Diff(v)) != 0 {
		t.Fatalf("rollback mismatch: %v %v", loaded.Diff(v), err)
	}
	if _, err := dnsCommand(t.Context(), []string{"lookup", "--config", live, "--name", "example.test"}); err == nil || err.Error() != "DNS_NO_MATCH" {
		t.Fatalf("lookup must not reject app rules or fall back: %v", err)
	}
}
