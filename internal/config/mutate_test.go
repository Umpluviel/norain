package config

import (
	"path/filepath"
	"testing"
)

func TestSetUnsetAllFieldsAndSave(t *testing.T) {
	v := Defaults()

	// Single-application fields conflict with policy.processes. Exercise the
	// single-application profile here and the multi-application profile below.
	allUpdates := map[string]string{
		"network.locators":       "s1.example.org,s2.example.org",
		"network.identity_ref":   "keystore:device-prod",
		"network.relay":          "always",
		"network.listen_port":    "39101",
		"network.directory_ttl":  "120",
		"features.proxy":         "true",
		"features.mesh":          "true",
		"features.transfer":      "true",
		"access.cc_requests":     "false",
		"access.sc_management":   "true",
		"access.rsc_management":  "true",
		"access.screen_view":     "true",
		"access.traffic_stats":   "true",
		"policy.default":         "proxy",
		"policy.blocked_devices": "C3,C2",
		"policy.dns":             ". tcp://127.0.0.1:5353",
		"policy.datasets":        "geoip:lab 127.0.0.0/8,geosite:lab sample.test",
		"policy.preset":          "global",
		"policy.exit":            "S1",
		"policy.application_pid": "12345",
		"policy.application":     "testing",
		"policy.routes":          "10 proxy:S1 sample.test 443,10 proxy:S1 127.0.0.1/32 443",
	}
	updated, changed, err := SetMany(v, allUpdates)
	if err != nil {
		t.Fatalf("SetMany failed: %v", err)
	}
	if len(allUpdates) != len(Schema)-1 || len(changed) != len(allUpdates) {
		t.Fatalf("expected %d compatible fields changed, got %d: %v", len(Schema)-1, len(changed), changed)
	}

	// Save & reload round-trip
	cfgPath := filepath.Join(t.TempDir(), "norain.toml")
	if err := SaveTOML(cfgPath, updated); err != nil {
		t.Fatalf("SaveTOML failed: %v", err)
	}
	reloaded, err := Load(cfgPath)
	if err != nil {
		t.Fatalf("Load failed: %v", err)
	}
	if len(reloaded.Diff(updated)) != 0 {
		t.Fatalf("reload diff: %v", reloaded.Diff(updated))
	}

	// Sensitive field redaction on Get
	f, val, err := Get(reloaded, "network.identity_ref")
	if err != nil || !f.Sensitive || val != "[redacted]" {
		t.Fatalf("expected redacted sensitive field, got f=%+v val=%v err=%v", f, val, err)
	}

	// Conflict check enforced: unsetting sc_management while rsc_management=true MUST fail
	if _, _, err := Unset(reloaded, "access.sc_management"); err == nil {
		t.Fatal("expected conflict error when unsetting sc_management with rsc_management=true")
	}

	// Unsetting both together succeeds
	afterUnset, _, err := Unset(reloaded, "access.rsc_management", "access.sc_management")
	if err != nil || afterUnset["access.rsc_management"] != false || afterUnset["access.sc_management"] != false {
		t.Fatalf("unset failed: %v", err)
	}
	multi, _, err := SetMany(updated, map[string]string{"policy.application": "", "policy.application_pid": "0", "policy.processes": "browser 12345 browser.exe"})
	if err != nil {
		t.Fatal(err)
	}
	if err := SaveTOML(cfgPath, multi); err != nil {
		t.Fatal(err)
	}
	loaded, err := Load(cfgPath)
	if err != nil || len(loaded.Diff(multi)) != 0 {
		t.Fatalf("multi-app reload: %v", err)
	}
	reset, fields, err := Unset(loaded, "policy.processes")
	if err != nil || len(fields) != 1 || len(reset["policy.processes"].([]string)) != 0 {
		t.Fatalf("multi-app unset: %v %v", fields, err)
	}
}
