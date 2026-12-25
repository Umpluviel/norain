package main

import (
	"strings"
	"testing"
)

func TestTaggedSuites(t *testing.T) {
	groups := []group{{"R03", "cmd/setup[norain_setup,norain_fixture]", "TestShared", true}, {"R03", "cmd/setup[norain_settings]", "TestShared", true}}
	const event = "=== RUN   TestShared\n--- PASS: TestShared (0.01s)\nok  \tnorain.local/norain/cmd/setup\t1s\n"
	const installer = "=== installer: go test -tags=norain_setup,norain_fixture ./cmd/setup ===\n" + event
	const settings = "=== windows_settings: go test -tags=norain_settings ./cmd/setup ===\n" + event
	if _, err := check(installer+settings, false, groups); err != nil {
		t.Fatal(err)
	}
	for _, bad := range []string{installer, settings, installer + settings + settings,
		installer + strings.Replace(settings, "norain_settings", "norain_setup,norain_fixture", 1),
		installer + strings.ReplaceAll(settings, "cmd/setup", "cmd/other"),
		installer + strings.Replace(settings, "PASS:", "SKIP:", 1),
		installer + strings.ReplaceAll(settings, "TestShared", "TestRenamed")} {
		if _, err := check(bad, false, groups); err == nil {
			t.Fatalf("invalid suite passed: %q", bad)
		}
	}
}

func TestMandatoryEvents(t *testing.T) {
	groups := []group{{"A", "internal/x", "TestA/sub", false}}
	const valid = "=== RUN   TestA/sub\n    --- PASS: TestA/sub (0.00s)\nok  \tnorain.local/norain/internal/x\t1.0s\n"
	for _, guest := range []bool{false, true} {
		log := valid
		if guest {
			log = strings.Replace(log, "ok  \tnorain.local/norain/", "NORAIN_VM_SUITE_OK ", 1)
		}
		if _, err := check(log, guest, groups); err != nil {
			t.Fatal(err)
		}
		for _, bad := range []string{"", log + log, strings.ReplaceAll(log, "sub", "sub2"), strings.Replace(log, "PASS:", "SKIP:", 1), strings.Replace(log, "RUN", "PAUSE", 1), strings.Replace(log, "internal/x", "internal/y", 1), strings.Replace(log, "=== RUN", "--- SKIP: TestA/sub/child\n=== RUN", 1)} {
			if _, err := check(bad, guest, groups); err == nil {
				t.Fatalf("accepted incomplete events: %q", bad)
			}
		}
	}
}
