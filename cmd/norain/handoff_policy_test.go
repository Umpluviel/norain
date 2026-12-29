package main

import (
	"bytes"
	"encoding/json"
	"io"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"

	"norain.local/norain/internal/app"
	"norain.local/norain/internal/identity"
)

func TestPrivatePolicyMigrationBoundToRoster(t *testing.T) {
	d, k, r := testOwner(t)
	report := upgradeReport{DeviceID: k.Device.ID(), OwnerID: r.Owner(), IP: r.Members[0].IP.String(), RosterVersion: r.Version, System: true,
		liveState: &app.Snapshot{TunName: "demo", Rules: "never emit", Labels: []string{"not-for-backup"}}}
	report.endpoint = endpoint{Token: "do-not-print"}
	q := app.Request{Action: "use", Peer: "auto", Interface: "lan", Mode: "custom", Rules: "MATCH,REJECT", Capture: []string{"198.51.100.0/24"}}
	p := newPolicy(report, r, q)
	path := filepath.Join(t.TempDir(), "proxy-policy.json")
	sum, err := p.write(path)
	if err != nil {
		t.Fatal(err)
	}
	if _, err = p.write(path); err == nil {
		t.Fatal("clobbered earlier migration")
	}
	report.PolicySHA256 = sum
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if bytes.Contains(data, []byte("do-not-print")) || bytes.Contains(data, []byte("not-for-backup")) {
		t.Fatal("copied private API state")
	}
	out, err := json.Marshal(report)
	if err != nil || bytes.Contains(out, []byte("REJECT")) || bytes.Contains(out, []byte("never emit")) || bytes.Contains(out, []byte("do-not-print")) {
		t.Fatal("report included private state")
	}
	m := policyMigration{restore: path, digest: sum}
	stored, err := m.read()
	if err != nil || !reflect.DeepEqual(p, *stored) || !reflect.DeepEqual(q, stored.request()) {
		t.Fatal("migration mismatch", err)
	}
	if !m.valid(1) || m.valid(0) {
		t.Fatal("missing PID accepted")
	}
	if err = d.upgrade([]string{"health", "-save-policy", path, "-restore-policy", path, "-policy-sha256", sum, "-pid", "1"}, io.Discard); err == nil {
		t.Fatal("mixed directions")
	}
	if err = os.WriteFile(path, append(data, ' '), 0600); err != nil {
		t.Fatal(err)
	}
	if _, err = m.read(); err == nil {
		t.Fatal("accepted file changed after install")
	}
	guest, err := identity.Generate("Guest", "")
	if err != nil {
		t.Fatal(err)
	}
	changed, err := r.Invite(k, guest.Request())
	if err != nil {
		t.Fatal(err)
	}
	if err = d.save(changed); err != nil {
		t.Fatal(err)
	}
	report.RosterVersion = changed.Version
	if ready, err := d.restorePolicy(t.Context(), report, p); err == nil || ready || !strings.Contains(err.Error(), "成员资格") {
		t.Fatal("applied policy to a changed roster", err)
	}
}

func TestNoMigrationForInactiveProxy(t *testing.T) {
	d, _, _ := testOwner(t)
	path := filepath.Join(t.TempDir(), "proxy-policy.json")
	report := upgradeReport{System: true}
	if err := d.savePolicy(&report, path); err != nil || report.PolicySHA256 != "" {
		t.Fatal(err)
	}
	if _, err := os.Lstat(path); !os.IsNotExist(err) {
		t.Fatal("wrote an unnecessary policy")
	}
	if err := os.WriteFile(d.path("proxy-settings.json"), []byte(`{"Enabled":true}`), 0600); err != nil {
		t.Fatal(err)
	}
	if err := d.savePolicy(&report, path); err == nil {
		t.Fatal("would reactivate a disabled legacy service")
	}
}
