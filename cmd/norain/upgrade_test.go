package main

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"

	"norain.local/norain/internal/identity"
	"norain.local/norain/internal/instancelock"
)

func testOwner(t *testing.T) (profile, identity.Keys, identity.Roster) {
	t.Helper()
	d := profile(t.TempDir())
	k, err := identity.Generate("Example", "")
	if err != nil {
		t.Fatal(err)
	}
	r, err := identity.Create(k)
	if err != nil {
		t.Fatal(err)
	}
	if err := identity.Write(d.path("device.key"), k); err != nil {
		t.Fatal(err)
	}
	// Reproduce a pre-checkpoint installation.
	if err := identity.Write(d.path("network.nri"), r); err != nil {
		t.Fatal(err)
	}
	return d, k, r
}

func profileFiles(t *testing.T, d profile) map[string]string {
	t.Helper()
	entries, err := os.ReadDir(string(d))
	if err != nil {
		t.Fatal(err)
	}
	files := map[string]string{}
	for _, entry := range entries {
		data, err := os.ReadFile(d.path(entry.Name()))
		if err != nil {
			t.Fatal(err)
		}
		files[entry.Name()] = string(data)
	}
	return files
}

func checkReport(t *testing.T, d profile, ok bool, flags ...string) upgradeReport {
	t.Helper()
	var out bytes.Buffer
	err := d.upgrade(append([]string{"check", "-json"}, flags...), &out)
	if (err == nil) != ok {
		t.Fatalf("expected success=%t: %v %s", ok, err, out.String())
	}
	var report upgradeReport
	if json.Unmarshal(out.Bytes(), &report) != nil || report.Program != version || (report.Error == "") != ok {
		t.Fatalf("bad report: %s", out.String())
	}
	for _, secret := range []string{"WirePrivate", "Seed", "do-not-print", "Password", "Token"} {
		if strings.Contains(out.String(), secret) {
			t.Fatal("private field in output")
		}
	}
	return report
}

func TestUpgradeCheckReadOnly(t *testing.T) {
	d, k, r := testOwner(t)
	before := profileFiles(t, d)
	got := checkReport(t, d, true, "-offline")
	if got.DeviceID != k.Device.ID() || got.OwnerID != got.DeviceID || got.IP != "10.66.0.1" || got.RosterVersion != r.Version || !got.OfflineCheck || got.State != "owner" {
		t.Fatal(got)
	}
	if !reflect.DeepEqual(before, profileFiles(t, d)) {
		t.Fatal("preflight changed original profile")
	}
	lock, err := instancelock.Acquire(string(d))
	if err != nil {
		t.Fatal(err)
	}
	checkReport(t, d, false, "-offline")
	checkReport(t, d, true) // installer rechecks under its own lock
	lock.Close()
	if err := os.WriteFile(d.path("write.lock"), nil, 0600); err != nil {
		t.Fatal(err)
	}
	checkReport(t, d, false, "-offline")
	checkReport(t, d, true)
}

func TestUpgradeEmptyAndPending(t *testing.T) {
	d := profile(filepath.Join(t.TempDir(), "missing"))
	checkReport(t, d, false)
	if checkReport(t, d, true, "-allow-empty", "-offline").State != "empty" {
		t.Fatal("missing profile")
	}
	if _, err := os.Stat(string(d)); !os.IsNotExist(err) {
		t.Fatal("created a directory")
	}
	if err := run(t.Context(), []string{"-dir", string(d), "network", "request", "-name", "Test"}); err != nil {
		t.Fatal(err)
	}
	if checkReport(t, d, true, "-offline").State != "pending" {
		t.Fatal("lost pending identity")
	}
}

func TestUpgradeRejectsDamagedState(t *testing.T) {
	for _, name := range []string{"device.key", "network.nri", membershipFile, "desktop-reconnect", "proxy-settings.json", "control.key", "provider.key", "app-proxy.key", "acme.key", "transfers.json", "enhanced-rules.txt", "tun-name.txt"} {
		t.Run(name, func(t *testing.T) {
			d, _, _ := testOwner(t)
			if err := os.WriteFile(d.path(name), []byte("do-not-print!"), 0600); err != nil {
				t.Fatal(err)
			}
			before := profileFiles(t, d)
			checkReport(t, d, false, "-offline", "-allow-empty")
			if !reflect.DeepEqual(before, profileFiles(t, d)) {
				t.Fatal("damaged state overwritten")
			}
		})
	}
}

func TestNoReplacementIdentity(t *testing.T) {
	d, _, _ := testOwner(t)
	if err := os.Remove(d.path("device.key")); err != nil {
		t.Fatal(err)
	}
	before := profileFiles(t, d)
	for _, op := range []string{"create", "request"} {
		err := run(t.Context(), []string{"-dir", string(d), "network", op, "-name", "Other"})
		if err == nil {
			t.Fatal("accepted replacement identity")
		}
	}
	checkReport(t, d, false, "-allow-empty")
	if !reflect.DeepEqual(before, profileFiles(t, d)) {
		t.Fatal("lost original state")
	}
}

func TestMembershipCheckpoint(t *testing.T) {
	d, k, first := testOwner(t)
	if err := d.pinMembership(first); err != nil {
		t.Fatal(err)
	}
	peer, err := identity.Generate("B", "")
	if err != nil {
		t.Fatal(err)
	}
	second, err := first.Invite(k, peer.Request())
	if err != nil {
		t.Fatal(err)
	}
	// Legacy core advances the roster without touching membership.guard.
	if err := identity.Write(d.path("network.nri"), second); err != nil {
		t.Fatal(err)
	}
	checkReport(t, d, true)
	if err := d.pinMembership(second); err != nil {
		t.Fatal(err)
	}
	other, err := identity.Generate("C", "")
	if err != nil {
		t.Fatal(err)
	}
	fork, err := first.Invite(k, other.Request())
	if err != nil {
		t.Fatal(err)
	}
	if err := identity.Write(d.path("network.nri"), fork); err != nil {
		t.Fatal(err)
	}
	checkReport(t, d, false)
	if err := identity.Write(d.path("network.nri"), second); err != nil {
		t.Fatal(err)
	}
	third, err := second.Remove(k, "B")
	if err != nil {
		t.Fatal(err)
	}
	if err := d.save(third); err != nil {
		t.Fatal(err)
	}
	if err := identity.Write(d.path("network.nri"), second); err != nil {
		t.Fatal(err)
	}
	checkReport(t, d, false)
	if _, err := d.read(); err == nil {
		t.Fatal("revoked member restored by rollback")
	}
	if err := os.Remove(d.path("network.nri")); err != nil {
		t.Fatal(err)
	}
	if err := d.save(first); err == nil {
		t.Fatal("reinitialized lost roster")
	}
	if err := identity.Write(d.path("network.nri"), third); err != nil {
		t.Fatal(err)
	}
	checkReport(t, d, true)
	if err := identity.Write(d.path("device.key"), other); err != nil {
		t.Fatal(err)
	}
	if _, err := d.read(); err == nil {
		t.Fatal("unexpected device swap")
	}
}

func TestInstalledProfileRejectsBadMarker(t *testing.T) {
	dir := t.TempDir()
	pointer := filepath.Join(dir, "norain.profile")
	if d, err := installedProfile(dir); err != nil || d != ".norain" {
		t.Fatal(d, err)
	}
	for _, bad := range []string{"", "relative", dir + "\n" + dir, dir + "\x00"} {
		if err := os.WriteFile(pointer, []byte(bad), 0600); err != nil {
			t.Fatal(err)
		}
		if _, err := installedProfile(dir); err == nil {
			t.Fatal("silently fell back to a different profile")
		}
	}
	if err := os.WriteFile(pointer, []byte("\uFEFF"+dir+"\r\n"), 0600); err != nil {
		t.Fatal(err)
	}
	if d, err := installedProfile(dir); err != nil || string(d) != dir {
		t.Fatal(d, err)
	}
}
