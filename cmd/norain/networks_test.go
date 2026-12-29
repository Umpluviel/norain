package main

import (
	"bytes"
	"encoding/json"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"norain.local/norain/internal/identity"
)

func TestNetworkSelectionIsExplicit(t *testing.T) {
	d := profile(t.TempDir())
	for _, name := range []string{"", "default"} {
		if got, err := d.selectNetwork(name); got != d || err != nil {
			t.Fatal(got, err)
		}
	}
	if _, err := d.selectNetwork("unknown"); err == nil {
		t.Fatal("unknown network fell back to default")
	}
	if entries, err := os.ReadDir(string(d)); err != nil || len(entries) != 0 {
		t.Fatal("read modified root", err)
	}
	runCLI := func(ok bool, args ...string) {
		t.Helper()
		err := run(t.Context(), append([]string{"-dir", string(d)}, args...))
		if (err == nil) != ok {
			t.Fatalf("%v expected success %t, got %v", args, ok, err)
		}
	}
	runCLI(true, "networks", "add", "学校")
	runCLI(true, "networks", "add", "Office")
	runCLI(false, "networks", "add", "OFFICE")
	runCLI(false, "-network", "office", "network", "create", "-name", "Invalid")
	runCLI(false, "-network", "Office", "networks", "add", "Nested")
	runCLI(false, "-network", "Office", "networks", "start")
	child, err := d.selectNetwork("Office")
	if err != nil {
		t.Fatal(err)
	}
	if err = child.networks(t.Context(), []string{"add", "Nested"}); err == nil {
		t.Fatal("nested -dir allowed")
	}
	if _, err = os.Stat(child.path("networks")); !os.IsNotExist(err) {
		t.Fatal("created nested directory")
	}
	runCLI(true, "-network", "学校", "network", "create", "-name", "Device")
	runCLI(true, "-network", "Office", "network", "create", "-name", "Device")
	rows, err := d.networkRows()
	if err != nil || len(rows) != 3 {
		t.Fatal(rows, err)
	}
	if rows[0].State != "empty" || rows[0].Name != "default" || rows[1].Name != "Office" || rows[2].Name != "学校" || rows[1].IP != "10.66.0.1" || rows[2].IP != rows[1].IP || rows[2].OwnerID == rows[1].OwnerID || rows[2].DeviceID == rows[1].DeviceID {
		t.Fatalf("%+v", rows)
	}
	if _, err := os.Stat(filepath.Join(string(d), "device.key")); !os.IsNotExist(err) {
		t.Fatal("primary identity modified")
	}
	data, err := json.Marshal(rows)
	if err != nil || strings.Contains(string(data), "Seed") || strings.Contains(string(data), "Token") {
		t.Fatal("unexpected catalog output")
	}
	for _, args := range [][]string{{"stop", "Office"}, {"start", "-tun"}, {"start", "-family", "0"}, {"start", "-dir", ".."}, {"start", "A"}} {
		runCLI(false, append([]string{"networks"}, args...)...)
	}
	backup := profile(filepath.Join(t.TempDir(), "snapshot"))
	if err := d.upgrade([]string{"snapshot", "-offline", "-out", string(backup)}, io.Discard); err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"Office", "学校"} {
		original, err := d.selectNetwork(name)
		if err != nil {
			t.Fatal(err)
		}
		saved, err := backup.selectNetwork(name)
		if err != nil {
			t.Fatal(err)
		}
		for _, file := range []string{"device.key", "network.nri", membershipFile} {
			before, err := os.ReadFile(original.path(file))
			if err != nil {
				t.Fatal(err)
			}
			after, err := os.ReadFile(saved.path(file))
			if err != nil || !bytes.Equal(before, after) {
				t.Fatalf("snapshot mixed networks with the same IP: %s/%s: %v", name, file, err)
			}
		}
	}
}

func TestBatchPreservesUnknownMarker(t *testing.T) {
	d := profile(t.TempDir())
	if err := d.networks(t.Context(), []string{"add", "Lab"}); err != nil {
		t.Fatal(err)
	}
	child, err := d.selectNetwork("Lab")
	if err != nil {
		t.Fatal(err)
	}
	if err := child.manage("create", []string{"-name", "Test"}); err != nil {
		t.Fatal(err)
	}
	if err := d.locked(func() error {
		if err := child.background([]string{"-loopback"}); err == nil || !strings.Contains(err.Error(), "主网络") {
			t.Fatal("ignored parent lock", err)
		}
		if _, err := os.Stat(child.path("node-errors.log")); !os.IsNotExist(err) {
			t.Fatal("created log during upgrade")
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	path := child.path(batchFile)
	const original = `{"Unknown":"user file"}`
	if err := os.WriteFile(path, []byte(original), 0600); err != nil {
		t.Fatal(err)
	}
	if err := d.networks(t.Context(), []string{"start", "-loopback"}); err == nil || !strings.Contains(err.Error(), batchFile) {
		t.Fatal("unknown marker accepted", err)
	}
	if raw, err := os.ReadFile(path); err != nil || string(raw) != original {
		t.Fatal("user file overwritten", err)
	}
	if _, err := os.Stat(child.path("node-errors.log")); !os.IsNotExist(err) {
		t.Fatal("started before marker validation")
	}
}

func TestBatchReceiptRequiresOriginalListener(t *testing.T) {
	d, k, r := testOwner(t)
	a, err := d.local()
	if err != nil {
		t.Fatal(err)
	}
	defer a.close()
	row := d.describeNetwork("Lab")
	if row.State != "owner" || row.OwnerID != r.Owner() || row.DeviceID != k.Device.ID() || !row.Online || row.Managed {
		t.Fatalf("unexpected state %+v", row)
	}
	if err := identity.Write(d.path(batchFile), receipt(row, a.endpoint)); err != nil {
		t.Fatal(err)
	}
	if !d.describeNetwork("Lab").Managed {
		t.Fatal("missing management receipt")
	}
	raw, err := os.ReadFile(d.path(batchFile))
	if err != nil || strings.Contains(string(raw), a.Token) {
		t.Fatal("endpoint secret leaked")
	}
	ep := a.endpoint
	ep.Token += "changed"
	if d.batchOwns(row, ep) {
		t.Fatal("process token changed")
	}
	ep = a.endpoint
	ep.PID++
	if d.batchOwns(row, ep) {
		t.Fatal("process PID changed")
	}
	row.Name = "Other"
	if d.batchOwns(row, a.endpoint) {
		t.Fatal("profile alias changed")
	}
	if d.describeNetwork("default").Managed {
		t.Fatal("claimed primary network")
	}
}

func TestBatchStopKeepsOriginalEndpoint(t *testing.T) {
	d := profile(t.TempDir())
	a, err := d.local()
	if err != nil {
		t.Fatal(err)
	}
	defer a.close()
	other, err := profile(t.TempDir()).local()
	if err != nil {
		t.Fatal(err)
	}
	defer other.close()
	// Both loopback listeners belong to the same test process. Replacing
	// control.key after receipt verification must not shut down either one.
	if err := identity.Write(d.path("control.key"), other.endpoint); err != nil {
		t.Fatal(err)
	}
	if err := d.stopEndpoint(a.endpoint, a.PID); err == nil {
		t.Fatal("accepted replacement with matching PID")
	}
	select {
	case <-a.stop:
		t.Fatal("original endpoint shut down after replacement")
	case <-other.stop:
		t.Fatal("unrelated endpoint shut down")
	default:
	}
}
