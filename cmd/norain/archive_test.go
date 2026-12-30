package main

import (
	"os"
	"path/filepath"
	"testing"

	"norain.local/norain/internal/instancelock"
)

func catalogCall(t *testing.T, d profile, success bool, args ...string) {
	t.Helper()
	err := run(t.Context(), append([]string{"-dir", string(d), "networks"}, args...))
	if (err == nil) != success {
		t.Fatalf("networks %v success=%t: %v", args, success, err)
	}
}

func TestArchiveAndRestoreSingleNetwork(t *testing.T) {
	root, _, primary := testOwner(t)
	catalogCall(t, root, true, "add", "工作")
	catalogCall(t, root, true, "add", "Other")
	child := profile(root.path("networks/工作"))
	if err := run(t.Context(), []string{"-dir", string(root), "-network", "工作", "network", "create", "-name", "Local"}); err != nil {
		t.Fatal(err)
	}
	before, err := child.keys()
	if err != nil {
		t.Fatal(err)
	}
	catalogCall(t, root, true, "archive", "工作")
	if _, err := root.selectNetwork("工作"); err != nil {
		t.Fatal("preview changed catalog", err)
	}
	lock, err := instancelock.Acquire(string(child))
	if err != nil {
		t.Fatal(err)
	}
	catalogCall(t, root, false, "archive", "工作", "-apply")
	lock.Close()
	catalogCall(t, root, true, "remove", "工作", "-apply")
	if admin, err := child.openControl(true); err == nil {
		admin.close()
		t.Fatal("stale desktop opener recreated an archived directory")
	}
	catalogCall(t, root, true, "archived", "-json")
	if _, err := root.selectNetwork("工作"); err == nil {
		t.Fatal("still in list")
	}
	if _, err := root.selectNetwork("Other"); err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"default", "../工作", filepath.Join("..", "Other"), "工作/."} {
		catalogCall(t, root, false, "archive", name, "-apply")
	}
	if err := run(t.Context(), []string{"-dir", root.path("networks-archive/工作"), "network", "request"}); err == nil {
		t.Error("archive accepted identity mutation")
	}
	catalogCall(t, root, true, "restore", "工作", "-apply")
	after, err := child.keys()
	if err != nil || after.Device.ID() != before.Device.ID() {
		t.Error("identity changed", err)
	}
	if actual, err := root.read(); err != nil || actual.Owner() != primary.Owner() {
		t.Error("default changed", err)
	}
	if _, e := os.Stat(root.path("networks/工作/.norain-archived")); !os.IsNotExist(e) {
		t.Fatal("stale marker")
	}
	if err := run(t.Context(), []string{"-dir", string(root), "-network", "工作", "network", "list"}); err != nil {
		t.Fatal(err)
	}
}

func TestArchiveSharedModePreservesEqualRoles(t *testing.T) {
	root := profile(t.TempDir())
	catalogCall(t, root, true, "add", "Team")
	p := profile(root.path("networks/Team"))
	if err := run(t.Context(), []string{"-dir", string(root), "-network", "Team", "network", "create", "-shared", "-name", "FoundingPeer"}); err != nil {
		t.Fatal(err)
	}
	row := p.describeNetwork("Team")
	if !row.Shared || row.State != "member" || row.OwnerID != row.DeviceID {
		t.Fatalf("incorrect shared role: %+v", row)
	}
	report := checkReport(t, p, true, "-offline")
	if !report.Shared || report.State != "member" {
		t.Fatal("shared founder mistaken for sole owner")
	}
	catalogCall(t, root, true, "archive", "Team", "-apply")
	catalogCall(t, root, true, "restore", "Team", "-apply")
	if after := p.describeNetwork("Team"); after != row {
		t.Fatal("archive changed network mode")
	}
}

func TestArchiveDeleteProtectsUserFilesAndNewAlias(t *testing.T) {
	root := profile(t.TempDir())
	catalogCall(t, root, true, "add", "local")
	p := profile(root.path("networks/local"))
	if err := run(t.Context(), []string{"-dir", string(p), "network", "request", "-name", "Local"}); err != nil {
		t.Fatal(err)
	}
	k, err := p.keys()
	if err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"keep.txt", "dns-lease.json"} {
		if err := os.WriteFile(p.path(name), []byte("mine"), 0600); err != nil {
			t.Fatal(err)
		}
	}
	catalogCall(t, root, false, "archive", "local", "-apply")
	if err := os.Remove(p.path("dns-lease.json")); err != nil {
		t.Fatal(err)
	}
	catalogCall(t, root, true, "archive", "local", "-apply")
	catalogCall(t, root, true, "add", "local")
	catalogCall(t, root, false, "restore", "local", "-apply")
	catalogCall(t, root, true, "delete", "local")
	catalogCall(t, root, false, "delete", "local", "-apply")
	catalogCall(t, root, false, "delete", "local", "-device-id", "none", "-apply")
	catalogCall(t, root, true, "delete", "local", "-device-id", k.Device.ID(), "-apply")
	if _, err := root.selectNetwork("local"); err != nil {
		t.Fatal(err)
	}
	entries, err := root.archivedNetworks()
	if err != nil || len(entries) != 0 {
		t.Fatalf("leftover archive %#v, %v", entries, err)
	}
	matches, err := filepath.Glob(root.path("network-files-*/local/keep.txt"))
	if err != nil || len(matches) != 1 {
		t.Fatalf("missing retained user file %v", err)
	}
	if body, err := os.ReadFile(matches[0]); err != nil || string(body) != "mine" {
		t.Fatal("changed user file", err)
	}
	if _, err := os.Lstat(filepath.Join(filepath.Dir(matches[0]), "device.key")); !os.IsNotExist(err) {
		t.Fatal("retained private identity")
	}
	catalogCall(t, root, true, "archive", "local", "-apply")
	catalogCall(t, root, false, "delete", "local", "-apply")
	catalogCall(t, root, true, "delete", "local", "-apply", "-device-id", "none")
}

func TestArchiveProtectsOnlyOwner(t *testing.T) {
	root := profile(t.TempDir())
	catalogCall(t, root, true, "add", "Office")
	p := profile(root.path("networks/Office"))
	guest := profile(t.TempDir())
	for _, args := range [][]string{{"-dir", string(p), "network", "create", "-name", "Owner"}, {"-dir", string(guest), "network", "request", "-name", "Member"}} {
		if err := run(t.Context(), args); err != nil {
			t.Fatal(err)
		}
	}
	key, err := guest.keys()
	if err != nil {
		t.Fatal(err)
	}
	if err := run(t.Context(), []string{"-dir", string(p), "network", "invite", "-file", guest.path("Member.request"), "-id", key.Device.ID()}); err != nil {
		t.Fatal(err)
	}
	catalogCall(t, root, true, "archive", "Office", "-apply")
	catalogCall(t, root, false, "delete", "Office", "-apply")
	catalogCall(t, root, true, "restore", "Office", "-apply")
	if r, err := p.read(); err != nil || len(r.Members) != 2 {
		t.Error("lost owner", err)
	}
}
