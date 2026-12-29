package main

import (
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
)

func TestNetworkLoginGuardBeforeRegistryAccess(t *testing.T) {
	d := profile(t.TempDir())
	if err := d.networks(t.Context(), []string{"add", "隔离"}); err != nil {
		t.Fatal(err)
	}
	child, err := d.selectNetwork("隔离")
	if err != nil {
		t.Fatal(err)
	}
	// The sentinel contains a NUL: even if the guard regresses it cannot
	// denote a real registry key. Both paths must fail before opening it.
	for _, candidate := range []profile{child, profile(filepath.Join(string(d), "NETWORKS", "隔离"))} {
		for _, op := range []string{"on", "off"} {
			if _, err := candidate.startupSetting(op, "unused", "invalid\x00key"); err == nil || !strings.Contains(err.Error(), "子网络") {
				t.Fatal("login settings guard failed", candidate, op, err)
			}
		}
	}
}

func TestNetworkSnapshotRejectsJunctionIntoCatalog(t *testing.T) {
	root := profile(t.TempDir())
	if err := root.networks(t.Context(), []string{"add", "Office"}); err != nil {
		t.Fatal(err)
	}
	child, err := root.selectNetwork("Office")
	if err != nil {
		t.Fatal(err)
	}
	if err = child.manage("create", []string{"-name", "Device"}); err != nil {
		t.Fatal(err)
	}
	alias := filepath.Join(t.TempDir(), "Redirect")
	shell := filepath.Join(os.Getenv("SystemRoot"), "System32", "WindowsPowerShell", "v1.0", "powershell.exe")
	cmd := exec.CommandContext(t.Context(), shell, "-NoLogo", "-NonInteractive", "-NoProfile", "-Command",
		`$ErrorActionPreference='Stop'; $null=New-Item -ItemType Junction -Path $env:SNAPSHOT_ALIAS -Target $env:SNAPSHOT_CATALOG`)
	cmd.SysProcAttr = &syscall.SysProcAttr{HideWindow: true}
	cmd.Env = append(os.Environ(), "SNAPSHOT_ALIAS="+alias, "SNAPSHOT_CATALOG="+root.path("networks"))
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("create temporary junction: %s: %v", out, err)
	}
	defer os.Remove(alias)
	for _, from := range []profile{child, root} {
		err := from.upgrade([]string{"snapshot", "-offline", "-out", filepath.Join(alias, "Copy")}, io.Discard)
		if err == nil || !strings.Contains(err.Error(), "不能把快照保存为子网络") {
			t.Fatalf("expected to reject junction before copying %q: %v", from, err)
		}
		if _, err := os.Lstat(root.path("networks/Copy")); !os.IsNotExist(err) {
			t.Fatal("snapshot appeared in the network catalog", err)
		}
	}
}
