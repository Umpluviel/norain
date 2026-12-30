package main

import (
	"errors"
	"os"
	"slices"
	"testing"

	"norain.local/norain/internal/instancelock"
)

func TestUninstallKeepsCatalogAndProfilesStable(t *testing.T) {
	root := profile(t.TempDir())
	if err := root.networks(t.Context(), []string{"add", "Office"}); err != nil {
		t.Fatal(err)
	}
	child, err := root.selectNetwork("Office")
	if err != nil {
		t.Fatal(err)
	}
	interrupted := errors.New("stop before removing program files")
	err = root.withUninstallProfiles(true, func(active []profile, files []string) error {
		if len(active) != 2 || len(files) != 0 {
			t.Fatalf("unexpected uninstall plan %v %v", active, files)
		}
		if err := root.networks(t.Context(), []string{"add", "AddedDuringPurge"}); err == nil {
			t.Error("concurrent networks add escaped the purge plan")
		}
		for _, p := range []profile{root, child} {
			if busy, err := instancelock.Busy(string(p)); err != nil || !busy {
				t.Errorf("unprotected profile %s: busy=%v err=%v", p, busy, err)
			}
			if err := run(t.Context(), []string{"-dir", string(p), "network", "create", "-name", "NewDevice"}); err == nil {
				t.Errorf("concurrent network create escaped the purge plan in %s", p)
			}
		}
		return interrupted
	})
	if !errors.Is(err, interrupted) {
		t.Fatal(err)
	}
	for _, p := range []profile{root, child} {
		if busy, err := instancelock.Busy(string(p)); err != nil || busy {
			t.Fatalf("leaked core lock %s: busy=%v err=%v", p, busy, err)
		}
		for _, name := range []string{"write.lock", "device.key"} {
			if _, err := os.Lstat(p.path(name)); !os.IsNotExist(err) {
				t.Errorf("unexpected %s in %s: %v", name, p, err)
			}
		}
	}
}

func TestUninstallArchiveIsPurgeOnly(t *testing.T) {
	d := profile(t.TempDir())
	if err := d.networks(t.Context(), []string{"add", "Work"}); err != nil {
		t.Fatal(err)
	}
	if err := run(t.Context(), []string{"-dir", string(d), "-network", "Work", "network", "create", "-name", "Owner"}); err != nil {
		t.Fatal(err)
	}
	if err := d.networks(t.Context(), []string{"archive", "Work", "-apply"}); err != nil {
		t.Fatal(err)
	}
	a := profile(d.path("networks-archive/Work"))
	for _, name := range []string{"notes.txt", "acme.key", "app-proxy.key"} {
		if err := os.WriteFile(a.path(name), []byte("test"), 0600); err != nil {
			t.Fatal(err)
		}
	}
	for _, purge := range []bool{false, true} {
		err := d.withUninstallProfiles(purge, func(active []profile, files []string) error {
			if !slices.Equal(active, []profile{d}) {
				t.Fatalf("archived network included in network recovery %v", active)
			}
			if !purge {
				if len(files) > 0 {
					t.Fatalf("keep settings removes %v", files)
				}
				return nil
			}
			if busy, err := instancelock.Busy(string(a)); err != nil || !busy {
				t.Fatalf("archive not locked %v %v", busy, err)
			}
			for _, name := range []string{"device.key", "network.nri", "membership.guard", "app-proxy.key", "acme.key", ".norain-archived"} {
				if !slices.Contains(files, a.path(name)) {
					t.Errorf("purge missing %s", name)
				}
			}
			for _, name := range []string{"core.lock", "write.lock", "notes.txt"} {
				if slices.Contains(files, a.path(name)) {
					t.Errorf("purge should not include %s", name)
				}
			}
			return nil
		})
		if err != nil {
			t.Fatal(err)
		}
	}
	for _, name := range []string{"write.lock", "dns-lease.json", "manual-proxy-lease.json", "routes-recovery.json"} {
		if err := os.WriteFile(a.path(name), []byte("other"), 0600); err != nil {
			t.Fatal(err)
		}
		if err := d.withUninstallProfiles(true, func(_ []profile, _ []string) error { t.Fatal("uninstall reached mutation despite " + name); return nil }); err == nil {
			t.Fatal("expected error for " + name)
		}
		if data, err := os.ReadFile(a.path(name)); err != nil || string(data) != "other" {
			t.Fatalf("altered %s: %v", name, err)
		}
		if err := os.Remove(a.path(name)); err != nil {
			t.Fatal(err)
		}
		if _, err := os.Lstat(d.path("write.lock")); !os.IsNotExist(err) {
			t.Fatal("leaked root lock")
		}
		if busy, err := instancelock.Busy(string(a)); err != nil || busy {
			t.Fatalf("leaked archive lock %v %v", busy, err)
		}
	}
}
