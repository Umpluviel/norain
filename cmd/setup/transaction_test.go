//go:build norain_setup && (windows || linux)

package main

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func newTestTransaction(t *testing.T) (string, *transaction) {
	t.Helper()
	dir := t.TempDir()
	stage, err := os.MkdirTemp(dir, ".norain-stage-")
	if err != nil {
		t.Fatal(err)
	}
	return dir, &transaction{stage: stage}
}

func writeTransactionFile(t *testing.T, path, data string) {
	t.Helper()
	if err := os.WriteFile(path, []byte(data), 0600); err != nil {
		t.Fatal(err)
	}
}

func checkTransactionFile(t *testing.T, path, want string) {
	t.Helper()
	got, err := os.ReadFile(path)
	if err != nil || string(got) != want {
		t.Errorf("read %s = %q, %v; want %q", path, got, err, want)
	}
}

func checkTransactionAbsent(t *testing.T, path string) {
	t.Helper()
	if _, err := os.Lstat(path); !os.IsNotExist(err) {
		t.Errorf("expected %s to be absent, got %v", path, err)
	}
}

func TestTransactionPreservesReplacedLicenseDirectory(t *testing.T) {
	for _, tc := range []struct {
		name      string
		replaceAt int
		uninstall bool
	}{
		// The directory is empty before publishing the first file and again
		// after withdrawing all the files just before the manifest commit.
		{"rollback", 30, false},
		{"uninstall", 95, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			in := isolatedInstaller()
			dir := t.TempDir()
			licenseDir := filepath.Join(dir, "norain-licenses")
			want := options{selected: components}
			before := setupState(t, in, dir)
			if tc.uninstall {
				if err := in.apply(before, want, ignoreProgress); err != nil {
					t.Fatal(err)
				}
				before = setupState(t, in, dir)
				want = options{}
			}
			replaced := false
			err := in.apply(before, want, func(percent int, _ string) {
				if percent != tc.replaceAt || replaced {
					return
				}
				if err := os.Remove(licenseDir); err != nil {
					t.Fatal(err)
				}
				writeTransactionFile(t, licenseDir, "external")
				replaced = true
			})
			if !replaced {
				t.Fatalf("did not reach replacement step: %v", err)
			}
			checkTransactionFile(t, licenseDir, "external")
			if tc.uninstall && err != nil {
				t.Fatalf("uninstall failed: %v", err)
			}
			if !tc.uninstall && err == nil {
				t.Fatal("expected install to fail with a blocked license path")
			}
			checkTransactionAbsent(t, filepath.Join(dir, manifestName))
			checkTransactionAbsent(t, filepath.Join(dir, ".norain-setup.lock"))
			for _, name := range components {
				checkTransactionAbsent(t, filepath.Join(dir, name))
			}
		})
	}
}

func TestTransactionMultiFile(t *testing.T) {
	for _, tc := range []struct {
		name string
		fail bool
	}{
		{"commit", false},
		{"rollbackOnOccupiedPath", true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dir, tx := newTestTransaction(t)
			added := filepath.Join(dir, "added")
			removed := filepath.Join(dir, "removed")
			manifest := filepath.Join(dir, manifestName)
			occupied := filepath.Join(dir, "occupied")
			writeTransactionFile(t, removed, "previous")
			writeTransactionFile(t, manifest, "old")
			writeTransactionFile(t, occupied, "external")

			if err := tx.swap(added, nil, []byte("installed"), 0600); err != nil {
				t.Fatal(err)
			}
			if err := tx.swap(removed, []byte("previous"), nil, 0600); err != nil {
				t.Fatal(err)
			}
			if err := tx.swap(manifest, []byte("old"), []byte("new"), 0600); err != nil {
				t.Fatal(err)
			}
			checkTransactionFile(t, added, "installed")
			checkTransactionAbsent(t, removed)
			checkTransactionFile(t, manifest, "new")

			var result error
			if tc.fail {
				result = tx.swap(occupied, nil, []byte("unexpected"), 0600)
				if result == nil {
					t.Fatal("swap accepted an occupied path")
				}
			}
			cause := result
			tx.finish(&result)
			if result != cause {
				t.Fatalf("finish changed result from %v to %v", cause, result)
			}
			checkTransactionAbsent(t, tx.stage)
			checkTransactionFile(t, occupied, "external")
			if tc.fail {
				checkTransactionAbsent(t, added)
				checkTransactionFile(t, removed, "previous")
				checkTransactionFile(t, manifest, "old")
			} else {
				checkTransactionFile(t, added, "installed")
				checkTransactionAbsent(t, removed)
				checkTransactionFile(t, manifest, "new")
			}
		})
	}
}

func TestTransactionRejectsChangedOriginal(t *testing.T) {
	dir, tx := newTestTransaction(t)
	path := filepath.Join(dir, manifestName)
	writeTransactionFile(t, path, "edit")
	result := tx.swap(path, []byte("orig"), []byte("next"), 0600)
	if result == nil {
		t.Fatal("accepted a same-size change to the original")
	}
	cause := result
	tx.finish(&result)
	if !errors.Is(result, cause) {
		t.Fatalf("lost original failure: %v", result)
	}
	checkTransactionFile(t, path, "edit")
	checkTransactionAbsent(t, tx.stage)
}

func TestTransactionPreservesInPlaceEditAndBackup(t *testing.T) {
	dir, tx := newTestTransaction(t)
	path := filepath.Join(dir, manifestName)
	writeTransactionFile(t, path, "original")
	if err := tx.swap(path, []byte("original"), []byte("next"), 0600); err != nil {
		t.Fatal(err)
	}
	published, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	// Same length and file identity, but the published bytes have changed.
	writeTransactionFile(t, path, "edit")
	cause := errors.New("abort after edit")
	result := cause
	tx.finish(&result)
	if !errors.Is(result, cause) || !strings.Contains(result.Error(), tx.stage) {
		t.Fatalf("expected original error and recovery directory %s, got %v", tx.stage, result)
	}
	current, err := os.Stat(path)
	if err != nil || !os.SameFile(published, current) {
		t.Fatalf("edited file lost during rollback: %v", err)
	}
	checkTransactionFile(t, path, "edit")
	checkTransactionFile(t, filepath.Join(tx.stage, "old-"+manifestName), "original")
}

func TestTransactionPreservesExternalReplacementAndBackup(t *testing.T) {
	dir, tx := newTestTransaction(t)
	added := filepath.Join(dir, "added")
	path := filepath.Join(dir, manifestName)
	writeTransactionFile(t, path, "old")
	if err := tx.swap(added, nil, []byte("installed"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := tx.swap(path, []byte("old"), []byte("new"), 0600); err != nil {
		t.Fatal(err)
	}

	// A different file with identical bytes must still be treated as external.
	if err := os.Remove(path); err != nil {
		t.Fatal(err)
	}
	writeTransactionFile(t, path, "new")
	external, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	cause := errors.New("abort after publication")
	result := cause
	tx.finish(&result)
	if !errors.Is(result, cause) || !strings.Contains(result.Error(), tx.stage) {
		t.Fatalf("expected original error and recovery directory %s, got %v", tx.stage, result)
	}
	current, err := os.Stat(path)
	if err != nil || !os.SameFile(current, external) {
		t.Fatalf("external replacement lost during rollback: %v", err)
	}
	checkTransactionFile(t, path, "new")
	checkTransactionFile(t, filepath.Join(tx.stage, "old-"+manifestName), "old")
	checkTransactionAbsent(t, added)
}
