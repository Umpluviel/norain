//go:build norain_setup && (windows || linux)

package main

import (
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"norain.local/norain/internal/version"
)

func fixtureFiles() (map[string][]byte, error) {
	files := map[string][]byte{"licenses/Go.txt": []byte("license")}
	for _, name := range components {
		files[name] = []byte("program " + name)
	}
	return files, nil
}

func isolatedInstaller() installer {
	var startup string
	var onPath bool
	return installer{
		readPayload: fixtureFiles,
		readStartup: func(string) (string, error) { return startup, nil },
		updateStartup: func(_ string, name string) error {
			startup = name
			return nil
		},
		pathAvailable: func(string) (bool, error) { return onPath, nil },
		changePath: func(_ string, add bool) (bool, func() error, error) {
			old := onPath
			onPath = add
			return old != add, func() error { onPath = old; return nil }, nil
		},
	}
}

func setupState(t *testing.T, in installer, dir string) state {
	t.Helper()
	s, err := in.inspect(dir)
	if err != nil || s.startupErr != nil {
		t.Fatalf("inspect: %v, startup: %v", err, s.startupErr)
	}
	return s
}

func ignoreProgress(int, string) {}

func TestPreviousReleaseMaintenance(t *testing.T) {
	in := isolatedInstaller()
	dir := t.TempDir()
	s := setupState(t, in, dir)
	if err := in.apply(s, options{selected: components, path: true, startup: true}, ignoreProgress); err != nil {
		t.Fatal(err)
	}
	current := setupState(t, in, dir)
	old := current.record
	old.SetupVersion = version.Previous
	raw, err := json.Marshal(old)
	if err != nil {
		t.Fatal(err)
	}
	writeTransactionFile(t, filepath.Join(dir, manifestName), string(raw))
	writeTransactionFile(t, filepath.Join(dir, components[0]), "previous binary")
	if _, err := in.inspect(dir); err == nil || !strings.Contains(err.Error(), version.Previous+" 原安装器") {
		t.Fatalf("old installation was not protected: %v", err)
	}
	for _, action := range []options{{selected: components}, {}} {
		if err := in.apply(current, action, ignoreProgress); err == nil {
			t.Fatal("modified a previous release")
		}
		checkTransactionFile(t, filepath.Join(dir, manifestName), string(raw))
		checkTransactionFile(t, filepath.Join(dir, components[0]), "previous binary")
		if startup, _ := in.readStartup(dir); startup != components[0] {
			t.Fatal("startup changed")
		}
		if ok, _ := in.pathAvailable(dir); !ok {
			t.Fatal("PATH changed")
		}
	}
}

func TestInstallLifecycle(t *testing.T) {
	in := isolatedInstaller()
	dir := filepath.Join(t.TempDir(), "离线 安装", "bin")
	if err := os.MkdirAll(dir, 0755); err != nil {
		t.Fatal(err)
	}
	other := filepath.Join(dir, "local.txt")
	writeTransactionFile(t, other, "user")
	s := setupState(t, in, dir)
	full := options{selected: components, path: true, startup: true}
	for _, want := range []options{full, full, {selected: components[2:]}, {}} {
		if err := in.apply(s, want, ignoreProgress); err != nil {
			t.Fatal(err)
		}
		s = setupState(t, in, dir)
		if !slices.Equal(s.Binaries, want.selected) || s.pathPresent != want.path || s.PathAdded != want.path ||
			(want.startup && s.startup != components[0]) || (!want.startup && s.startup != "") {
			t.Fatalf("unexpected state after %+v: %+v", want, s)
		}
		for _, name := range components {
			path := filepath.Join(dir, name)
			if slices.Contains(want.selected, name) {
				checkTransactionFile(t, path, "program "+name)
			} else {
				checkTransactionAbsent(t, path)
			}
		}
		checkTransactionFile(t, other, "user")
		checkTransactionAbsent(t, filepath.Join(dir, ".norain-setup.lock"))
		if len(want.selected) != 0 {
			if s.SetupVersion != version.Current {
				t.Fatalf("missing setup version: %+v", s.record)
			}
			checkTransactionFile(t, filepath.Join(dir, "norain-licenses", "Go.txt"), "license")
		}
	}
	entries, err := os.ReadDir(dir)
	if err != nil || len(entries) != 1 || entries[0].Name() != "local.txt" {
		t.Fatalf("unexpected uninstall remainder: %v, %v", entries, err)
	}
}

func TestInstallRollbackAtManifest(t *testing.T) {
	in := isolatedInstaller()
	dir := t.TempDir()
	before := setupState(t, in, dir)
	if err := in.apply(before, options{selected: components, path: true, startup: true}, ignoreProgress); err != nil {
		t.Fatal(err)
	}
	before = setupState(t, in, dir)
	manifest := filepath.Join(dir, manifestName)
	err := in.apply(before, options{}, func(percent int, _ string) {
		if percent == 95 {
			// Simulate an independent write after both settings have changed.
			writeTransactionFile(t, manifest, "external edit")
		}
	})
	if err == nil || !strings.Contains(err.Error(), manifestName) {
		t.Fatalf("expected manifest conflict, got %v", err)
	}
	checkTransactionFile(t, manifest, "external edit")
	for _, name := range components {
		checkTransactionFile(t, filepath.Join(dir, name), "program "+name)
	}
	checkTransactionFile(t, filepath.Join(dir, "norain-licenses", "Go.txt"), "license")
	startup, _ := in.readStartup(dir)
	onPath, _ := in.pathAvailable(dir)
	if startup != before.startup || !onPath {
		t.Fatalf("settings not restored: startup=%s path=%v", startup, onPath)
	}
	checkTransactionAbsent(t, filepath.Join(dir, ".norain-setup.lock"))
	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	for _, entry := range entries {
		if strings.HasPrefix(entry.Name(), ".norain-stage-") {
			t.Errorf("unexpected recovery directory after successful rollback: %s", entry.Name())
		}
	}
}

func TestInstallKeepsPreexistingDirectoryAndPath(t *testing.T) {
	in := isolatedInstaller()
	dir := t.TempDir()
	licenses := filepath.Join(dir, "norain-licenses")
	if err := os.Mkdir(licenses, 0755); err != nil {
		t.Fatal(err)
	}
	if _, _, err := in.changePath(dir, true); err != nil {
		t.Fatal(err)
	}
	s := setupState(t, in, dir)
	for _, want := range []options{{selected: components, path: true}, {selected: components[:1]}, {}} {
		if err := in.apply(s, want, ignoreProgress); err != nil {
			t.Fatal(err)
		}
		s = setupState(t, in, dir)
		if !s.pathPresent || s.PathAdded {
			t.Fatal("installer took ownership of a preexisting PATH entry")
		}
	}
	if entries, err := os.ReadDir(licenses); err != nil || len(entries) != 0 {
		t.Fatalf("expected original empty directory, got %v, %v", entries, err)
	}
}

func TestInstallRejectsConflict(t *testing.T) {
	for _, conflict := range []string{"lock", "stale-state", "unowned-file", "path-failure"} {
		t.Run(conflict, func(t *testing.T) {
			in := isolatedInstaller()
			dir := t.TempDir()
			before := setupState(t, in, dir)
			lock := filepath.Join(dir, ".norain-setup.lock")
			target := filepath.Join(dir, components[2])
			switch conflict {
			case "lock":
				if err := os.Mkdir(lock, 0700); err != nil {
					t.Fatal(err)
				}
			case "stale-state":
				in.updateStartup(dir, components[2])
			case "unowned-file":
				writeTransactionFile(t, target, "other")
			case "path-failure":
				in.changePath = func(string, bool) (bool, func() error, error) {
					return false, nil, errors.New("simulated PATH failure")
				}
			}
			if err := in.apply(before, options{selected: components, path: true, startup: true}, ignoreProgress); err == nil {
				t.Fatal("accepted conflict")
			}
			after := setupState(t, in, dir)
			wantStartup := ""
			if conflict == "stale-state" {
				wantStartup = components[2]
			}
			if after.startup != wantStartup || after.pathPresent || after.original != nil {
				t.Fatalf("unexpected settings: %+v", after)
			}
			if conflict == "unowned-file" {
				checkTransactionFile(t, target, "other")
			} else {
				checkTransactionAbsent(t, target)
			}
			if conflict == "lock" {
				if err := checkDirectory(lock); err != nil {
					t.Fatal(err)
				}
			} else {
				checkTransactionAbsent(t, lock)
			}
			checkTransactionAbsent(t, filepath.Join(dir, components[0]))
			checkTransactionAbsent(t, filepath.Join(dir, "norain-licenses"))
		})
	}
}

func TestTransactionPreservesInPlaceEdit(t *testing.T) {
	dir, tx := newTestTransaction(t)
	path := filepath.Join(dir, "file")
	if err := tx.swap(path, nil, []byte("next"), 0600); err != nil {
		t.Fatal(err)
	}
	writeTransactionFile(t, path, "edit")
	result := errors.New("abort")
	tx.finish(&result)
	checkTransactionFile(t, path, "edit")
	if !strings.Contains(result.Error(), tx.stage) {
		t.Fatalf("missing recovery location: %v", result)
	}
}
