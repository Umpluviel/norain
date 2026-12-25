package platform

import (
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestManagedCLIUnregisteredFile(t *testing.T) {
	for _, existing := range []bool{false, true} {
		dir := t.TempDir()
		src := filepath.Join(t.TempDir(), "src")
		target := filepath.Join(dir, binaryFilename("norain"))
		for path, content := range map[string]string{src: "new", target: "user"} {
			if err := os.WriteFile(path, []byte(content), 0600); err != nil {
				t.Fatal(err)
			}
		}
		if existing {
			if err := writeManifest(dir, Manifest{Dir: dir, Binaries: []string{binaryFilename("norains")}, PathAdded: true}); err != nil {
				t.Fatal(err)
			}
		}
		before, _ := os.ReadFile(manifestPath(dir))
		store := &memPathStore{val: dir}
		opt := InstallOptions{BinaryName: "norain", InstallDir: dir, Store: store}
		for _, opt.SourceBinary = range []string{src, target} {
			if _, err := Install(opt); err == nil || !strings.Contains(err.Error(), "未登记") {
				t.Fatalf("unregistered install: %v", err)
			}
		}
		if res, err := Uninstall(opt); err != nil || res.Applied || store.val != dir {
			t.Fatalf("unregistered uninstall: %+v %v", res, err)
		}
		if got, err := os.ReadFile(target); err != nil || string(got) != "user" {
			t.Fatalf("target: %q %v", got, err)
		}
		if after, err := os.ReadFile(manifestPath(dir)); string(before) != string(after) || (!existing && !os.IsNotExist(err)) {
			t.Fatalf("manifest: %q %v", after, err)
		}
	}
}

type failingSetupStore struct {
	memPathStore
	onWrite func()
}

func (s *failingSetupStore) SetPath(string) error {
	s.onWrite()
	return errors.New("simulated PATH failure")
}

func TestManagedRollbackPreservesReplacementAndBackup(t *testing.T) {
	for _, action := range []string{"upgrade", "edit-in-place", "uninstall"} {
		uninstall := action == "uninstall"
		dir := t.TempDir()
		src := filepath.Join(t.TempDir(), "src")
		if err := os.WriteFile(src, []byte("original"), 0600); err != nil {
			t.Fatal(err)
		}
		store := &failingSetupStore{}
		opt := InstallOptions{BinaryName: "norain", InstallDir: dir, SourceBinary: src, Store: &store.memPathStore, SkipPath: !uninstall}
		res, err := Install(opt)
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(src, []byte("upgrade"), 0600); err != nil {
			t.Fatal(err)
		}
		store.onWrite = func() {
			if action == "upgrade" {
				if err := os.Remove(res.TargetPath); err != nil {
					t.Fatal(err)
				}
			}
			if err := os.WriteFile(res.TargetPath, []byte("external"), 0600); err != nil {
				t.Fatal(err)
			}
		}
		opt.SkipPath, opt.Store = false, store
		run := Install
		if uninstall {
			run = Uninstall
		}
		_, err = run(opt)
		backups, globErr := filepath.Glob(filepath.Join(dir, ".norain-backup-*", res.Binary))
		if globErr != nil || len(backups) != 1 || err == nil || !strings.Contains(err.Error(), backups[0]) {
			t.Fatalf("backups=%v error=%v glob=%v", backups, err, globErr)
		}
		for path, want := range map[string]string{res.TargetPath: "external", backups[0]: "original"} {
			if got, err := os.ReadFile(path); err != nil || string(got) != want {
				t.Fatalf("%s: %q %v", path, got, err)
			}
		}
	}
}

func TestManagedCLIRollbackAndUpgrade(t *testing.T) {
	for _, swap := range []bool{false, true} {
		dir := t.TempDir()
		src := filepath.Join(t.TempDir(), "src")
		target := filepath.Join(dir, binaryFilename("norain"))
		if err := os.WriteFile(src, []byte("first"), 0600); err != nil {
			t.Fatal(err)
		}
		store := &failingSetupStore{onWrite: func() {
			if swap {
				if err := os.Remove(target); err != nil {
					t.Fatal(err)
				}
				if err := os.WriteFile(target, []byte("user"), 0600); err != nil {
					t.Fatal(err)
				}
			}
		}}
		opt := InstallOptions{BinaryName: "norain", SourceBinary: src, InstallDir: dir, Store: store}
		if _, err := Install(opt); err == nil || !strings.Contains(err.Error(), "simulated") {
			t.Fatalf("expected PATH failure: %v", err)
		}
		if swap {
			if got, err := os.ReadFile(target); err != nil || string(got) != "user" {
				t.Fatalf("replacement lost: %q %v", got, err)
			}
			continue
		}
		if entries, err := os.ReadDir(dir); err != nil || len(entries) != 0 {
			t.Fatalf("rollback leftovers: %v %v", entries, err)
		}
		opt.Store = &memPathStore{}
		for _, payload := range []string{"retry", "upgrade"} {
			if err := os.WriteFile(src, []byte(payload), 0600); err != nil {
				t.Fatal(err)
			}
			if _, err := Install(opt); err != nil {
				t.Fatal(err)
			}
			if got, err := os.ReadFile(target); err != nil || string(got) != payload {
				t.Fatalf("target: %q %v", got, err)
			}
		}
	}
}

func TestSetupManagedManifestProtected(t *testing.T) {
	for name, run := range map[string]func(InstallOptions) (InstallResult, error){
		"install": Install, "uninstall": Uninstall,
	} {
		t.Run(name, func(t *testing.T) {
			dir := t.TempDir()
			bin := binaryFilename("norain")
			raw, err := json.Marshal(map[string]any{
				"dir": dir, "binaries": []string{bin}, "path_added": true,
				"setup_version": "1.0.0-rc1", "extra": "retain",
			})
			if err != nil {
				t.Fatal(err)
			}
			src := filepath.Join(t.TempDir(), "src")
			files := map[string]string{
				manifestPath(dir): string(raw), filepath.Join(dir, bin): "original", src: "replacement",
			}
			for path, content := range files {
				if err := os.WriteFile(path, []byte(content), 0600); err != nil {
					t.Fatal(err)
				}
			}
			before := ""
			if name == "uninstall" {
				before = dir
			}
			store := &memPathStore{val: before}
			for _, dry := range []bool{true, false} {
				res, err := run(InstallOptions{BinaryName: "norain", SourceBinary: src, InstallDir: dir, Store: store, DryRun: dry})
				if err == nil || !strings.Contains(err.Error(), "同版本安装器") || res.Applied || store.val != before {
					t.Fatalf("dry=%v: result=%+v path=%q err=%v", dry, res, store.val, err)
				}
				for path, want := range files {
					if got, err := os.ReadFile(path); err != nil || string(got) != want {
						t.Fatalf("changed %s: %q err=%v", path, got, err)
					}
				}
			}
		})
	}
}

func TestSetupLockAndStandaloneCLI(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "bin")
	src := filepath.Join(t.TempDir(), "src")
	if err := os.WriteFile(src, []byte("original"), 0600); err != nil {
		t.Fatal(err)
	}
	store := &memPathStore{}
	opt := InstallOptions{BinaryName: "norain", SourceBinary: src, InstallDir: dir, Store: store, DryRun: true}
	for _, run := range []func(InstallOptions) (InstallResult, error){Install, Uninstall} {
		if _, err := run(opt); err != nil {
			t.Fatal(err)
		}
		if _, err := os.Stat(dir); !os.IsNotExist(err) {
			t.Fatalf("dry run created directory: %v", err)
		}
	}
	opt.DryRun = false
	res, err := Install(opt)
	if err != nil || !res.Applied || store.val != dir {
		t.Fatalf("install: %+v %v", res, err)
	}
	lock := filepath.Join(dir, ".norain-setup.lock")
	if err := os.Mkdir(lock, 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(src, []byte("replacement"), 0600); err != nil {
		t.Fatal(err)
	}
	for _, run := range []func(InstallOptions) (InstallResult, error){Install, Uninstall} {
		if _, err := run(opt); err == nil || !strings.Contains(err.Error(), "无法独占") {
			t.Fatalf("expected lock error, got %v", err)
		}
		if got, err := os.ReadFile(res.TargetPath); err != nil || string(got) != "original" || store.val != dir {
			t.Fatalf("locked target=%q path=%q err=%v", got, store.val, err)
		}
	}
	if err := os.Remove(lock); err != nil {
		t.Fatal(err)
	}
	if un, err := Uninstall(opt); err != nil || !un.Applied || store.val != "" {
		t.Fatalf("uninstall: %+v %v", un, err)
	}
	for _, path := range []string{lock, manifestPath(dir), res.TargetPath} {
		if _, err := os.Stat(path); !os.IsNotExist(err) {
			t.Fatalf("expected %s removed: %v", path, err)
		}
	}
}
