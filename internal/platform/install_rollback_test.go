package platform

import (
	"errors"
	"maps"
	"os"
	"path/filepath"
	"testing"
)

// Compare all bytes, including the manifest timestamp, and detect leftover
// lock or staging entries after a failed operation.
func cliRollbackSnapshot(t *testing.T, dir string) map[string]string {
	t.Helper()
	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	files := make(map[string]string)
	for _, entry := range entries {
		if !entry.Type().IsRegular() {
			t.Fatalf("unexpected entry %s in %s", entry.Name(), dir)
		}
		data, err := os.ReadFile(filepath.Join(dir, entry.Name()))
		if err != nil {
			t.Fatal(err)
		}
		files[entry.Name()] = string(data)
	}
	return files
}

func TestCLIPathWriteFailureRollback(t *testing.T) {
	for _, action := range []string{"install", "upgrade", "uninstall"} {
		t.Run(action, func(t *testing.T) {
			dir := t.TempDir()
			src := filepath.Join(t.TempDir(), "source")
			if err := os.WriteFile(src, []byte("original"), 0755); err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(filepath.Join(dir, "notes.txt"), []byte("user"), 0600); err != nil {
				t.Fatal(err)
			}
			store := &memPathStore{val: filepath.Join(t.TempDir(), "other tools")}
			opt := InstallOptions{BinaryName: "norain", Mode: "offline", InstallDir: dir, SourceBinary: src, Store: store}
			if action != "install" {
				// The upgrade must attempt to add PATH, while uninstall must remove it.
				opt.SkipPath = action == "upgrade"
				if _, err := Install(opt); err != nil {
					t.Fatal(err)
				}
				opt.SkipPath = false
			}
			if action == "upgrade" {
				if err := os.WriteFile(src, []byte("replacement"), 0755); err != nil {
					t.Fatal(err)
				}
			}
			before := cliRollbackSnapshot(t, dir)
			beforePath := store.val
			store.setErr = errors.New("simulated PATH write failure")
			run := Install
			if action == "uninstall" {
				run = Uninstall
			}
			result, err := run(opt)
			if !errors.Is(err, store.setErr) || result.Applied {
				t.Fatalf("expected unapplied operation with PATH error, got %+v, %v", result, err)
			}
			if store.val != beforePath {
				t.Errorf("PATH changed from %q to %q", beforePath, store.val)
			}
			if after := cliRollbackSnapshot(t, dir); !maps.Equal(before, after) {
				t.Errorf("directory changed after failure: before %q, after %q", before, after)
			}
		})
	}
}
