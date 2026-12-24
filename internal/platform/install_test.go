package platform

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

type memPathStore struct {
	val    string
	setErr error
}

func (m *memPathStore) GetPath() (string, error) { return m.val, nil }
func (m *memPathStore) SetPath(v string) error {
	if m.setErr != nil {
		return m.setErr
	}
	m.val = v
	return nil
}
func (m *memPathStore) Backend() string { return "memory-test-store" }

func TestInstallIdempotentAndUninstallRestoresPath(t *testing.T) {
	srcBin := filepath.Join(t.TempDir(), "fake-norain")
	if err := os.WriteFile(srcBin, []byte("binary-payload"), 0755); err != nil {
		t.Fatal(err)
	}
	installDir := filepath.Join(t.TempDir(), "bin")
	origPath := strings.Join([]string{filepath.Join("C:", "Windows", "System32"), filepath.Join("C:", "Tools")}, string(os.PathListSeparator))
	store := &memPathStore{val: origPath}

	// 1. Dry-run does NOT copy file or modify PATH
	dry, err := Install(InstallOptions{
		BinaryName:   "norain",
		SourceBinary: srcBin,
		InstallDir:   installDir,
		DryRun:       true,
		Store:        store,
	})
	if err != nil || dry.Applied || !dry.PathChanged || store.val != origPath {
		t.Fatalf("dry-run failed: %+v store=%q err=%v", dry, store.val, err)
	}
	if _, err := os.Stat(dry.TargetPath); !os.IsNotExist(err) {
		t.Fatal("dry-run created binary")
	}

	// 2. Real install copies binary and adds installDir to PATH
	res1, err := Install(InstallOptions{
		BinaryName:   "norain",
		SourceBinary: srcBin,
		InstallDir:   installDir,
		Store:        store,
	})
	if err != nil || !res1.Applied || !res1.PathChanged || !pathContains(store.val, installDir) {
		t.Fatalf("install failed: %+v store=%q err=%v", res1, store.val, err)
	}
	if _, err := os.Stat(res1.TargetPath); err != nil {
		t.Fatalf("installed binary missing: %v", err)
	}

	// 3. Re-install is idempotent (no duplicate PATH entry)
	pathAfterFirst := store.val
	res2, err := Install(InstallOptions{
		BinaryName:   "norain",
		SourceBinary: srcBin,
		InstallDir:   installDir,
		Store:        store,
	})
	if err != nil || res2.PathChanged || store.val != pathAfterFirst {
		t.Fatalf("repeat install duplicated PATH: %+v store=%q", res2, store.val)
	}

	// 4. Uninstall removes binary and restores EXACT original PATH
	un, err := Uninstall(InstallOptions{
		BinaryName: "norain",
		InstallDir: installDir,
		Store:      store,
	})
	if err != nil || !un.Applied || !un.PathChanged || store.val != origPath {
		t.Fatalf("uninstall failed to restore PATH: %+v got=%q want=%q err=%v", un, store.val, origPath, err)
	}
	if _, err := os.Stat(res1.TargetPath); !os.IsNotExist(err) {
		t.Fatal("binary still exists after uninstall")
	}
}

func TestUninstallPreservesPreExistingPath(t *testing.T) {
	srcBin := filepath.Join(t.TempDir(), "fake-norain")
	if err := os.WriteFile(srcBin, []byte("binary-payload"), 0755); err != nil {
		t.Fatal(err)
	}
	installDir := filepath.Join(t.TempDir(), "tmp", "bin")
	sep := string(os.PathListSeparator)
	origPath := strings.Join([]string{"/usr/bin", installDir}, sep)
	store := &memPathStore{val: origPath}

	res, err := Install(InstallOptions{
		BinaryName:   "norain",
		SourceBinary: srcBin,
		InstallDir:   installDir,
		Store:        store,
	})
	if err != nil {
		t.Fatalf("install failed: %v", err)
	}
	if res.PathChanged {
		t.Fatalf("expected PathChanged=false for pre-existing PATH entry, got %+v", res)
	}

	m, exists, err := loadManifest(installDir)
	if err != nil || !exists {
		t.Fatalf("manifest missing after install: exists=%v err=%v", exists, err)
	}
	if m.PathAdded {
		t.Fatalf("expected manifest PathAdded=false, got true")
	}

	un, err := Uninstall(InstallOptions{
		BinaryName: "norain",
		InstallDir: installDir,
		Store:      store,
	})
	if err != nil {
		t.Fatalf("uninstall failed: %v", err)
	}
	if un.PathChanged {
		t.Fatalf("expected PathChanged=false when PATH was pre-existing, got %+v", un)
	}
	if !un.PathContains {
		t.Fatalf("expected PathContains=true after preserving pre-existing PATH, got %+v", un)
	}
	if store.val != origPath {
		t.Fatalf("pre-existing PATH was modified: got=%q want=%q", store.val, origPath)
	}
	if _, err := os.Stat(res.TargetPath); !os.IsNotExist(err) {
		t.Fatalf("installed binary should be removed")
	}
	if _, err := os.Stat(manifestPath(installDir)); !os.IsNotExist(err) {
		t.Fatalf("manifest should be removed after last binary uninstalled")
	}
}

func TestUninstallRemovesNorainAddedPath(t *testing.T) {
	srcBin := filepath.Join(t.TempDir(), "fake-norain")
	if err := os.WriteFile(srcBin, []byte("binary-payload"), 0755); err != nil {
		t.Fatal(err)
	}
	installDir := filepath.Join(t.TempDir(), "opt", "norain", "bin")
	origPath := "/usr/bin"
	store := &memPathStore{val: origPath}

	res, err := Install(InstallOptions{
		BinaryName:   "norain",
		SourceBinary: srcBin,
		InstallDir:   installDir,
		Store:        store,
	})
	if err != nil {
		t.Fatalf("install failed: %v", err)
	}
	if !res.PathChanged || !pathContains(store.val, installDir) {
		t.Fatalf("expected install to add PATH entry: res=%+v store=%q", res, store.val)
	}

	m, exists, err := loadManifest(installDir)
	if err != nil || !exists || !m.PathAdded {
		t.Fatalf("expected manifest with PathAdded=true: m=%+v exists=%v err=%v", m, exists, err)
	}

	un, err := Uninstall(InstallOptions{
		BinaryName: "norain",
		InstallDir: installDir,
		Store:      store,
	})
	if err != nil {
		t.Fatalf("uninstall failed: %v", err)
	}
	if !un.PathChanged || store.val != origPath {
		t.Fatalf("expected PATH restored to %q, got %q (res=%+v)", origPath, store.val, un)
	}
}

func TestUninstallMissingManifestDoesNotDeleteUnrelatedFilesOrPath(t *testing.T) {
	installDir := filepath.Join(t.TempDir(), "user-bin")
	if err := os.MkdirAll(installDir, 0755); err != nil {
		t.Fatal(err)
	}
	unrelated := filepath.Join(installDir, "custom-tool")
	if err := os.WriteFile(unrelated, []byte("keep-me"), 0644); err != nil {
		t.Fatal(err)
	}
	sameNameFile := filepath.Join(installDir, binaryFilename("norain"))
	if err := os.WriteFile(sameNameFile, []byte("not-installed-by-norain"), 0644); err != nil {
		t.Fatal(err)
	}
	origPath := strings.Join([]string{"/usr/bin", installDir}, string(os.PathListSeparator))
	store := &memPathStore{val: origPath}

	un, err := Uninstall(InstallOptions{
		BinaryName: "norain",
		InstallDir: installDir,
		Store:      store,
	})
	if err != nil {
		t.Fatalf("unexpected error on missing manifest: %v", err)
	}
	if un.Applied || un.PathChanged {
		t.Fatalf("expected no-op when manifest is missing, got %+v", un)
	}
	if store.val != origPath {
		t.Fatalf("PATH should not be modified when manifest is missing: got=%q want=%q", store.val, origPath)
	}
	if _, err := os.Stat(unrelated); err != nil {
		t.Fatalf("unrelated file was deleted: %v", err)
	}
	if _, err := os.Stat(sameNameFile); err != nil {
		t.Fatalf("untracked binary file was deleted despite missing manifest: %v", err)
	}
}

func TestUninstallPropagatesErrorsAndKeepsManifest(t *testing.T) {
	t.Run("path store failure keeps manifest", func(t *testing.T) {
		srcBin := filepath.Join(t.TempDir(), "fake-norain")
		if err := os.WriteFile(srcBin, []byte("payload"), 0755); err != nil {
			t.Fatal(err)
		}
		installDir := filepath.Join(t.TempDir(), "bin")
		store := &memPathStore{val: "/usr/bin"}

		if _, err := Install(InstallOptions{
			BinaryName:   "norain",
			SourceBinary: srcBin,
			InstallDir:   installDir,
			Store:        store,
		}); err != nil {
			t.Fatalf("install failed: %v", err)
		}

		store.setErr = errors.New("simulated PATH write failure")
		_, err := Uninstall(InstallOptions{
			BinaryName: "norain",
			InstallDir: installDir,
			Store:      store,
		})
		if err == nil {
			t.Fatal("expected uninstall error when SetPath fails")
		}
		m, exists, mErr := loadManifest(installDir)
		if mErr != nil || !exists || !m.PathAdded {
			t.Fatalf("manifest must remain intact on SetPath failure: m=%+v exists=%v err=%v", m, exists, mErr)
		}
	})

	t.Run("file removal failure keeps manifest and PATH", func(t *testing.T) {
		srcBin := filepath.Join(t.TempDir(), "fake-norain")
		if err := os.WriteFile(srcBin, []byte("payload"), 0755); err != nil {
			t.Fatal(err)
		}
		installDir := filepath.Join(t.TempDir(), "bin")
		store := &memPathStore{val: "/usr/bin"}

		res, err := Install(InstallOptions{
			BinaryName:   "norain",
			SourceBinary: srcBin,
			InstallDir:   installDir,
			Store:        store,
		})
		if err != nil {
			t.Fatalf("install failed: %v", err)
		}
		pathAfterInstall := store.val

		// Replace binary with a non-empty directory so os.Remove fails on all OSes.
		if err := os.Remove(res.TargetPath); err != nil {
			t.Fatal(err)
		}
		if err := os.MkdirAll(filepath.Join(res.TargetPath, "child"), 0755); err != nil {
			t.Fatal(err)
		}

		_, err = Uninstall(InstallOptions{
			BinaryName: "norain",
			InstallDir: installDir,
			Store:      store,
		})
		if err == nil {
			t.Fatal("expected uninstall error when binary removal fails")
		}
		if store.val != pathAfterInstall {
			t.Fatalf("PATH should remain intact when binary removal fails: got=%q want=%q", store.val, pathAfterInstall)
		}
		if _, exists, mErr := loadManifest(installDir); mErr != nil || !exists {
			t.Fatalf("manifest must remain intact when binary removal fails: exists=%v err=%v", exists, mErr)
		}
	})
}

func TestShellProfileStoreSameSessionMarkerDetection(t *testing.T) {
	home := t.TempDir()
	profile := filepath.Join(home, ".profile")
	bashrc := filepath.Join(home, ".bashrc")
	if err := os.WriteFile(profile, []byte("# user profile\nexport EDITOR=vim\n"), 0644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(bashrc, []byte("# user bashrc\nalias ll='ls -la'\n"), 0644); err != nil {
		t.Fatal(err)
	}

	// Simulate unchanged process PATH env var across install -> re-install -> uninstall in the same session.
	inheritedEnvPath := "/usr/bin"
	store := shellProfileStore{
		pathsFunc: func() ([]string, error) { return []string{profile, bashrc}, nil },
		envPath:   func() string { return inheritedEnvPath },
	}

	srcBin := filepath.Join(t.TempDir(), "fake-norain")
	if err := os.WriteFile(srcBin, []byte("payload"), 0755); err != nil {
		t.Fatal(err)
	}
	installDir := filepath.Join(home, ".local", "bin")

	// 1. Install writes marker block to both rc files.
	res1, err := Install(InstallOptions{
		BinaryName:   "norain",
		SourceBinary: srcBin,
		InstallDir:   installDir,
		Store:        store,
	})
	if err != nil || !res1.PathChanged {
		t.Fatalf("first install failed: res=%+v err=%v", res1, err)
	}
	for _, rc := range []string{profile, bashrc} {
		b, err := os.ReadFile(rc)
		if err != nil {
			t.Fatal(err)
		}
		content := string(b)
		if !strings.Contains(content, markerBegin) || !strings.Contains(content, installDir) || !strings.Contains(content, markerEnd) {
			t.Fatalf("expected marker block in %s, got:\n%s", rc, content)
		}
	}

	// 2. GetPath detects the marker even though inheritedEnvPath is still "/usr/bin".
	gotPath, err := store.GetPath()
	if err != nil {
		t.Fatalf("GetPath failed: %v", err)
	}
	if !pathContains(gotPath, installDir) {
		t.Fatalf("GetPath missed same-session rc marker: got=%q want=%q", gotPath, installDir)
	}

	// 3. Re-install in the same session is idempotent (PathChanged == false).
	res2, err := Install(InstallOptions{
		BinaryName:   "norain",
		SourceBinary: srcBin,
		InstallDir:   installDir,
		Store:        store,
	})
	if err != nil || res2.PathChanged {
		t.Fatalf("same-session repeat install should be idempotent: res=%+v err=%v", res2, err)
	}

	// 4. Uninstall in the same session removes the marker block while preserving user rc content.
	un, err := Uninstall(InstallOptions{
		BinaryName: "norain",
		InstallDir: installDir,
		Store:      store,
	})
	if err != nil || !un.PathChanged {
		t.Fatalf("same-session uninstall should remove marker block: res=%+v err=%v", un, err)
	}
	for _, rc := range []string{profile, bashrc} {
		b, err := os.ReadFile(rc)
		if err != nil {
			t.Fatal(err)
		}
		content := string(b)
		if strings.Contains(content, markerBegin) || strings.Contains(content, markerEnd) || strings.Contains(content, installDir) {
			t.Fatalf("marker block not removed from %s:\n%s", rc, content)
		}
	}
	profBytes, _ := os.ReadFile(profile)
	if !strings.Contains(string(profBytes), "export EDITOR=vim") {
		t.Fatalf("user content lost in .profile:\n%s", string(profBytes))
	}
	bashBytes, _ := os.ReadFile(bashrc)
	if !strings.Contains(string(bashBytes), "alias ll='ls -la'") {
		t.Fatalf("user content lost in .bashrc:\n%s", string(bashBytes))
	}
}
