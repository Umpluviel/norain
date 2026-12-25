//go:build norain_setup && linux

package main

import (
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"norain.local/norain/internal/version"
)

func TestLinuxInstallerLifecycle(t *testing.T) {
	for _, scenario := range []string{"install-reinstall-uninstall", "manifest-conflict"} {
		t.Run(scenario, func(t *testing.T) {
			home, dir := profileHome(t)
			config := filepath.Join(home, "custom config")
			t.Setenv("XDG_CONFIG_HOME", config)
			desktop := filepath.Join(config, "autostart", "norain-console.desktop")
			profile := filepath.Join(home, ".profile")
			bash := filepath.Join(home, ".bashrc")
			manifest := filepath.Join(dir, manifestName)
			const original = "# 用户配置\nexport LANG=C"
			writeTransactionFile(t, profile, original)
			writeTransactionFile(t, bash, "# bash\n")

			in := systemInstaller()
			in.readPayload = fixtureFiles
			before := setupState(t, in, dir)
			full := options{selected: components, path: true, startup: true}
			if scenario == "manifest-conflict" {
				err := in.apply(before, full, func(percent int, _ string) {
					if percent == 95 {
						// All user settings and programs are live before the manifest commit.
						if !strings.Contains(profileText(t, profile), profileBegin) {
							t.Fatal("profile was not updated before commit")
						}
						checkTransactionFile(t, filepath.Join(dir, "norain"), "program norain")
						if !strings.Contains(profileText(t, desktop), "Exec=\""+filepath.Join(dir, "norain")+"\" gui\n") {
							t.Fatal("missing desktop command before commit")
						}
						writeTransactionFile(t, manifest, "external")
					}
				})
				if err == nil || !strings.Contains(err.Error(), manifestName) {
					t.Fatalf("expected manifest conflict, got %v", err)
				}
				checkTransactionFile(t, manifest, "external")
			} else {
				for i := 0; i < 2; i++ {
					if err := in.apply(before, full, ignoreProgress); err != nil {
						t.Fatal(err)
					}
					before = setupState(t, in, dir)
					if before.SetupVersion != version.Current || !slices.Equal(before.Binaries, components) || !before.PathAdded || !before.pathPresent || before.PathBackend != pathBackend || before.startup != "norain" {
						t.Fatalf("installation %d: %+v", i+1, before)
					}
					for _, path := range []string{profile, bash} {
						if got := profileText(t, path); strings.Count(got, "export PATH=\""+dir+":$PATH\"") != 1 {
							t.Fatalf("unexpected PATH in %s: %q", path, got)
						}
					}
					for _, name := range components {
						path := filepath.Join(dir, name)
						checkTransactionFile(t, path, "program "+name)
						info, err := os.Stat(path)
						if err != nil || info.Mode()&0100 == 0 {
							t.Fatalf("missing executable %s: %v", path, err)
						}
					}
					checkTransactionFile(t, filepath.Join(dir, "norain-licenses", "Go.txt"), "license")
					if !strings.Contains(profileText(t, desktop), "Exec=\""+filepath.Join(dir, "norain")+"\" gui\n") {
						t.Fatal("unexpected desktop command")
					}
				}
				if err := in.apply(before, options{}, ignoreProgress); err != nil {
					t.Fatal(err)
				}
				checkTransactionAbsent(t, manifest)
				after := setupState(t, in, dir)
				if after.pathPresent || after.startup != "" || len(after.Binaries) != 0 {
					t.Fatalf("unexpected state after uninstall: %+v", after)
				}
			}
			checkTransactionFile(t, profile, original)
			checkTransactionFile(t, bash, "# bash\n")
			checkTransactionAbsent(t, desktop)
			entries, err := os.ReadDir(dir)
			if err != nil {
				t.Fatal(err)
			}
			for _, entry := range entries {
				if scenario != "manifest-conflict" || entry.Name() != manifestName {
					t.Errorf("unexpected leftover %s", entry.Name())
				}
			}
		})
	}
}
