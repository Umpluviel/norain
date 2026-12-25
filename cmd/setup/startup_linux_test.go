//go:build norain_setup && linux

package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func isolatedDesktop(t *testing.T, explicitXDG bool) (dir, path string) {
	t.Helper()
	home := t.TempDir()
	t.Setenv("HOME", home)
	config := filepath.Join(home, ".config")
	t.Setenv("XDG_CONFIG_HOME", "")
	if explicitXDG {
		config = t.TempDir()
		t.Setenv("XDG_CONFIG_HOME", config)
	}
	return filepath.Join(home, ".local", "bin"), filepath.Join(config, "autostart", "norain-console.desktop")
}

func TestLinuxDesktopLifecycle(t *testing.T) {
	for name, explicit := range map[string]bool{"home": false, "xdg": true} {
		t.Run(name, func(t *testing.T) {
			dir, path := isolatedDesktop(t, explicit)
			for _, binary := range []string{"", "norain", "norain", "norains", "norain-server", "", ""} {
				if err := updateStartup(dir, binary); err != nil {
					t.Fatalf("set %q: %v", binary, err)
				}
				if got, err := readStartup(dir); err != nil || got != binary {
					t.Fatalf("want %q, got %q, %v", binary, got, err)
				}
				data, err := os.ReadFile(path)
				if binary == "" {
					if !os.IsNotExist(err) {
						t.Fatalf("expected no desktop file, got %v", err)
					}
					continue
				}
				want := "[Desktop Entry]\nType=Application\nName=Norain Console\nExec=\"" + filepath.Join(dir, binary) + "\" gui\nTerminal=false\n"
				if err != nil || string(data) != want {
					t.Fatalf("desktop entry: %q, %v", data, err)
				}
			}
			if entries, err := os.ReadDir(filepath.Dir(path)); err != nil || len(entries) != 0 {
				t.Fatalf("unexpected files after removal: %v, %v", entries, err)
			}
		})
	}
}

func TestLinuxDesktopPreservesExistingFiles(t *testing.T) {
	for _, kind := range []string{"edited", "other-install", "oversized", "symlink"} {
		t.Run(kind, func(t *testing.T) {
			dir, path := isolatedDesktop(t, true)
			if err := os.MkdirAll(filepath.Dir(path), 0700); err != nil {
				t.Fatal(err)
			}
			owner := dir
			if kind == "other-install" {
				owner = filepath.Join(dir, "other")
			}
			entry, err := consoleDesktopEntry(owner, "norain")
			if err != nil {
				t.Fatal(err)
			}
			target := path
			switch kind {
			case "edited":
				entry += "Hidden=true\n"
			case "oversized":
				entry += strings.Repeat("x", 32<<10)
			case "symlink":
				target = path + ".original"
				if err := os.Symlink(target, path); err != nil {
					t.Fatal(err)
				}
			}
			if err := os.WriteFile(target, []byte(entry), 0600); err != nil {
				t.Fatal(err)
			}
			if _, err := readStartup(dir); err == nil {
				t.Fatal("unexpectedly recognized an unmanaged entry")
			}
			for _, binary := range []string{"norains", ""} {
				if err := updateStartup(dir, binary); err == nil {
					t.Fatalf("accepted change to %q", binary)
				}
				if data, err := os.ReadFile(path); err != nil || string(data) != entry {
					t.Fatalf("lost original content after setting %q: %v", binary, err)
				}
				if kind == "symlink" {
					if got, err := os.Readlink(path); err != nil || got != target {
						t.Fatalf("link changed: %q, %v", got, err)
					}
				}
			}
		})
	}
}

func TestLinuxDesktopExec(t *testing.T) {
	got, err := consoleDesktopEntry("/用户/a b%f", "norain")
	if err != nil || !strings.Contains(got, "\nExec=\"/用户/a b%%f/norain\" gui\n") {
		t.Fatalf("unexpected Exec: %q, %v", got, err)
	}
	for _, dir := range []string{"relative", "/a=b", "/a\nb", "/a\x00", "/\xff"} {
		if _, err := consoleDesktopEntry(dir, "norain"); err == nil {
			t.Errorf("accepted directory %q", dir)
		}
	}
	if _, err := consoleDesktopEntry("/bin", "unknown"); err == nil {
		t.Fatal("accepted unknown program")
	}
}
