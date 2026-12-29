package networks

import (
	"os"
	"os/exec"
	"path/filepath"
	"syscall"
	"testing"
)

// Windows normally requires a privilege to create symlinks, but not directory
// junctions. Cover both the catalog and a single child pointing elsewhere.
func TestRejectNetworkJunctions(t *testing.T) {
	for _, level := range []string{"catalog", "profile", "direct-alias"} {
		t.Run(level, func(t *testing.T) {
			base, external := t.TempDir(), t.TempDir()
			link := filepath.Join(base, Directory)
			if level == "direct-alias" {
				if err := Add(base, "Lab"); err != nil {
					t.Fatal(err)
				}
				link = filepath.Join(external, "Alias")
				external = filepath.Join(base, Directory, "Lab")
			}
			if level == "profile" {
				if err := os.Mkdir(link, 0700); err != nil {
					t.Fatal(err)
				}
				link = filepath.Join(link, "Outside")
			}
			shell := filepath.Join(os.Getenv("SystemRoot"), "System32", "WindowsPowerShell", "v1.0", "powershell.exe")
			cmd := exec.CommandContext(t.Context(), shell, "-NoLogo", "-NonInteractive", "-NoProfile", "-Command",
				`$ErrorActionPreference='Stop'; $null=New-Item -ItemType Junction -Path $env:TEST_CATALOG_LINK -Target $env:TEST_CATALOG_OUTSIDE`)
			cmd.SysProcAttr = &syscall.SysProcAttr{HideWindow: true}
			cmd.Env = append(os.Environ(), "TEST_CATALOG_LINK="+link, "TEST_CATALOG_OUTSIDE="+external)
			if out, err := cmd.CombinedOutput(); err != nil {
				t.Fatalf("create temporary junction: %s: %v", out, err)
			}
			defer os.Remove(link)
			if level == "direct-alias" {
				parent, child := Parent(link)
				if !child {
					t.Fatalf("direct -dir bypassed login guard: %q", link)
				}
				// An alias opened through a junction returns a canonical name.
				// TEMP can point to the same directory by short name or another
				// case spelling. Check the actual directory, including its volume.
				want, err := os.Stat(base)
				if err != nil {
					t.Fatal(err)
				}
				got, err := os.Stat(parent)
				if err != nil || !os.SameFile(want, got) {
					t.Fatalf("unexpected parent: got %q, want %q (stat error: %v)", parent, base, err)
				}
				return
			}
			if _, err := Children(base); err == nil {
				t.Fatal("junction exposed external profile")
			}
			if err := Add(base, "Test"); err == nil {
				t.Fatal("junction accepted for profile creation")
			}
			if entries, err := os.ReadDir(external); err != nil || len(entries) != 0 {
				t.Fatal("external directory changed", err)
			}
		})
	}
}
