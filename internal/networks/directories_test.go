package networks

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestNetworkAliases(t *testing.T) {
	for _, good := range []string{"A", "工位-1", "室友", "_1", "Group-2", "LPT10", strings.Repeat("云", 32)} {
		if err := Validate(good); err != nil {
			t.Errorf("%q: %v", good, err)
		}
	}
	for _, bad := range []string{"", "-alias", "CON", "Nul", "pRn", "com9", "AUX", "LPT1", "DEFAULT", "default", "Default", "A:", "./foo", "..", "a.b", " alias", "X ", "D:/escape", "子/目录", "a\x00b", `x\y`, strings.Repeat("云", 33)} {
		if Validate(bad) == nil {
			t.Errorf("accepted %q", bad)
		}
	}
}

func TestAddCatalogWithoutReplacingExistingFiles(t *testing.T) {
	base := t.TempDir()
	if _, err := Children(base); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(filepath.Join(base, Directory)); !os.IsNotExist(err) {
		t.Fatal("read created directory")
	}
	if err := Add(base, "Test"); err != nil {
		t.Fatal(err)
	}
	if err := Add(base, "云端"); err != nil {
		t.Fatal(err)
	}
	c, err := Children(base)
	if err != nil || len(c) != 2 || c["Test"] != filepath.Join(base, Directory, "Test") {
		t.Fatal(c, err)
	}
	path := filepath.Join(c["Test"], "device.key")
	if err = os.WriteFile(path, []byte("existing"), 0600); err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"Test", "TEST", "test"} {
		if Add(base, name) == nil {
			t.Fatal("duplicate accepted")
		}
	}
	data, err := os.ReadFile(path)
	if err != nil || string(data) != "existing" {
		t.Fatal("existing file lost")
	}
	if Add(c["Test"], "nested") == nil {
		t.Fatal("nested network created")
	}
}

func TestExternalCatalogLinksRejected(t *testing.T) {
	for _, level := range []string{"catalog", "network", "file"} {
		t.Run(level, func(t *testing.T) {
			base, external := t.TempDir(), t.TempDir()
			path := filepath.Join(base, Directory)
			if level != "catalog" {
				if err := os.Mkdir(path, 0700); err != nil {
					t.Fatal(err)
				}
				path = filepath.Join(path, "new")
			}
			if level == "file" {
				if err := os.Mkdir(path, 0700); err != nil {
					t.Fatal(err)
				}
				path = filepath.Join(path, "device.key")
				external = filepath.Join(external, "file")
				if err := os.WriteFile(external, []byte("test"), 0600); err != nil {
					t.Fatal(err)
				}
			}
			if err := os.Symlink(external, path); err != nil {
				t.Skipf("symlinks unavailable: %v", err)
			}
			if _, err := Children(base); err == nil {
				t.Fatal("followed external path")
			}
			if Add(base, "Example") == nil {
				t.Fatal("modified linked catalog")
			}
		})
	}
}

func TestNetworkIsolatedFiles(t *testing.T) {
	for _, file := range []string{"control.key", "device.key", "provider.key", "node-errors.log"} {
		t.Run(file, func(t *testing.T) {
			base := t.TempDir()
			if err := Add(base, "研发"); err != nil {
				t.Fatal(err)
			}
			child := filepath.Join(base, Directory, "研发")
			if err := os.Mkdir(filepath.Join(child, "notes.txt"), 0700); err != nil {
				t.Fatal(err)
			}
			if _, err := Children(base); err != nil {
				t.Fatal("unrelated user folder blocked startup", err)
			}
			original := filepath.Join(base, file)
			if err := os.WriteFile(original, []byte("isolated"), 0600); err != nil {
				t.Fatal(err)
			}
			if err := os.Link(original, filepath.Join(child, file)); err != nil {
				t.Skipf("hard links unavailable: %v", err)
			}
			if _, err := Children(base); err == nil {
				t.Fatalf("shared %s with root network", file)
			}
		})
	}
}
