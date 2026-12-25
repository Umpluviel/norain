package main

import (
	"bytes"
	"os"
	"path/filepath"
	"slices"
	"testing"
)

func TestSprintSnapshot(t *testing.T) {
	t.Chdir(t.TempDir())
	src := bundle{}
	src.addSprintDocs()
	if len(src) != 0 {
		t.Fatal("missing sprint directory must be optional")
	}
	if err := os.MkdirAll("docs/sprint", 0700); err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"核心.md", "notes.txt", "C18.md", "local.bin"} {
		if err := os.WriteFile(filepath.Join("docs/sprint", name), []byte(name), 0600); err != nil {
			t.Fatal(err)
		}
	}
	src.addSprintDocs()
	if !slices.Equal(src.names(), []string{"docs/sprint/C18.md", "docs/sprint/核心.md"}) {
		t.Fatalf("unexpected sprint files %q", src.names())
	}
	a, b := src.snapshot(), src.snapshot()
	if a == b || !bytes.Equal(read(filepath.Join(a, "inputs.sha256")), src.checksums()) {
		t.Fatal("snapshot isolation or manifest mismatch")
	}
	for name, data := range src {
		if !bytes.Equal(read(filepath.Join(a, "src", name)), data) {
			t.Fatalf("snapshot differs: %s", name)
		}
	}
}

func TestSourceExcludesLocalSetupArtifacts(t *testing.T) {
	t.Chdir(t.TempDir())
	want := []string{
		"cmd/other/data.bin",
		"cmd/setup/README.md",
		"cmd/setup/main.go",
		"cmd/setup/payload_embed.go",
		"cmd/setup/payload_test.go",
		"cmd/setup/settings_embed_windows.go",
	}
	for _, name := range append(slices.Clone(want),
		"cmd/setup/payload.bin", "cmd/setup/settings.bin",
		"cmd/setup/setup.EXE", "cmd/setup/installer.run",
		"cmd/setup/out/setup", "cmd/setup/out/release.tar.gz") {
		if err := os.MkdirAll(filepath.Dir(name), 0755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(name, []byte(name), 0600); err != nil {
			t.Fatal(err)
		}
	}
	src := bundle{}
	src.add("cmd")
	if got := src.names(); !slices.Equal(got, want) {
		t.Fatalf("source entries = %q, want %q", got, want)
	}
	for _, name := range want {
		if string(src[name]) != name {
			t.Errorf("changed contents of %s", name)
		}
	}
}
