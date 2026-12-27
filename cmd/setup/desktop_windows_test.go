//go:build norain_setup && windows

package main

import (
	"os"
	"path/filepath"
	"testing"
)

func TestDesktopFollowsClient(t *testing.T) {
	in := isolatedInstaller()
	in.readPayload = func() (map[string][]byte, error) {
		files, _ := fixtureFiles()
		files["norain-desktop.exe"] = []byte("test desktop")
		return files, nil
	}
	dir := filepath.Join(t.TempDir(), "bin")
	for _, names := range [][]string{{"norain.exe"}, {"norain-server.exe"}, {"norain.exe"}, nil} {
		if e := in.apply(setupState(t, in, dir), options{selected: names}, ignoreProgress); e != nil {
			t.Fatal(e)
		}
		data, e := os.ReadFile(filepath.Join(dir, "norain-desktop.exe"))
		if len(names) > 0 && names[0] == "norain.exe" {
			if e != nil || string(data) != "test desktop" {
				t.Fatal(e)
			}
		} else if !os.IsNotExist(e) {
			t.Fatal("desktop left behind")
		}
	}
}
