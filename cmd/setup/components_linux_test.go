//go:build norain_setup && linux

package main

import (
	"path/filepath"
	"slices"
	"testing"
)

func TestLinuxCLIComponentLifecycle(t *testing.T) {
	home, dir := profileHome(t)
	t.Setenv("XDG_CONFIG_HOME", filepath.Join(home, "config"))
	in := systemInstaller()
	in.readPayload = fixtureFiles
	for _, step := range []struct {
		args     []string
		selected []string
		startup  string
	}{
		{[]string{"--autostart"}, components, "norain"},
		{[]string{"--components", "norain,norains"}, []string{"norain", "norains"}, "norain"},
		{nil, []string{"norain", "norains"}, "norain"},
		{[]string{"--components", "norain-server"}, []string{"norain-server"}, ""},
		{[]string{"--uninstall"}, nil, ""},
	} {
		if err := in.runSetup(dir, append([]string{"--yes"}, step.args...)); err != nil {
			t.Fatalf("%v: %v", step.args, err)
		}
		state := setupState(t, in, dir)
		if !slices.Equal(state.Binaries, step.selected) || state.startup != step.startup {
			t.Fatalf("%v: components=%v startup=%q", step.args, state.Binaries, state.startup)
		}
		for _, name := range components {
			path := filepath.Join(dir, name)
			if slices.Contains(step.selected, name) {
				checkTransactionFile(t, path, "program "+name)
			} else {
				checkTransactionAbsent(t, path)
			}
		}
	}
}
