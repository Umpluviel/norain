//go:build windows && norain_setup

package main

import (
	"errors"
	"os"
	"path/filepath"
	"testing"
)

func TestDesiredStartupWindows(t *testing.T) {
	const client, server, dual = "norain.exe", "norain-server.exe", "norains.exe"
	conflict := errors.New("unmanaged startup entry")
	for _, tc := range []struct {
		name    string
		before  state
		want    options
		binary  string
		wantErr error
	}{
		{"retain selection", state{startup: dual}, options{startup: true, selected: []string{client, dual}}, dual, nil},
		{"removed selection skips server", state{startup: client}, options{startup: true, selected: []string{server, dual}}, dual, nil},
		{"disable", state{startup: client}, options{selected: []string{client}}, "", nil},
		{"uninstall", state{startup: settingsName}, options{startup: true}, "", nil},
		{"preserve conflict", state{startupErr: conflict}, options{startup: true, selected: []string{client}}, "", conflict},
	} {
		t.Run(tc.name, func(t *testing.T) {
			before := tc.before
			before.Dir = filepath.Join(t.TempDir(), "bin")
			got, err := desiredStartup(before, tc.want)
			if got != tc.binary || !errors.Is(err, tc.wantErr) {
				t.Fatalf("desiredStartup = (%q, %v), want (%q, %v)", got, err, tc.binary, tc.wantErr)
			}
		})
	}
	t.Run("no default GUI for server only", func(t *testing.T) {
		got, err := desiredStartup(state{}, options{startup: true, selected: []string{server}})
		if got != "" || err == nil {
			t.Fatalf("desiredStartup = (%q, %v), want rejection", got, err)
		}
	})
}

func TestDesiredStartupWindowsSavedPlan(t *testing.T) {
	for _, tc := range []struct {
		name, plan, selected string
		keep                 bool
	}{
		{"saved server", `{"Binary":"norain-server.exe","Quiet":true,"Proxy":true}`, "norain-server.exe", true},
		{"removed component", `{"Binary":"norains.exe"}`, "norain.exe", false},
		{"invalid JSON", "{", "norain.exe", false},
		{"missing file", "", "norain.exe", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			root := t.TempDir()
			before := state{startup: settingsName}
			before.Dir = filepath.Join(root, "bin")
			if tc.plan != "" {
				if err := os.WriteFile(filepath.Join(root, "login.json"), []byte(tc.plan), 0600); err != nil {
					t.Fatal(err)
				}
			}
			got, err := desiredStartup(before, options{startup: true, selected: []string{tc.selected}})
			if tc.keep {
				if got != settingsName || err != nil {
					t.Fatalf("expected settings launcher, got (%q, %v)", got, err)
				}
			} else if got != "" || err == nil {
				t.Fatalf("expected rejection, got (%q, %v)", got, err)
			}
		})
	}
}
