//go:build norain_setup && linux

package main

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestLinuxSetupInvalidArgs(t *testing.T) {
	dir, _ := isolatedDesktop(t, true)
	// If validation regresses, stop at inspect before confirmation or apply.
	if err := os.MkdirAll(filepath.Join(dir, manifestName), 0700); err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		args string
		want string
	}{
		{"--yes --autostart --no-autostart", "不能同时指定"},
		{"--no-autostart --autostart", "不能同时指定"},
		{"--uninstall --no-path", "--uninstall 只能"},
		{"--autostart --uninstall --yes", "--uninstall 只能"},
		{"--uninstall --no-autostart", "--uninstall 只能"},
		{"--yes --unknown", "无法识别参数"},
		{"--components", "--components 只能"},
		{"--components norain --components norains", "--components 只能"},
		{"--components norain,norain", "--components 包含"},
		{"--components norain,,norains", "--components 包含"},
		{"--components norain,", "--components 包含"},
		{"--components server", "--components 包含"},
		{"--components --yes", "--components 包含"},
		{"--uninstall --components norain", "--uninstall 只能"},
		{"--components norains --uninstall", "--uninstall 只能"},
	} {
		t.Run(tc.args, func(t *testing.T) {
			if err := runSetup(dir, strings.Fields(tc.args)); err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("expected %q, got %v", tc.want, err)
			}
		})
	}
	if err := runSetup(dir, []string{"--components", ""}); err == nil || !strings.Contains(err.Error(), "--components 包含") {
		t.Fatalf("empty component argument: %v", err)
	}
}

func TestLinuxDesiredStartup(t *testing.T) {
	unmanaged := errors.New("unmanaged entry")
	for _, tc := range []struct {
		name    string
		before  state
		opt     options
		want    string
		wantErr bool
	}{
		{"default", state{}, options{selected: components}, "", false},
		{"enable", state{}, options{selected: components, startup: true}, "norain", false},
		{"retain", state{startup: "norains"}, options{selected: components, startup: true}, "norains", false},
		{"disable", state{startup: "norain"}, options{selected: components}, "", false},
		{"uninstall", state{startup: "norain"}, options{}, "", false},
		{"no-client", state{}, options{selected: []string{"norain-server"}, startup: true}, "", true},
		{"unmanaged", state{startupErr: unmanaged}, options{selected: components, startup: true}, "", true},
		{"uninstall-unmanaged", state{startupErr: unmanaged}, options{}, "", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got, err := desiredStartup(tc.before, tc.opt)
			if got != tc.want || (err != nil) != tc.wantErr {
				t.Fatalf("want %q (error %v), got %q, %v", tc.want, tc.wantErr, got, err)
			}
		})
	}
}
