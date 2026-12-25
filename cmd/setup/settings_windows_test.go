//go:build windows && norain_settings

package main

import (
	"errors"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"norain.local/norain/internal/platform"
	"norain.local/norain/internal/version"
)

func TestLoginInstalledComponents(t *testing.T) {
	dir := t.TempDir()
	const client, server = "norain.exe", "norain-server.exe"
	for _, name := range []string{client, server} {
		if err := os.WriteFile(filepath.Join(dir, name), []byte("fixture"), 0600); err != nil {
			t.Fatal(err)
		}
	}
	refresh := func(path, release string, bins []string, want []string) {
		t.Helper()
		record := struct {
			platform.Manifest
			SetupVersion string `json:"setup_version,omitempty"`
		}{platform.Manifest{Dir: path, Binaries: bins}, release}
		if err := writeJSON(filepath.Join(dir, "install-manifest.json"), record); err != nil {
			t.Fatal(err)
		}
		got, err := installed(dir)
		if (err != nil) != (want == nil) || !slices.Equal(got, want) {
			t.Fatalf("manifest %+v: got %v, error %v, want %v", record, got, err, want)
		}
	}

	both := []string{server, client}
	refresh(dir, version.Current, both, both)
	refresh(dir, version.Previous, both, nil) // old installs retain their original settings helper
	// The old binary can still exist after the component selection changes.
	refresh(dir, version.Current, []string{client}, []string{client})
	refresh(dir, "", both, nil) // CLI-only manifest
	refresh(dir, "other-version", both, nil)
	refresh(filepath.Join(dir, "other"), version.Current, both, nil)
	refresh(dir, version.Current, nil, nil)
	refresh(dir, version.Current, []string{client, client}, nil)
	refresh(dir, version.Current, []string{client, "other.exe"}, nil)
	refresh(dir, version.Current, []string{client, "norains.exe"}, nil)
	if err := os.Truncate(filepath.Join(dir, server), 0); err != nil {
		t.Fatal(err)
	}
	refresh(dir, version.Current, both, nil)
	if err := os.Mkdir(filepath.Join(dir, "norains.exe"), 0700); err != nil {
		t.Fatal(err)
	}
	refresh(dir, version.Current, []string{"norains.exe"}, nil)
}

func TestLoginPlanCommit(t *testing.T) {
	const old = " original bytes\r\n"
	failure := errors.New("simulated failure")
	for _, tc := range []string{"success", "restore", "create", "edit", "replace", "delete"} {
		t.Run(tc, func(t *testing.T) {
			dir := t.TempDir()
			path := filepath.Join(dir, "login.json")
			if tc != "create" {
				writeLoginFixture(t, dir, "login.json", old)
			}
			plan := loginPlan{Binary: "norain.exe"}
			var replacement os.FileInfo
			err := commitLoginPlan(path, plan, func() error {
				var got loginPlan
				if e := loginJSON(path, &got); e != nil || got != plan {
					t.Fatalf("published plan %v, error %v", got, e)
				}
				switch tc {
				case "success":
					return nil
				case "edit":
					data, e := os.ReadFile(path)
					if e != nil {
						t.Fatal(e)
					}
					data[0] = '!'
					writeLoginFixture(t, dir, "login.json", string(data))
				case "replace":
					if e := writeJSON(path, plan); e != nil {
						t.Fatal(e)
					}
					replacement, _ = os.Lstat(path)
				case "delete":
					if e := os.Remove(path); e != nil {
						t.Fatal(e)
					}
				}
				return failure
			})
			if tc == "success" && err != nil || tc != "success" && !errors.Is(err, failure) {
				t.Fatalf("unexpected result: %v", err)
			}
			data, readErr := os.ReadFile(path)
			switch tc {
			case "create", "delete":
				if !os.IsNotExist(readErr) {
					t.Fatalf("expected absent plan, got %v", readErr)
				}
			case "restore":
				if string(data) != old {
					t.Fatalf("old bytes lost: %q", data)
				}
			case "edit":
				if len(data) == 0 || data[0] != '!' {
					t.Fatal("external edit lost")
				}
			case "replace", "success":
				var got loginPlan
				if e := loginJSON(path, &got); e != nil || got != plan {
					t.Fatalf("final plan %v, error %v", got, e)
				}
				if tc == "replace" {
					fi, e := os.Lstat(path)
					if e != nil || !os.SameFile(fi, replacement) {
						t.Fatal("external replacement lost")
					}
				}
			}
			stages, e := filepath.Glob(filepath.Join(dir, ".login-plan-*"))
			if e != nil {
				t.Fatal(e)
			}
			if tc == "edit" || tc == "replace" || tc == "delete" {
				if len(stages) != 1 {
					t.Fatalf("expected backup, got %v", stages)
				}
				backup := filepath.Join(stages[0], "old")
				if b, e := os.ReadFile(backup); e != nil || string(b) != old || !strings.Contains(err.Error(), backup) {
					t.Fatalf("backup missing or unreported: %v, %v", e, err)
				}
			} else if len(stages) != 0 {
				t.Fatalf("unexpected staging directories: %v", stages)
			}
		})
	}
}
