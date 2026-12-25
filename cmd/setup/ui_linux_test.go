//go:build norain_setup && linux

package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func profileHome(t *testing.T) (string, string) {
	t.Helper()
	home := t.TempDir()
	t.Setenv("HOME", home)
	t.Setenv("PATH", filepath.Join(home, "tools"))
	return home, filepath.Join(home, ".local", "bin")
}

func putProfile(t *testing.T, path, text string) {
	t.Helper()
	if err := os.WriteFile(path, []byte(text), 0600); err != nil {
		t.Fatal(err)
	}
}

func profileText(t *testing.T, path string) string {
	t.Helper()
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	return string(data)
}

func checkPathChange(t *testing.T, dir string, add, want bool) func() error {
	t.Helper()
	changed, undo, err := changePath(dir, add)
	if err != nil || changed != want || (changed && undo == nil) {
		t.Fatalf("add=%v changed=%v want=%v undo=%v err=%v", add, changed, want, undo != nil, err)
	}
	return undo
}

func TestLinuxProfileLifecycle(t *testing.T) {
	home, dir := profileHome(t)
	original := map[string]string{".profile": "# 用户配置\nexport LANG=C", ".bashrc": "# bash\r\n", ".zshrc": "", ".bash_profile": "# preferred\n", ".bash_login": "# fallback\n"}
	for name, body := range original {
		putProfile(t, filepath.Join(home, name), body)
	}
	checkPathChange(t, dir, true, true)
	if found, err := pathAvailable(dir); err != nil || !found {
		t.Fatalf("lookup=%v err=%v", found, err)
	}
	checkPathChange(t, dir, true, false)
	for name, body := range original {
		got := profileText(t, filepath.Join(home, name))
		if name == ".bash_login" {
			if got != body {
				t.Errorf("lower-priority login profile changed: %q", got)
			}
			continue
		}
		if !strings.HasPrefix(got, body) || strings.Count(got, profileBegin) != 1 || strings.Count(got, profileEnd) != 1 || strings.Count(got, "export PATH=\""+dir+":$PATH\"") != 1 {
			t.Errorf("%s after reinstall: %q", name, got)
		}
	}
	// A running shell may already have loaded the new PATH.
	t.Setenv("PATH", dir)
	checkPathChange(t, dir, false, true)
	checkPathChange(t, dir, false, false)
	for name, want := range original {
		if got := profileText(t, filepath.Join(home, name)); got != want {
			t.Errorf("%s after uninstall: %q, want %q", name, got, want)
		}
	}
}

func TestLinuxProfileUserEdits(t *testing.T) {
	_, dir := profileHome(t)
	export := "export PATH=\"" + dir + ":$PATH\"\n"
	other := "export PATH=\"/other/bin:$PATH\"\n"
	legacy := profileBegin + "\n" + other + export + profileEnd + "\n"
	added, _, err := editProfile("export LANG=C", dir, true)
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct{ name, text, want string }{
		{"legacy and unmarked", export + legacy + "# end\n", export + profileBegin + "\n" + other + profileEnd + "\n# end\n"},
		{"appended lines", added + "alias ll=ls\n", "export LANG=C\nalias ll=ls\n"},
	} {
		got, found, err := editProfile(tc.text, dir, false)
		if err != nil || !found || got != tc.want {
			t.Errorf("%s: got %q found=%v err=%v want %q", tc.name, got, found, err, tc.want)
		}
	}
}

func TestLinuxProfileInheritedPath(t *testing.T) {
	home, dir := profileHome(t)
	t.Setenv("PATH", os.Getenv("PATH")+":"+dir+"/")
	checkPathChange(t, dir, true, false)
	if _, err := os.Stat(filepath.Join(home, ".profile")); !os.IsNotExist(err) {
		t.Fatalf("unexpected .profile stat=%v", err)
	}
}

func TestLinuxProfileMalformed(t *testing.T) {
	home, dir := profileHome(t)
	path := filepath.Join(home, ".bashrc")
	for _, body := range []string{profileBegin, profileEnd, profileBegin + "\n" + profileBegin + "\n" + profileEnd} {
		putProfile(t, path, body)
		if found, err := pathAvailable(dir); found || err != nil {
			t.Fatalf("inspect=%v err=%v", found, err)
		}
		if changed, _, err := changePath(dir, true); changed || err == nil {
			t.Fatalf("accepted malformed profile %q", body)
		}
		if _, err := os.Stat(filepath.Join(home, ".profile")); !os.IsNotExist(err) || profileText(t, path) != body {
			t.Fatalf("unexpected partial write stat=%v", err)
		}
	}
}

func TestLinuxProfileRollback(t *testing.T) {
	home, dir := profileHome(t)
	bash := filepath.Join(home, ".bashrc")
	zsh := filepath.Join(home, ".zshrc")
	putProfile(t, bash, "# original")
	putProfile(t, zsh, "# zsh")
	undo := checkPathChange(t, dir, true, true)
	putProfile(t, zsh, "# external change")
	if err := undo(); err == nil || !strings.Contains(err.Error(), zsh) {
		t.Fatalf("expected rollback conflict for %s, got %v", zsh, err)
	}
	if got := profileText(t, zsh); got != "# external change" {
		t.Errorf("external edit lost: %q", got)
	}
	if got := profileText(t, bash); got != "# original" {
		t.Errorf("rollback stopped early: %q", got)
	}
	if _, err := os.Stat(filepath.Join(home, ".profile")); !os.IsNotExist(err) {
		t.Errorf("new profile not rolled back: %v", err)
	}
	if files, err := filepath.Glob(filepath.Join(home, ".norain-profile-*")); err != nil || len(files) != 0 {
		t.Errorf("staged files after rollback: %v err=%v", files, err)
	}
}
