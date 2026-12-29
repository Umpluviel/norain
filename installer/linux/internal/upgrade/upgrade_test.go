package upgrade

import (
	"archive/zip"
	"bytes"
	"errors"
	"os"
	"path/filepath"
	"testing"

	"norain.local/norain/internal/instancelock"
)

func archive(t *testing.T, names ...string) []byte {
	t.Helper()
	var buf bytes.Buffer
	z := zip.NewWriter(&buf)
	for _, name := range names {
		f, err := z.Create(name)
		if err != nil {
			t.Fatal(err)
		}
		if _, err = f.Write([]byte("new " + name)); err != nil {
			t.Fatal(err)
		}
	}
	if err := z.Close(); err != nil {
		t.Fatal(err)
	}
	return buf.Bytes()
}

func put(t *testing.T, file, body string) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(file), 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(file, []byte(body), 0600); err != nil {
		t.Fatal(err)
	}
}

func assertContents(t *testing.T, path, want string) {
	t.Helper()
	got, err := os.ReadFile(path)
	if err != nil || string(got) != want {
		t.Fatalf("%s: got %q, want %q (%v)", path, got, want, err)
	}
}

func existing(t *testing.T) Options {
	t.Helper()
	home := t.TempDir()
	o := Options{Home: home, Dir: filepath.Join(home, "install"), Profile: filepath.Join(home, "custom profile"), Existing: true}
	put(t, filepath.Join(o.Dir, "norain.profile"), o.Profile+"\r\n")
	put(t, filepath.Join(o.Dir, "norain3"), "old")
	if err := os.Chmod(filepath.Join(o.Dir, "norain3"), 0700); err != nil {
		t.Fatal(err)
	}
	put(t, filepath.Join(o.Dir, "docs", "guide.md"), "old guide")
	put(t, filepath.Join(o.Profile, "network.nri"), "latest roster")
	return o
}

func quiet(int, string)             {}
func ok(string, string, bool) error { return nil }

func (o Options) install(data []byte, report func(int, string), verify func(string, string, bool) error) error {
	return o.transaction(data, report, operations{check: verify,
		running:  func() (*launch, error) { return nil, nil },
		snapshot: func(string, string, string) error { return nil },
	})
}

func TestResolveOriginalProfile(t *testing.T) {
	o := existing(t)
	if p, found, err := Resolve(o.Dir, ""); err != nil || !found || p != o.Profile {
		t.Fatalf("got %q, %v, %v", p, found, err)
	}
	if _, _, err := Resolve(o.Dir, t.TempDir()); err == nil {
		t.Fatal("changed profile")
	}
	for _, b := range []string{"", "relative", o.Profile + "\n" + o.Profile, filepath.Join(o.Home, "missing")} {
		put(t, filepath.Join(o.Dir, "norain.profile"), b)
		if _, _, err := Resolve(o.Dir, ""); err == nil {
			t.Fatalf("accepted %q", b)
		}
	}
}

func TestUpgradeKeepsPointerAndLocksProfile(t *testing.T) {
	o := existing(t)
	bin := filepath.Join(o.Dir, "norain3")
	count := 0
	verify := func(path, profile string, offline bool) error {
		count++
		if profile != o.Profile || offline != (count == 1) || (path == bin) != (count == 3) {
			t.Fatalf("unexpected check #%d: %s %s %v", count, path, profile, offline)
		}
		if busy, err := instancelock.Busy(o.Profile); err != nil || busy == offline {
			t.Fatalf("lock state %v, %v", busy, err)
		}
		if _, err := os.Stat(filepath.Join(o.Profile, "write.lock")); os.IsNotExist(err) != offline {
			t.Fatalf("legacy lock %v", err)
		}
		return nil
	}
	if err := o.install(archive(t, "norain3", "docs/guide.md"), quiet, verify); err != nil {
		t.Fatal(err)
	}
	if count != 3 {
		t.Fatal(count)
	}
	assertContents(t, bin, "new norain3")
	assertContents(t, filepath.Join(o.Dir, "docs", "guide.md"), "new docs/guide.md")
	assertContents(t, filepath.Join(o.Dir, "norain.profile"), o.Profile+"\r\n")
	assertContents(t, filepath.Join(o.Profile, "network.nri"), "latest roster")
	if _, err := o.afterInstall(); err != nil {
		t.Fatal(err)
	}
}

func (o Options) afterInstall() (string, error) {
	p, _, err := Resolve(o.Dir, "")
	if err != nil {
		return "", err
	}
	if _, err = os.Stat(filepath.Join(o.Profile, "write.lock")); !os.IsNotExist(err) {
		return "", errors.New("legacy lock left behind")
	}
	return p, nil
}

func TestFailedUpgradeRestoresOriginal(t *testing.T) {
	for _, failure := range []string{"preflight", "busy", "legacy", "partial switch", "postcheck", "shortcut conflict"} {
		t.Run(failure, func(t *testing.T) {
			o := existing(t)
			bin := filepath.Join(o.Dir, "norain3")
			switch failure {
			case "busy":
				guard, err := instancelock.Acquire(o.Profile)
				if err != nil {
					t.Fatal(err)
				}
				defer guard.Close()
			case "legacy":
				put(t, filepath.Join(o.Profile, "write.lock"), "foreign")
			case "partial switch":
				if err := os.Mkdir(filepath.Join(o.Dir, "README.md"), 0700); err != nil {
					t.Fatal(err)
				}
			case "shortcut conflict":
				o.Shortcut = true
				put(t, filepath.Join(o.Home, ".local/share/applications/norain3.desktop"), "foreign")
			}
			verify := func(path, profile string, offline bool) error {
				if failure == "preflight" && offline || failure == "postcheck" && path == bin {
					return errors.New("check failed")
				}
				return nil
			}
			if err := o.install(archive(t, "norain3", "docs/guide.md", "docs/added.md", "README.md"), quiet, verify); err == nil {
				t.Fatal("upgrade should fail")
			}
			assertContents(t, bin, "old")
			assertContents(t, filepath.Join(o.Dir, "docs/guide.md"), "old guide")
			assertContents(t, filepath.Join(o.Profile, "network.nri"), "latest roster")
			for _, name := range []string{"docs/added.md", "status.sh"} {
				if _, err := os.Stat(filepath.Join(o.Dir, name)); !os.IsNotExist(err) {
					t.Fatalf("%s left behind", name)
				}
			}
			if failure == "legacy" {
				assertContents(t, filepath.Join(o.Profile, "write.lock"), "foreign")
			} else if _, err := o.afterInstall(); err != nil {
				t.Fatal(err)
			}
			if failure == "shortcut conflict" {
				assertContents(t, filepath.Join(o.Home, ".local/share/applications/norain3.desktop"), "foreign")
			}
		})
	}
}

func TestFreshInstallAndInterruptedUpgrade(t *testing.T) {
	o := Options{Home: t.TempDir(), Dir: t.TempDir(), Profile: filepath.Join(t.TempDir(), "profile")}
	if err := o.install(archive(t, "norain3"), quiet, ok); err != nil {
		t.Fatal(err)
	}
	assertContents(t, filepath.Join(o.Dir, "norain.profile"), o.Profile+"\n")
	put(t, filepath.Join(o.Dir, ".install-interrupted", "previous", "norain3"), "backup")
	if _, _, err := Resolve(o.Dir, ""); err == nil {
		t.Fatal("ignored unfinished installation")
	}
}

func TestRejectUnexpectedPayload(t *testing.T) {
	for _, names := range [][]string{{"README.md"}, {"norain3", "norain3"}, {"norain3", "norain.profile"}, {"norain3", "device.key"}, {"norain3", "docs/../README.md"}} {
		o := existing(t)
		if err := o.install(archive(t, names...), quiet, ok); err == nil {
			t.Fatalf("accepted %v", names)
		}
		assertContents(t, filepath.Join(o.Dir, "norain3"), "old")
	}
}

func TestRestoreConflictKeepsBackup(t *testing.T) {
	o := existing(t)
	bin := filepath.Join(o.Dir, "norain3")
	err := o.install(archive(t, "norain3"), quiet, func(file, profile string, offline bool) error {
		if file != bin {
			return nil
		}
		external := filepath.Join(o.Dir, "external")
		put(t, external, "other installer")
		if err := os.Rename(external, bin); err != nil {
			t.Fatal(err)
		}
		return errors.New("check failed")
	})
	if err == nil {
		t.Fatal("unexpected success")
	}
	assertContents(t, bin, "other installer")
	matches, err := filepath.Glob(filepath.Join(o.Dir, ".install-*", "previous", "norain3"))
	if err != nil || len(matches) != 1 {
		t.Fatalf("missing backup %v %v", matches, err)
	}
	assertContents(t, matches[0], "old")
	if _, _, err := Resolve(o.Dir, ""); err == nil {
		t.Fatal("overwrote unresolved recovery directory")
	}
}

func TestManagedServicePreservesArguments(t *testing.T) {
	o := existing(t)
	bin := filepath.Join(o.Dir, "norain3")
	unit := filepath.Join(o.Home, ".config/systemd/user/norain3.service")
	body := "[Unit]\n# Norain 3 installer\n[Service]\nExecStart=\"" + bin + "\" up -listen 127.0.0.1:23456\n"
	put(t, unit, body)
	var changes Changes
	if err := changes.managed(unit, bin, "new default", 0644); err != nil {
		t.Fatal(err)
	}
	if err := changes.managed(unit, "/different/norain3", "wrong installation", 0644); err == nil {
		t.Fatal("foreign unit accepted")
	}
	assertContents(t, unit, body)
}
