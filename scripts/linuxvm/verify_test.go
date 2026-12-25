//go:build !norain_guest

package main

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strconv"
	"strings"
	"testing"
)

func TestGuestMemoryBudget(t *testing.T) {
	for full, memory := range map[bool]string{true: "1536", false: "1024"} {
		args := guestArgs("tools", "kernel", "image", full)
		for flag, want := range map[string]string{"-nic": "none", "-smp": "2", "-m": memory} {
			if i := slices.Index(args, flag); i < 0 || i+1 >= len(args) || args[i+1] != want {
				t.Fatalf("full=%v: expected %s %s, got %v", full, flag, want, args)
			}
		}
	}
}

func TestGuestEvidence(t *testing.T) {
	plan := manifest{
		Binaries: []binary{{"norain", "C", "a"}, {"norain-server", "S", "b"}, {"norains", "S+C", "c"}, {"norain-desktop", "desktop", "d"}},
		Configs:  []string{"minimal"},
		Packages: []string{"internal/new", "demo/new"},
	}
	log := `NORAIN_VM_BINARY norain a
NORAIN_VM_CHECK norain C minimal
NORAIN_VM_BINARY norain-server b
NORAIN_VM_CHECK norain-server S minimal
NORAIN_VM_BINARY norains c
NORAIN_VM_CHECK norains C minimal
NORAIN_VM_CHECK norains S minimal
NORAIN_VM_DESKTOP dry-run applied=false
NORAIN_VM_BINARY norain-desktop d
NORAIN_VM_LAB_OK
NORAIN_VM_SUITE internal/new
--- PASS: TestA (0.01s)
PASS
NORAIN_VM_SUITE_OK internal/new
NORAIN_VM_SUITE demo/new
--- PASS: TestB (0.01s)
PASS
NORAIN_VM_SUITE_OK demo/new
NORAIN_VM_PASS
`
	tests, checks, err := verifyLog(plan, strings.ReplaceAll(log, "\n", "\r\n"))
	if err != nil || checks != 4 || strings.Join(tests, ",") != "TestA,TestB" {
		t.Fatalf("checks=%d tests=%v err=%v", checks, tests, err)
	}
	for _, line := range strings.Split(strings.TrimSpace(log), "\n") {
		if strings.HasPrefix(line, "--- PASS:") {
			continue
		}
		if _, _, err := verifyLog(plan, strings.Replace(log, line+"\n", "", 1)); err == nil {
			t.Errorf("accepted missing record %q", line)
		}
	}
	for _, bad := range []string{
		strings.ReplaceAll(log, "demo/new", "internal/new"),
		strings.Replace(log, "norains c", "norains b", 1),
		log + "NORAIN_VM_PASS\n", log + "--- FAIL: TestOther\n",
		log + "NORAIN_VM_FAIL config\n",
	} {
		if _, _, err := verifyLog(plan, bad); err == nil {
			t.Error("accepted invalid guest log")
		}
	}
}

func TestSetupGuestEvidence(t *testing.T) {
	plan := setupManifest()
	if plan.imageName() == (manifest{}).imageName() || len(plan.Binaries) != 0 || len(plan.Configs) != 0 {
		t.Fatal("installer guest must be independent of release binaries")
	}
	log := "NORAIN_VM_SETUP_ONLY\n"
	for _, pkg := range []string{"cmd/setup", "internal/platform", "cmd/package"} {
		log += "NORAIN_VM_SUITE " + pkg + "\n--- PASS: TestExample (0.01s)\nPASS\nNORAIN_VM_SUITE_OK " + pkg + "\n"
	}
	log += "NORAIN_VM_PASS\n"
	if tests, checks, err := verifyLog(plan, log); err != nil || len(tests) != 3 || checks != 0 {
		t.Fatalf("installer log: tests=%v checks=%d err=%v", tests, checks, err)
	}
	if _, _, err := verifyLog(manifest{Packages: plan.Packages}, log); err == nil {
		t.Fatal("installer evidence counted as a full guest run")
	}
	for _, bad := range []string{
		strings.ReplaceAll(log, "NORAIN_VM_SETUP_ONLY", "NORAIN_VM_LAB_OK"),
		strings.ReplaceAll(log, "cmd/setup", "cmd/package"),
		strings.Replace(log, "PASS\nNORAIN_VM_SUITE_OK", "NORAIN_VM_SUITE_OK", 1),
	} {
		if _, _, err := verifyLog(plan, bad); err == nil {
			t.Fatal("accepted incomplete installer evidence")
		}
	}
}

func TestManifestImage(t *testing.T) {
	t.Chdir(t.TempDir())
	must := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	write := func(name string, data []byte) {
		t.Helper()
		must(os.MkdirAll(filepath.Dir(name), 0700))
		must(os.WriteFile(name, data, 0600))
	}
	plan := manifest{
		Binaries: []binary{{"norain", "C", ""}, {"norain-server", "S", ""}, {"norains", "S+C", ""}},
		Configs:  []string{"minimal", "features", "advanced", "routing"},
		Packages: []string{".", "internal/new", "cmd/deep/new"},
	}
	var archiveData bytes.Buffer
	gz := gzip.NewWriter(&archiveData)
	tw := tar.NewWriter(gz)
	for _, name := range []string{"dist/linux-amd64/norain", "dist/linux-amd64/norain-server", "dist/linux-amd64/norains", "configs/minimal.toml", "configs/features.toml", "configs/advanced.toml", "configs/server.toml", "configs/routing.toml", "docs/config-schema.json"} {
		write(name, []byte(name))
		must(tw.WriteHeader(&tar.Header{Name: name, Size: int64(len(name)), Mode: 0644}))
		_, err := io.WriteString(tw, name)
		must(err)
	}
	must(tw.Close())
	must(gz.Close())
	write(archive, archiveData.Bytes())
	files, err := releaseFiles(archive, &plan)
	must(err)
	write("init", []byte("guest"))
	for _, pkg := range plan.Packages {
		write(suiteFile(pkg), []byte(pkg))
	}
	var compressed bytes.Buffer
	must(writeImage(&compressed, ".", plan, files))
	z, err := gzip.NewReader(&compressed)
	must(err)
	raw, err := io.ReadAll(z)
	must(err)
	must(z.Close())
	// Parse the newc headers independently of the writer.
	items := map[string][]byte{}
	for {
		if len(raw) < 110 || string(raw[:6]) != "070701" {
			t.Fatal("bad newc record")
		}
		field := func(start int) int {
			n, err := strconv.ParseUint(string(raw[start:start+8]), 16, 32)
			must(err)
			return int(n)
		}
		size, n := field(54), field(94)
		name := string(raw[110 : 110+n-1])
		if raw[110+n-1] != 0 {
			t.Fatal("unterminated entry name")
		}
		start := (110 + n + 3) &^ 3
		if _, ok := items[name]; ok {
			t.Fatalf("duplicate entry %s", name)
		}
		items[name] = raw[start : start+size]
		raw = raw[start+((size+3)&^3):]
		if name == "TRAILER!!!" {
			break
		}
	}
	var got manifest
	must(json.Unmarshal(items["manifest.json"], &got))
	if !reflect.DeepEqual(got, plan) {
		t.Fatalf("guest manifest %+v", got)
	}
	for _, pkg := range plan.Packages {
		if string(items[suiteFile(pkg)]) != pkg {
			t.Fatalf("missing test %s", pkg)
		}
	}
	for _, b := range plan.Binaries {
		if string(items[b.Name]) != "dist/linux-amd64/"+b.Name || len(b.SHA256) != 64 {
			t.Fatal("missing binary", b.Name)
		}
	}
	if string(items["docs/config-schema.json"]) != "docs/config-schema.json" {
		t.Fatal("missing published config schema")
	}
	for _, cfg := range []string{"minimal", "features", "advanced", "server", "routing"} {
		name := fmt.Sprintf("configs/%s.toml", cfg)
		if string(items[name]) != name {
			t.Fatalf("missing config %s", cfg)
		}
	}
	write("dist/linux-amd64/norains", []byte("changed"))
	if _, err := releaseFiles(archive, &plan); err == nil {
		t.Fatal("accepted changed norains")
	}
}
