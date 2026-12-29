package main

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"reflect"
	"runtime"
	"strings"
	"testing"
	"time"

	"norain.local/norain/internal/identity"
)

func TestSnapshotChecksExactBytesAndNeverOverwrites(t *testing.T) {
	d, k, _ := testOwner(t)
	must := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	must(os.WriteFile(d.path("proxy-settings.json"), []byte(`{"Enabled":false,"Future":{"large":999999999999999999999}}`), 0600))
	must(os.WriteFile(d.path("desktop-reconnect"), []byte("off"), 0600))
	must(os.WriteFile(d.path("unrelated.txt"), []byte("private"), 0600))
	before := profileFiles(t, d)
	dest := filepath.Join(t.TempDir(), "配置 backup")
	var out bytes.Buffer
	must(d.upgrade([]string{"snapshot", "-out", dest, "-json"}, &out))
	if bytes.Contains(out.Bytes(), k.Seed) || strings.Contains(out.String(), "Future") {
		t.Fatal("sensitive value leaked")
	}
	m, err := identity.Read[recoveryManifest](filepath.Join(dest, "manifest.json"))
	must(err)
	if len(m.Files) != 4 || m.Schema != profileFormat || m.Program != version {
		t.Fatal("incomplete manifest")
	}
	for name, sum := range m.Files {
		expected, ok := before[name]
		if !ok || name == "unrelated.txt" {
			t.Fatal("unexpected file", name)
		}
		data, err := os.ReadFile(filepath.Join(dest, name))
		must(err)
		if expected != string(data) || fmt.Sprintf("%x", sha256.Sum256(data)) != sum {
			t.Fatal("lossy snapshot", name)
		}
		if runtime.GOOS != "windows" {
			fi, err := os.Stat(filepath.Join(dest, name))
			must(err)
			if fi.Mode().Perm()&0077 != 0 {
				t.Fatal("backup permissions too wide")
			}
		}
	}
	if d.upgrade([]string{"snapshot", "-out", dest}, io.Discard) == nil {
		t.Fatal("overwrote backup")
	}
	must(os.WriteFile(d.path("transfers.json"), []byte("garbage"), 0600))
	if d.upgrade([]string{"snapshot", "-out", dest + "2"}, io.Discard) == nil {
		t.Fatal("copied invalid settings")
	}
	if _, err := os.Stat(dest + "2"); !os.IsNotExist(err) {
		t.Fatal("unexpected partial copy")
	}
	must(os.Remove(d.path("transfers.json")))
	if !reflect.DeepEqual(before, profileFiles(t, d)) {
		t.Fatal("snapshot changed profile")
	}
}

func TestSnapshotCannotCreateDuplicateNetwork(t *testing.T) {
	root := profile(t.TempDir())
	if err := root.networks(t.Context(), []string{"add", "Office"}); err != nil {
		t.Fatal(err)
	}
	child, err := root.selectNetwork("Office")
	if err != nil {
		t.Fatal(err)
	}
	if err := child.manage("create", []string{"-name", "Desk"}); err != nil {
		t.Fatal(err)
	}
	for _, base := range []profile{root, child} {
		if err := base.upgrade([]string{"snapshot", "-out", root.path("networks/Copy")}, io.Discard); err == nil {
			t.Fatal("saved duplicate network inside the source catalog")
		}
	}
	alias := filepath.Join(t.TempDir(), "link")
	if err := os.Symlink(root.path("networks"), alias); err == nil {
		if err := child.upgrade([]string{"snapshot", "-out", filepath.Join(alias, "Copy")}, io.Discard); err == nil {
			t.Fatal("accepted link into the source catalog")
		}
	}
	if _, err := os.Lstat(root.path("networks/Copy")); !os.IsNotExist(err) {
		t.Fatal("left a duplicate profile")
	}
	dest := filepath.Join(t.TempDir(), "copy")
	if err := root.upgrade([]string{"snapshot", "-out", dest}, io.Discard); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(filepath.Join(dest, "networks", "Office", "device.key")); err != nil {
		t.Fatal(err)
	}
}

func TestHealthAndLegacyControlOwnership(t *testing.T) {
	d, _, _ := testOwner(t)
	a, err := d.local()
	if err != nil {
		t.Fatal(err)
	}
	defer a.close()
	checkReport(t, d, true, "-live")
	checkReport(t, d, false, "-offline")
	if err = d.upgrade([]string{"health", "-pid", fmt.Sprint(os.Getpid() + 1), "-timeout", "10ms"}, io.Discard); err == nil {
		t.Fatal("other process accepted")
	}
	legacy := a.endpoint
	legacy.PID, legacy.DesktopAPI, legacy.CoreVersion = 0, 0, ""
	if err = identity.Write(d.path("control.key"), legacy); err != nil {
		t.Fatal(err)
	}
	if _, _, err = d.runningState(t.Context(), legacy, 0); err == nil {
		t.Fatal("unverified old PID accepted")
	}
	if _, got, err := d.runningState(t.Context(), legacy, os.Getpid()); err != nil || got != os.Getpid() {
		t.Fatal(got, err)
	}
	if err = d.upgrade([]string{"health", "-pid", fmt.Sprint(os.Getpid()), "-timeout", "100ms"}, io.Discard); err == nil {
		t.Fatal("inactive core accepted as joined")
	}
}

func TestHealthSeparatesOfflinePeerFromLocalFailure(t *testing.T) {
	d, k, r := testOwner(t)
	peer, err := identity.Generate("offline", "")
	if err != nil {
		t.Fatal(err)
	}
	next, err := r.Invite(k, peer.Request())
	if err != nil {
		t.Fatal(err)
	}
	if err = d.save(next); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(t.Context())
	done := make(chan error, 1)
	go func() { done <- d.up(ctx, []string{"-loopback", "-family", "4"}, false) }()
	defer func() {
		cancel()
		select {
		case err := <-done:
			if err != nil {
				t.Error(err)
			}
		case <-time.After(12 * time.Second):
			t.Error("shutdown timeout")
		}
	}()
	var out bytes.Buffer
	if err = d.upgrade([]string{"health", "-timeout", "12s", "-json"}, &out); err != nil {
		t.Fatal(err)
	}
	var got upgradeReport
	if json.Unmarshal(out.Bytes(), &got) != nil || got.Verification != "pending" || got.PID != os.Getpid() || got.DeviceID != k.Device.ID() || got.IP != "10.66.0.1" || got.PeersOnline != 0 || got.CoreVersion != version {
		t.Fatalf("unexpected health %s", out.String())
	}
}

func TestVerifiedDownloadIsNeverPartiallyPublished(t *testing.T) {
	data := []byte("package")
	sum := sha256.Sum256(data)
	dir := t.TempDir()
	path := filepath.Join(dir, "update")
	if publishPackage(strings.NewReader("bad"), path, sum[:]) == nil {
		t.Fatal("mismatch accepted")
	}
	if entries, err := os.ReadDir(dir); err != nil || len(entries) != 0 {
		t.Fatal("partial file left")
	}
	if err := publishPackage(bytes.NewReader(data), path, sum[:]); err != nil {
		t.Fatal(err)
	}
	if err := publishPackage(bytes.NewReader(data), path, sum[:]); err == nil {
		t.Fatal("existing path replaced")
	}
	if err := packageCommand([]string{"verify", "-package", path, "-sha256", hex.EncodeToString(sum[:])}, io.Discard); err != nil {
		t.Fatal(err)
	}
	for _, address := range []string{"http://invalid.local/file", "file:///update", "https://user:password@invalid.local/file"} {
		if err := packageCommand([]string{"fetch", "-url", address, "-out", path + "2", "-sha256", hex.EncodeToString(sum[:])}, io.Discard); err == nil {
			t.Fatal("untrusted download accepted")
		}
	}
}
