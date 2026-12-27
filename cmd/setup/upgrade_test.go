//go:build norain_setup && (windows || linux)

package main

import (
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"norain.local/norain/internal/version"
)

func TestPinnedUpgradeRollback(t *testing.T) {
	orig := priorRelease
	priorRelease = map[string]priorFile{}
	defer func() { priorRelease = orig }()
	in := isolatedInstaller()
	beforeFiles, _ := fixtureFiles()
	addSettings(beforeFiles)
	for name, b := range beforeFiles {
		priorRelease[name] = priorFile{fmt.Sprintf("%x", sha256.Sum256(b)), int64(len(b))}
	}
	dir := t.TempDir()
	initial := setupState(t, in, dir)
	selected := options{selected: components, path: true}
	if err := in.apply(initial, selected, ignoreProgress); err != nil {
		t.Fatal(err)
	}
	old := setupState(t, in, dir).record
	old.SetupVersion = upgradeFrom
	data, err := json.Marshal(old)
	if err != nil {
		t.Fatal(err)
	}
	manifest := filepath.Join(dir, manifestName)
	writeTransactionFile(t, manifest, string(data))
	snapshot := setupState(t, in, dir)
	in.readPayload = func() (map[string][]byte, error) {
		files, _ := fixtureFiles()
		for k := range files {
			files[k] = []byte("updated")
		}
		return files, nil
	}
	// Fail on the last program after earlier components have already swapped.
	last := slices.Clone(components)
	slices.Sort(last)
	changed := filepath.Join(dir, last[len(last)-1])
	writeTransactionFile(t, changed, "changed")
	err = in.apply(snapshot, selected, ignoreProgress)
	if err == nil || !strings.Contains(err.Error(), "保留未登记或已修改") {
		t.Fatal(err)
	}
	checkTransactionFile(t, changed, "changed")
	checkTransactionFile(t, manifest, string(data))
	for _, name := range last[:len(last)-1] {
		checkTransactionFile(t, filepath.Join(dir, name), string(beforeFiles[name]))
	}
	checkTransactionFile(t, filepath.Join(dir, "norain-licenses", "Go.txt"), "license")
	writeTransactionFile(t, changed, string(beforeFiles[filepath.Base(changed)]))
	if e := in.apply(snapshot, selected, ignoreProgress); e != nil {
		t.Fatal(e)
	}
	now := setupState(t, in, dir)
	if now.SetupVersion != version.Current || !now.PathAdded {
		t.Fatal("upgrade state")
	}
	for _, name := range components {
		checkTransactionFile(t, filepath.Join(dir, name), "updated")
	}
	if e := in.apply(now, options{}, ignoreProgress); e != nil {
		t.Fatal(e)
	}
}
