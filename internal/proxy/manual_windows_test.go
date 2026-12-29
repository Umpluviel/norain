package proxy

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// A fake key keeps the acceptance tests completely off the user's registry.
type mockManual struct {
	manualState
	fail bool
}

func (k *mockManual) open() (manualStore, error) { return k, nil }
func (k *mockManual) close()                     {}
func (k *mockManual) read() (manualState, error) { return k.manualState, nil }
func (k *mockManual) mark(token string) error    { k.token = token; k.revision++; return nil }
func (k *mockManual) enable(v bool) error {
	if k.fail {
		return errors.New("write denied")
	}
	k.enabled = v
	k.revision++
	return nil
}

func TestPauseManualProxy(t *testing.T) {
	for _, scenario := range []string{"normal", "crash", "replaced", "new-policy", "different-owner", "denied", "missing-marker", "removed", "disabled", "write-failure"} {
		t.Run(scenario, func(t *testing.T) {
			k := &mockManual{manualState: manualState{enabled: scenario != "disabled", server: "sensitive-connection-detail", revision: 42}}
			dir := t.TempDir()
			m := manualManager{filepath.Join(dir, manualFile), k.open}
			if scenario == "write-failure" {
				m.path = filepath.Join(dir, "missing", manualFile)
			}
			restore, err := m.pause()
			if scenario == "disabled" {
				if err != nil || restore != nil || k.revision != 42 {
					t.Fatal("modified disabled proxy")
				}
				return
			}
			if scenario == "write-failure" {
				if err == nil || !k.enabled || k.token != "" {
					t.Fatal("changed system without checkpoint")
				}
				return
			}
			if err != nil || restore == nil || k.enabled || k.token == "" {
				t.Fatal("invalid pause", err)
			}
			data, err := os.ReadFile(m.path)
			if err != nil || strings.Contains(string(data), k.server) {
				t.Fatal("checkpoint missing or leaks settings")
			}
			want := false
			switch scenario {
			case "replaced":
				k.server = "other"
			case "removed":
				k.server = ""
			case "missing-marker":
				k.token = ""
			case "new-policy":
				k.revision++
			case "different-owner":
				k.token = "foreign"
				if restore() == nil || k.token != "foreign" || k.enabled {
					t.Fatal("affected another owner")
				}
				return
			case "denied":
				k.fail = true
				if restore() == nil || k.enabled || k.token == "" {
					t.Fatal("lost failed restore")
				}
				k.fail = false
				want = true
			case "crash":
				restore = manualManager{path: m.path, open: k.open}.recover
				want = true
			default:
				want = true
			}
			if err = restore(); err != nil || k.enabled != want || k.token != "" {
				t.Fatal("incorrect restore", err)
			}
			if err = restore(); err != nil {
				t.Fatal("restore not idempotent", err)
			}
			if _, err = os.Stat(m.path); !os.IsNotExist(err) {
				t.Fatal("stale checkpoint")
			}
		})
	}
}
