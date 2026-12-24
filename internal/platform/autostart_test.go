package platform

import (
	"path/filepath"
	"strings"
	"testing"
)

type memAutostartStore struct {
	entries map[string]string
}

func (m *memAutostartStore) Get(name string) (string, bool, error) {
	v, ok := m.entries[name]
	return v, ok, nil
}
func (m *memAutostartStore) Set(name, cmd string) error {
	m.entries[name] = cmd
	return nil
}
func (m *memAutostartStore) Delete(name string) error {
	delete(m.entries, name)
	return nil
}
func (m *memAutostartStore) Backend() string { return "memory-autostart-store" }

func TestAutostartLifecycle(t *testing.T) {
	store := &memAutostartStore{entries: map[string]string{}}
	bin := filepath.Join(t.TempDir(), "norain.exe")
	home := filepath.Join(t.TempDir(), "C1")

	// Dry-run does not modify store
	dry, err := EnableAutostart(AutostartOptions{
		BinaryName: "norain",
		BinaryPath: bin,
		HomeDir:    home,
		DryRun:     true,
		Store:      store,
	})
	if err != nil || dry.Applied || len(store.entries) != 0 {
		t.Fatalf("dry-run failed: %+v entries=%v err=%v", dry, store.entries, err)
	}

	// Enable registers entry
	en, err := EnableAutostart(AutostartOptions{
		BinaryName: "norain",
		BinaryPath: bin,
		HomeDir:    home,
		Store:      store,
	})
	if err != nil || !en.Applied || !en.Enabled || !strings.Contains(en.Command, "start --home") {
		t.Fatalf("enable failed: %+v err=%v", en, err)
	}

	// Status reports enabled
	st, err := AutostartStatus(AutostartOptions{BinaryName: "norain", Store: store})
	if err != nil || !st.Enabled || st.Command != en.Command {
		t.Fatalf("status failed: %+v err=%v", st, err)
	}

	// Disable cleanly removes entry
	dis, err := DisableAutostart(AutostartOptions{BinaryName: "norain", Store: store})
	if err != nil || !dis.Applied || dis.Enabled || len(store.entries) != 0 {
		t.Fatalf("disable failed: %+v entries=%v err=%v", dis, store.entries, err)
	}
}
