package app

import (
	"encoding/json"
	"os"
	"path/filepath"
	"testing"
)

func TestIdentityTamper(t *testing.T) {
	root := filepath.Join(t.TempDir(), "isolated")
	run(t, "S1", 0, "lab", "init", "--home", root, "--yes")
	home := filepath.Join(root, "C1")
	b, _ := json.Marshal(Result{"network": "0123456789abcdef0123456789abcdef", "device": "C1"})
	if err := os.WriteFile(filepath.Join(home, "identity.json"), b, 0600); err != nil {
		t.Fatal(err)
	}
	run(t, "C1", 4, "identity", "show", "--home", home)
}
