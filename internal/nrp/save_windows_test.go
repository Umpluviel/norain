package nrp

import (
	"os"
	"path/filepath"
	"testing"
	"time"
)

func TestSaveRuntimeDuringRead(t *testing.T) {
	path := filepath.Join(t.TempDir(), "forward-runtime.json")
	if err := Save(path, "previous"); err != nil {
		t.Fatal(err)
	}
	reader, err := os.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer reader.Close()
	timer := time.AfterFunc(60*time.Millisecond, func() { _ = reader.Close() })
	defer timer.Stop()
	if err := Save(path, "updated"); err != nil {
		t.Fatal(err)
	}
	if data, err := os.ReadFile(path); err != nil || string(data) != `"updated"` {
		t.Fatalf("runtime after replacement = %q, err = %v", data, err)
	}
}
