package identity

import (
	"io"
	"os"
	"path/filepath"
	"testing"
	"time"
)

func TestSharedReadAllowsRetirementAndRetry(t *testing.T) {
	path := filepath.Join(t.TempDir(), "状态.json")
	if _, err := ReadFile(path); !os.IsNotExist(err) {
		t.Fatal("missing file classification", err)
	}
	if err := os.WriteFile(path, []byte("before"), 0600); err != nil {
		t.Fatal(err)
	}
	f, err := openShared(path)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	if err = os.Rename(path, path+".old"); err != nil {
		t.Fatal("blocked retirement", err)
	}
	previous, err := io.ReadAll(f)
	if err != nil || string(previous) != "before" {
		t.Fatal(err)
	}
	if err = Write(path, "active"); err != nil {
		t.Fatal(err)
	}
	reader, err := os.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer reader.Close()
	time.AfterFunc(30*time.Millisecond, func() { reader.Close() })
	if err = Write(path, "after"); err != nil {
		t.Fatal("did not retry a transient sharing violation", err)
	}
	current, err := Read[string](path)
	if err != nil || current != "after" {
		t.Fatal(err)
	}
}
