package transfer

import (
	"bytes"
	"os"
	"path/filepath"
	"testing"
)

func TestReceiptSpacePreservesExistingCheckpoint(t *testing.T) {
	dir := t.TempDir()
	f, err := os.Create(filepath.Join(dir, "upload.part"))
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	const start = 96 << 10
	data := bytes.Repeat([]byte("a"), start+8192)
	if _, err = f.Write(data); err != nil {
		t.Fatal(err)
	}
	if got := MakeReceiptSpace(dir, f, start, start+4096); got != start {
		t.Fatal("lost older bytes", got)
	}
	if got, e := os.ReadFile(f.Name()); e != nil || !bytes.Equal(got, data[:start]) {
		t.Fatal("changed prefix", e)
	}
}
