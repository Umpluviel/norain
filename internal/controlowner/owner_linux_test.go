package controlowner

import (
	"encoding/binary"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestListenerInode(t *testing.T) {
	addr := binary.NativeEndian.Uint32([]byte{127, 0, 0, 1})
	row := fmt.Sprintf("  0: %08X:9ED4 00000000:0000 0A 0:0 0:0 0 1001 0 123456 1\n", addr)
	if got := listenerInode(strings.NewReader(row), 0x9ed4, 1001); got != "123456" {
		t.Fatal(got)
	}
	for _, tcp := range []string{
		"", row + row, strings.Replace(row, " 0A ", " 01 ", 1),
		strings.Replace(row, "1001", "1002", 1), strings.Replace(row, "123456", "0", 1),
	} {
		if got := listenerInode(strings.NewReader(tcp), 0x9ed4, 1001); got != "" {
			t.Errorf("accepted inode %s", got)
		}
	}
}

func TestSharedSocketRejected(t *testing.T) {
	root := t.TempDir()
	for _, id := range []string{"11", "12"} {
		dir := filepath.Join(root, id, "fd")
		if err := os.MkdirAll(dir, 0700); err != nil {
			t.Fatal(err)
		}
		if err := os.Symlink("socket:[123]", filepath.Join(dir, "3")); err != nil {
			t.Fatal(err)
		}
	}
	if pid, err := socketOwner(root, "123", os.Geteuid()); pid != 0 || err == nil {
		t.Fatal("shared listener accepted")
	}
}
