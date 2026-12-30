package main

import (
	"os"
	"testing"

	"golang.org/x/sys/windows"
)

// A file viewer can keep the roster open while earlier files in the
// cleanup plan are removable. A failed purge must preserve the guard.
func TestArchiveBusyFolderKeepsIdentity(t *testing.T) {
	root := profile(t.TempDir())
	catalogCall(t, root, true, "add", "Saved")
	if err := run(t.Context(), []string{"-dir", string(root), "-network", "Saved", "network", "create", "-name", "Peer"}); err != nil {
		t.Fatal(err)
	}
	p, err := root.selectNetwork("Saved")
	if err != nil {
		t.Fatal(err)
	}
	keys, err := p.keys()
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(p.path("notes.txt"), []byte("untouched"), 0600); err != nil {
		t.Fatal(err)
	}
	catalogCall(t, root, true, "archive", "Saved", "-apply")
	archived := profile(root.path("networks-archive/Saved"))
	name, err := windows.UTF16PtrFromString(archived.path("network.nri"))
	if err != nil {
		t.Fatal(err)
	}
	h, err := windows.CreateFile(name, windows.GENERIC_READ, windows.FILE_SHARE_READ|windows.FILE_SHARE_WRITE, nil, windows.OPEN_EXISTING, windows.FILE_ATTRIBUTE_NORMAL, 0)
	if err != nil {
		t.Fatal(err)
	}
	func() {
		defer windows.CloseHandle(h)
		catalogCall(t, root, false, "delete", "Saved", "-apply", "-device-id", keys.Device.ID())
	}()
	if after, err := archived.keys(); err != nil || after.Device.ID() != keys.Device.ID() {
		t.Fatalf("failed rename destroyed identity: %v", err)
	}
	if _, err := os.Stat(archived.path(membershipFile)); err != nil {
		t.Fatal("checkpoint deleted by failed purge", err)
	}
	catalogCall(t, root, true, "restore", "Saved", "-apply")
	if _, err := p.read(); err != nil {
		t.Fatal(err)
	}
	if b, err := os.ReadFile(p.path("notes.txt")); err != nil || string(b) != "untouched" {
		t.Fatal("missing personal file", err)
	}
}
