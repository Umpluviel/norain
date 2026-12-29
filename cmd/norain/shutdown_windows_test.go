package main

import (
	"os"
	"testing"
	"time"

	"norain.local/norain/internal/identity"
)

func TestCloseWhileWindowsReaderBlocksDeletion(t *testing.T) {
	d := profile(t.TempDir())
	a, err := d.local()
	if err != nil {
		t.Fatal(err)
	}
	path := d.path("control.key")
	reader, err := os.Open(path) // Holds the file without FILE_SHARE_DELETE.
	if err != nil {
		a.close()
		t.Fatal(err)
	}
	defer reader.Close()
	closed := make(chan struct{})
	go func() {
		a.close()
		close(closed)
	}()
	select {
	case <-closed:
		if _, err := os.Stat(path); !os.IsNotExist(err) {
			t.Fatal("gave up immediately on a transient sharing violation")
		}
		return
	case <-time.After(90 * time.Millisecond):
	}
	reader.Close()
	select {
	case <-closed:
	case <-time.After(3 * time.Second):
		t.Fatal("blocked shutdown")
	}
	if _, err := os.Stat(path); !os.IsNotExist(err) {
		t.Fatal("retained stale endpoint after releasing reader")
	}
}

func TestWaitShutdownRejectsReplacement(t *testing.T) {
	d := profile(t.TempDir())
	a, err := d.local()
	if err != nil {
		t.Fatal(err)
	}
	defer a.close()
	next := a.endpoint
	next.Token += "replaced"
	if err := identity.Write(d.path("control.key"), next); err != nil {
		t.Fatal(err)
	}
	if err := d.waitShutdown(t.Context(), a.endpoint); err == nil {
		t.Fatal("accepted unexpected replacement")
	}
	if ep, err := d.readEndpoint(); err != nil || ep != next {
		t.Fatal("touched another endpoint")
	}
}
