package main

import (
	"os"
	"strings"
	"testing"

	"norain.local/norain/internal/identity"
)

func TestCaptureRejectsLiveLegacyNeighbor(t *testing.T) {
	root := profile(t.TempDir())
	if err := root.networks(t.Context(), []string{"add", "Campus"}); err != nil {
		t.Fatal(err)
	}
	child, err := root.selectNetwork("Campus")
	if err != nil {
		t.Fatal(err)
	}
	for _, pair := range [][2]profile{{root, child}, {child, root}} {
		target, other := pair[0], pair[1]
		a, err := other.local()
		if err != nil {
			t.Fatal(err)
		}
		if err = target.CheckCapturePeers(); err != nil {
			a.close()
			t.Fatal(err)
		}
		old := a.endpoint
		old.PhysicalSockets, old.CoreVersion, old.PID = false, "", 0
		if err = identity.Write(other.path("control.key"), old); err != nil {
			a.close()
			t.Fatal(err)
		}
		err = target.CheckCapturePeers()
		if err == nil || strings.Contains(err.Error(), old.Token) {
			a.close()
			t.Fatal("did not safely refuse an old core")
		}
		if err = other.CheckCapturePeers(); err != nil {
			a.close()
			t.Fatal("a profile should not block itself", err)
		}
		a.close()
		if err := os.Remove(other.path("control.key")); err != nil {
			t.Fatal(err)
		}
		if err := target.CheckCapturePeers(); err != nil {
			t.Fatal(err)
		}
	}
}
