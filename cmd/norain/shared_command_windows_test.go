package main

import (
	"crypto/rand"
	"encoding/hex"
	"os"
	"os/exec"
	"testing"
	"time"

	"golang.org/x/sys/windows"
	"norain.local/norain/internal/command"
)

// Exercise the real kernel objects but never elevate or open a TUN.
func TestSharedLinkStatusBySlot(t *testing.T) {
	var nonce [16]byte
	rand.Read(nonce[:])
	token := hex.EncodeToString(nonce[:])
	name, _ := windows.UTF16PtrFromString("Local\\Norain3.MultiLink." + token + ".7")
	h, err := windows.CreateEvent(nil, 1, 0, name)
	if err != nil {
		t.Fatal(err)
	}
	defer windows.CloseHandle(h)
	for _, v := range []struct {
		slot     byte
		up, want bool
	}{{1, true, false}, {7, true, true}, {1, false, true}, {7, false, false}} {
		notifySharedLink(token, v.slot, v.up)
		state, err := windows.WaitForSingleObject(h, 0)
		if err != nil || (state == windows.WAIT_OBJECT_0) != v.want {
			t.Fatalf("slot %d: %d %v", v.slot, state, err)
		}
	}
}

func TestSharedDesktopStop(t *testing.T) {
	for _, byEvent := range []bool{true, false} {
		var nonce [16]byte
		rand.Read(nonce[:])
		token := hex.EncodeToString(nonce[:])
		name, _ := windows.UTF16PtrFromString("Local\\Norain3.MultiStop." + token)
		event, err := windows.CreateEvent(nil, 1, 0, name)
		if err != nil {
			t.Fatal(err)
		}
		defer windows.CloseHandle(event)
		proc := command.Quiet(exec.Command(os.Args[0], "-test.run=^TestSharedDesktopFixture$"))
		proc.Env = append(os.Environ(), "NORAIN_TEST_MULTI_STOP="+token)
		if err := proc.Start(); err != nil {
			t.Fatal(err)
		}
		wait := func() {
			if err := proc.Wait(); err != nil {
				t.Error(err)
			}
		}
		defer func() {
			if proc.ProcessState == nil {
				wait()
			}
		}()
		ctx, finish, err := watchSharedDesktop(t.Context(), token, uint32(proc.Process.Pid))
		if err != nil {
			t.Fatal(err)
		}
		defer finish()
		if ctx.Err() != nil {
			t.Fatal("stopped before signal")
		}
		if byEvent {
			if err = windows.SetEvent(event); err != nil {
				t.Fatal(err)
			}
		} else {
			wait()
		}
		select {
		case <-ctx.Done():
		case <-time.After(3 * time.Second):
			t.Fatal("did not stop with window")
		}
	}
}

func TestSharedDesktopFixture(t *testing.T) {
	if len(os.Getenv("NORAIN_TEST_MULTI_STOP")) == 32 {
		time.Sleep(500 * time.Millisecond)
	}
}
