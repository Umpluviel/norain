package main

import (
	"context"
	"errors"
	"net"
	"os"
	"strings"
	"testing"

	"norain.local/norain/internal/identity"
	"norain.local/norain/internal/instancelock"
)

func TestProfileLockProtectsAllLaunches(t *testing.T) {
	d := profile(t.TempDir())
	a, err := d.local()
	if err != nil {
		t.Fatal(err)
	}
	defer a.close()
	if a.PID != os.Getpid() {
		t.Fatal("endpoint lacks its owner PID")
	}
	// A missing control file must not let a competing core acquire the profile.
	if err := os.Remove(d.path("control.key")); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(t.Context())
	cancel() // A regression should not block forever waiting for enrollment.
	for _, desktop := range []bool{false, true} {
		if err := d.up(ctx, nil, desktop); !errors.Is(err, instancelock.ErrBusy) {
			t.Fatalf("desktop=%v: expected ErrBusy, got %v", desktop, err)
		}
	}
	if _, err := os.Stat(d.path("desktop-reconnect")); !os.IsNotExist(err) {
		t.Fatal("a rejected desktop launch changed the CLI node's reconnect policy")
	}
}

func TestDesktopReconnectFirstLaunch(t *testing.T) {
	d := profile(t.TempDir())
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	path := d.path("desktop-reconnect")
	for _, want := range []string{"off", "on", "off", "invalid"} {
		if _, err := os.Stat(path); err == nil {
			if err := os.WriteFile(path, []byte(want), 0600); err != nil {
				t.Fatal(err)
			}
		}
		err := d.up(ctx, nil, true)
		if (err != nil) != (want == "invalid") {
			t.Fatalf("preference %q: %v", want, err)
		}
		if got, err := os.ReadFile(path); err != nil || string(got) != want {
			t.Fatalf("saved %q, expected %q: %v", got, want, err)
		}
	}
}

func TestLegacyControlHandoff(t *testing.T) {
	d := profile(t.TempDir())
	path := d.path("control.key")
	l, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	old := endpoint{Addr: l.Addr().String(), Token: strings.Repeat("A", 40)}
	if err := identity.Write(path, old); err != nil {
		t.Fatal(err)
	}
	if busy, err := d.legacyRunning(); !busy || err != nil {
		t.Fatalf("legacy endpoint: busy=%v err=%v", busy, err)
	}
	if a, err := d.local(); err == nil {
		a.close()
		t.Fatal("replaced live legacy endpoint")
	}
	if ep, err := identity.Read[endpoint](path); err != nil || ep != old {
		t.Fatal("legacy endpoint changed")
	}
	if err := l.Close(); err != nil {
		t.Fatal(err)
	}
	a, err := d.local()
	if err != nil {
		t.Fatal(err)
	}
	if err := identity.Write(path, old); err != nil {
		a.close()
		t.Fatal(err)
	}
	a.close()
	if ep, err := identity.Read[endpoint](path); err != nil || ep != old {
		t.Fatal("shutdown removed another endpoint")
	}
	next, err := d.local()
	if err != nil {
		t.Fatal(err)
	}
	next.close()
	if _, err := os.Stat(path); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("shutdown did not remove owned endpoint: %v", err)
	}
}

func TestInvalidLegacyEndpointBlocksLaunch(t *testing.T) {
	d := profile(t.TempDir())
	path := d.path("control.key")
	for _, raw := range []string{"{", "{}", `{"Addr":"127.0.0.1:0","Token":"abcdefghijklmnopqrstuvwxyz0123456789"}`, `{"Addr":"10.66.0.2:1234","Token":"abcdefghijklmnopqrstuvwxyz0123456789"}`} {
		if err := os.WriteFile(path, []byte(raw), 0600); err != nil {
			t.Fatal(err)
		}
		if a, err := d.local(); err == nil {
			a.close()
			t.Fatal("claimed profile with unreadable control file")
		}
		if b, err := os.ReadFile(path); err != nil || string(b) != raw {
			t.Fatal("invalid control file was modified")
		}
		if busy, err := instancelock.Busy(string(d)); busy || err != nil {
			t.Fatalf("startup leaked lock: busy=%v err=%v", busy, err)
		}
	}
}
