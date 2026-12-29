package resourceguard

import (
	"crypto/rand"
	"errors"
	"net"
	"net/netip"
	"os"
	"os/exec"
	"slices"
	"strings"
	"sync"
	"testing"
)

const testScope = "Norain3.Test."

func isolatedKey() string     { return testScope + rand.Text() }
func noConflict(string) error { return nil }

func TestLeaseContention(t *testing.T) {
	key := isolatedKey()
	var wg sync.WaitGroup
	results := make(chan *Lease, 24)
	start := make(chan struct{})
	for i := 0; i < cap(results); i++ {
		wg.Go(func() {
			<-start
			l, err := acquire(key, []string{"Alpha", "Bravo"}[i%2], noConflict)
			if l == nil && !errors.Is(err, ErrBusy) {
				t.Errorf("unexpected lock error %v", err)
			}
			if l != nil {
				results <- l
			}
		})
	}
	close(start)
	wg.Wait()
	close(results)
	if len(results) != 1 {
		t.Errorf("expected exactly one system owner, got %d", len(results))
	}
	for l := range results {
		if err := l.Close(); err != nil {
			t.Fatal(err)
		}
		if err := l.Close(); err != nil {
			t.Fatal(err)
		}
	}
}

func TestLeaseAcrossProfiles(t *testing.T) {
	// Child processes use distinct directories and user-specific settings.
	if key := os.Getenv("NORAIN_TEST_RESOURCE_KEY"); strings.HasPrefix(key, testScope) {
		lease, err := acquire(key, "OtherTun", noConflict)
		if os.Getenv("NORAIN_TEST_RESOURCE_CRASH") == "1" {
			if err != nil {
				t.Fatal(err)
			}
			defer lease.Close()
			os.Exit(23)
		}
		if !errors.Is(err, ErrBusy) {
			t.Fatalf("unexpected second lease: %v", err)
		}
		return
	}
	key := isolatedKey()
	run := func(crash string) error {
		sub := exec.CommandContext(t.Context(), os.Args[0], "-test.run=^TestLeaseAcrossProfiles$")
		sub.Dir = t.TempDir()
		sub.Env = append(os.Environ(), "NORAIN_TEST_RESOURCE_KEY="+key, "NORAIN_TEST_RESOURCE_CRASH="+crash,
			"HOME="+sub.Dir, "USERPROFILE="+sub.Dir, "XDG_RUNTIME_DIR="+sub.Dir, "LOCALAPPDATA="+sub.Dir)
		out, err := sub.CombinedOutput()
		if err != nil && len(out) != 0 {
			t.Log(string(out))
		}
		return err
	}
	first, err := acquire(key, "", noConflict)
	if err != nil {
		t.Fatal(err)
	}
	defer first.Close()
	if err := run("0"); err != nil {
		t.Fatal(err)
	}
	if err := first.Close(); err != nil {
		t.Fatal(err)
	}
	exit, ok := run("1").(*exec.ExitError)
	if !ok || exit.ExitCode() != 23 {
		t.Fatalf("crash helper did not reach simulated crash: %v", exit)
	}
	second, err := acquire(key, "OtherTun", noConflict)
	if err != nil {
		t.Fatal(err)
	}
	if err := second.Close(); err != nil {
		t.Fatal(err)
	}
}

func TestBusyAdapterReleasesLease(t *testing.T) {
	key := isolatedKey()
	_, err := acquire(key, "", func(name string) error {
		if name != "norain3" {
			t.Fatalf("default name %q", name)
		}
		// A down interface with no current address is still owned externally.
		return checkName(name, []net.Interface{{Name: "Norain3"}})
	})
	if !errors.Is(err, ErrBusy) {
		t.Fatal(err)
	}
	if _, err := acquire(key, "../foreign", noConflict); err == nil {
		t.Fatal("accepted invalid adapter name")
	}
	l, err := acquire(key, "OfficeTun", noConflict)
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
}

func TestMeshAndCaptureRoutes(t *testing.T) {
	prefix := netip.MustParsePrefix
	other := []netip.Prefix{prefix("10.0.0.0/8"), prefix("10.66.1.0/24"), prefix("0.0.0.0/0"), prefix("::/0")}
	if err := checkMesh(other); err != nil {
		t.Fatal(err)
	}
	for _, r := range []string{"10.66.0.0/24", "10.66.0.128/25", "10.66.0.77/32", "fd66:6e6f:7261:696e::1/128"} {
		if err := checkMesh([]netip.Prefix{prefix(r)}); !errors.Is(err, ErrBusy) {
			t.Errorf("missed conflict on %s", r)
		}
	}
	capture := []netip.Prefix{prefix("0.0.0.0/1"), prefix("8000::/1")}
	if err := checkCapture(capture, other); err != nil {
		t.Fatal(err)
	}
	for _, p := range capture {
		if err := checkCapture(capture, append(slices.Clone(other), p)); !errors.Is(err, ErrBusy) {
			t.Errorf("missed capture conflict on %s", p)
		}
	}
	if err := checkCapture([]netip.Prefix{capture[0], capture[0]}, nil); err == nil {
		t.Fatal("accepted duplicate capture")
	}
}

func TestListenerOwnership(t *testing.T) {
	const a = "127.0.0.1:40660"
	for _, tt := range []struct {
		udp, relay string
		stun       []string
		ok         bool
	}{
		{"", "", nil, true},
		{a, "127.0.0.2:40660", []string{"[::1]:40660"}, true},
		{a, a, nil, false},
		{a, "", []string{a}, false},
		{"", a, []string{a}, false},
		{"", "", []string{"[::1]:40660", "[0:0:0:0:0:0:0:1]:40660"}, false},
		{"127.0.0.1:0", "", nil, false},
		{"", "", []string{"0.0.0.0:40666"}, false},
		{"", "10.66.0.1:40663", nil, false},
		{"[fd66:6e6f:7261:696e::1]:40661", "", nil, false},
	} {
		if err := ValidateListeners(tt.udp, tt.relay, tt.stun); (err == nil) != tt.ok {
			t.Errorf("%v: %v", tt, err)
		}
	}
}
