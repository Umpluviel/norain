package resourceguard

import (
	"errors"
	"net"
	"os"
	"os/exec"
	"testing"
)

func fakeInterface() net.Interface {
	return net.Interface{Index: 7, Name: "TestEthernet", Flags: net.FlagUp, HardwareAddr: net.HardwareAddr{0x02, 0, 0, 0, 0, 7}}
}
func fakeList() ([]net.Interface, error) { return []net.Interface{fakeInterface()}, nil }

func TestCaptureValidation(t *testing.T) {
	key := isolatedKey()
	dev := fakeInterface()
	id := identify(&dev)
	if got, err := captureInterface(key, fakeList); err != nil || got != nil {
		t.Fatal(got, err)
	}
	if got, err := locate(id, fakeList); err != nil || got.Index != dev.Index {
		t.Fatal(got, err)
	}
	for _, mutate := range []func(*net.Interface){
		func(d *net.Interface) { d.Name = "changed" },
		func(d *net.Interface) { d.Index++ },
		func(d *net.Interface) { d.HardwareAddr[5]++ },
		func(d *net.Interface) { d.Flags = 0 },
		func(d *net.Interface) { d.Flags |= net.FlagLoopback },
	} {
		other := fakeInterface()
		mutate(&other)
		list := func() ([]net.Interface, error) { return []net.Interface{other}, nil }
		if _, err := locate(id, list); !errors.Is(err, ErrCapture) {
			t.Fatalf("trusted stale interface: %v", other)
		}
		if _, err := acquireCapture(key, &dev, list); !errors.Is(err, ErrCapture) {
			t.Fatalf("published stale interface: %v", other)
		}
	}
	if _, err := locate(id, func() ([]net.Interface, error) { return []net.Interface{dev, dev}, nil }); !errors.Is(err, ErrCapture) {
		t.Fatal("ambiguous")
	}
}

func TestCaptureChild(t *testing.T) {
	key := os.Getenv("NORAIN_TEST_CAPTURE_KEY")
	if len(key) <= len(testScope) || key[:len(testScope)] != testScope {
		return
	}
	if os.Getenv("NORAIN_TEST_CAPTURE_CRASH") == "1" {
		dev := fakeInterface()
		lease, err := acquireCapture(key, &dev, fakeList)
		if err != nil {
			t.Fatal(err)
		}
		defer lease.Close()
		os.Exit(24)
	}
	got, err := captureInterface(key, fakeList)
	if err != nil || got == nil || got.Index != 7 {
		t.Fatal(got, err)
	}
}

func checkPublished(t *testing.T, key string) {
	t.Helper()
	dev := fakeInterface()
	lease, err := acquireCapture(key, &dev, fakeList)
	if err != nil {
		t.Fatal(err)
	}
	defer lease.Close()
	if dup, err := acquireCapture(key, &dev, fakeList); !errors.Is(err, ErrBusy) {
		if dup != nil {
			dup.Close()
		}
		t.Fatal("duplicate capture", err)
	}
	if got, err := captureInterface(key, fakeList); err != nil || got == nil || got.Name != dev.Name {
		t.Fatal(got, err)
	}
	sub := exec.CommandContext(t.Context(), os.Args[0], "-test.run=^TestCaptureChild$")
	sub.Env = append(os.Environ(), "NORAIN_TEST_CAPTURE_KEY="+key)
	if out, err := sub.CombinedOutput(); err != nil {
		t.Fatalf("%v: %s", err, out)
	}
	if _, err := captureInterface(key, func() ([]net.Interface, error) { return nil, nil }); !errors.Is(err, ErrCapture) {
		t.Fatal("disappeared", err)
	}
	if err := lease.Close(); err != nil {
		t.Fatal(err)
	}
	if got, err := captureInterface(key, fakeList); got != nil || err != nil {
		t.Fatalf("stale %v %v", got, err)
	}
	crash := exec.CommandContext(t.Context(), os.Args[0], "-test.run=^TestCaptureChild$")
	crash.Env = append(os.Environ(), "NORAIN_TEST_CAPTURE_KEY="+key, "NORAIN_TEST_CAPTURE_CRASH=1")
	exit, ok := crash.Run().(*exec.ExitError)
	if !ok || exit.ExitCode() != 24 {
		t.Fatalf("publisher did not reach abrupt exit: %v", exit)
	}
	if got, err := captureInterface(key, fakeList); got != nil || err != nil {
		t.Fatalf("stale after abrupt exit %v %v", got, err)
	}
	next, err := acquireCapture(key, &dev, fakeList)
	if err != nil {
		t.Fatal(err)
	}
	if err := next.Close(); err != nil {
		t.Fatal(err)
	}
}
