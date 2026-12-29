package resourceguard

import (
	"bufio"
	"errors"
	"fmt"
	"net"
	"os"
	"os/exec"
	"strings"
	"syscall"
	"testing"
	"time"

	"golang.org/x/sys/unix"
)

func TestLinuxCapture(t *testing.T) {
	key := isolatedKey()
	if permitted(uint32(os.Geteuid()), int32(os.Getpid())) {
		checkPublished(t, key)
		return
	}
	dev := fakeInterface()
	if _, err := acquireCapture(key, &dev, fakeList); !errors.Is(err, unix.EPERM) {
		t.Fatalf("ordinary user published a capture: %v", err)
	}
}

func TestFakePublisher(t *testing.T) {
	key := os.Getenv("NORAIN_TEST_FORGED_KEY")
	if !strings.HasPrefix(key, testScope) {
		return
	}
	l, err := net.ListenUnix("unix", &net.UnixAddr{Name: "@" + key, Net: "unix"})
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	fmt.Println("READY")
	l.SetDeadline(time.Now().Add(10 * time.Second))
	c, err := l.AcceptUnix()
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	dev := fakeInterface()
	fake := identify(&dev)
	c.Write(fake[:])
}

func verifyGuestCapture(t *testing.T) {
	key := isolatedKey()
	dev := fakeInterface()
	lease, err := acquireCapture(key, &dev, fakeList)
	if err != nil {
		t.Fatal(err)
	}
	defer lease.Close()
	child := func(test, env string) *exec.Cmd {
		cmd := exec.CommandContext(t.Context(), os.Args[0], "-test.run=^"+test+"$")
		cmd.Env = []string{env + "=" + key}
		cmd.SysProcAttr = &syscall.SysProcAttr{Credential: &syscall.Credential{Uid: 65534, Gid: 65534}}
		return cmd
	}
	if out, err := child("TestCaptureChild", "NORAIN_TEST_CAPTURE_KEY").CombinedOutput(); err != nil {
		t.Fatalf("low-privilege read failed: %v %s", err, out)
	}
	if err := lease.Close(); err != nil {
		t.Fatal(err)
	}
	fake := child("TestFakePublisher", "NORAIN_TEST_FORGED_KEY")
	stdout, err := fake.StdoutPipe()
	if err != nil {
		t.Fatal(err)
	}
	if err = fake.Start(); err != nil {
		t.Fatal(err)
	}
	status, err := bufio.NewReader(stdout).ReadString('\n')
	if err != nil || status != "READY\n" {
		_ = fake.Wait()
		t.Fatal("fake publisher did not bind", status, err)
	}
	found, err := captureInterface(key, fakeList)
	if wait := fake.Wait(); wait != nil {
		t.Fatal(wait)
	}
	if found != nil || !errors.Is(err, ErrCapture) {
		t.Fatalf("accepted forged interface %v: %v", found, err)
	}
}
