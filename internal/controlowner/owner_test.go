package controlowner

import (
	"bufio"
	"context"
	"fmt"
	"io"
	"net"
	"os"
	"os/exec"
	"testing"
	"time"
)

func TestRejectInvalidEndpoint(t *testing.T) {
	for _, addr := range []string{
		"", "localhost:1", "127.0.0.1:0", "127.0.0.1:01", "127.0.0.1:65536",
		"127.0.0.2:123", "0.0.0.0:123", "[::1]:123", "[::ffff:127.0.0.1]:123",
		"10.66.0.1:123", "127.0.0.1:123/path",
	} {
		if pid, err := PID(addr); pid != 0 || err == nil {
			t.Errorf("accepted %q, pid %d", addr, pid)
		}
	}
}

func TestListenerLifecycle(t *testing.T) {
	l, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	addr := l.Addr().String()
	if got, err := PID(addr); err != nil || got != os.Getpid() {
		t.Fatalf("local listener: got pid %d, want %d: %v", got, os.Getpid(), err)
	}
	if err = l.Close(); err != nil {
		t.Fatal(err)
	}
	if got, err := PID(addr); got != 0 || err == nil {
		t.Fatal("accepted closed listener")
	}
}

func TestOtherProcess(t *testing.T) {
	if os.Getenv("NORAIN_OWNER_TEST_CHILD") == "yes" {
		l, err := net.Listen("tcp4", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		defer l.Close()
		fmt.Println(l.Addr())
		_, _ = io.Copy(io.Discard, os.Stdin)
		return
	}
	ctx, cancel := context.WithTimeout(t.Context(), 20*time.Second)
	defer cancel()
	child := exec.CommandContext(ctx, os.Args[0], "-test.run=^TestOtherProcess$")
	child.Env = append(os.Environ(), "NORAIN_OWNER_TEST_CHILD=yes")
	in, err := child.StdinPipe()
	if err != nil {
		t.Fatal(err)
	}
	out, err := child.StdoutPipe()
	if err != nil {
		t.Fatal(err)
	}
	if err := child.Start(); err != nil {
		t.Fatal(err)
	}
	s := bufio.NewScanner(out)
	s.Scan()
	pid, err := PID(s.Text())
	in.Close()
	if err := child.Wait(); err != nil {
		t.Fatal(err)
	}
	if err != nil || pid != child.Process.Pid {
		t.Fatalf("child listener: got pid %d, want %d: %v", pid, child.Process.Pid, err)
	}
}
