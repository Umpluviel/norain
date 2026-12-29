// The integration test builds the actual command and runs it in independent
// processes. All sockets use loopback. Keys live only in the test directory.
package tests

import (
	"bytes"
	"context"
	"fmt"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"norain.local/norain/internal/identity"
)

func TestIndependentProcesses(t *testing.T) {
	root := t.TempDir()
	exe := filepath.Join(root, "norain.exe")
	build := exec.Command("go", "build", "-o", exe, "../cmd/norain")
	if out, e := build.CombinedOutput(); e != nil {
		t.Fatalf("build: %v %s", e, out)
	}
	dir := func(name string) string { return filepath.Join(root, name) }
	for _, tc := range []struct {
		args []string
		want string
	}{
		{[]string{"version"}, "Norain 3.0.2-dev.2"},
		{[]string{"--version"}, "Norain 3.0.2-dev.2"},
		{[]string{"help", "upgrade"}, "-offline"},
		{[]string{"-help"}, "norain3 [-dir"},
		{[]string{"--help"}, "desktop"},
		{[]string{"proxy", "-help"}, "-mode"},
		{[]string{"file", "send", "-help"}, "接收"},
		{[]string{"help", "network"}, "network"},
		{[]string{"proxy", "explain", "-target", "www.qq.com"}, "国内域名表"},
	} {
		out, e := exec.Command(exe, append([]string{"-dir", dir("no-profile")}, tc.args...)...).CombinedOutput()
		if e != nil || !strings.Contains(string(out), tc.want) {
			t.Fatalf("help/preview %v: %s %v", tc.args, out, e)
		}
	}
	if _, e := os.Stat(dir("no-profile")); !os.IsNotExist(e) {
		t.Fatal("help created a profile")
	}
	ctx, cancel := context.WithTimeout(t.Context(), 45*time.Second)
	defer cancel()
	cmd := func(name string, args ...string) *exec.Cmd {
		return exec.CommandContext(ctx, exe, append([]string{"-dir", dir(name)}, args...)...)
	}
	manage := func(name string, args ...string) {
		t.Helper()
		if out, e := cmd(name, append([]string{"network"}, args...)...).CombinedOutput(); e != nil {
			t.Fatalf("%s: %v %s", name, e, out)
		}
	}
	id := func(name string) string {
		k, e := identity.Read[identity.Keys](filepath.Join(dir(name), "device.key"))
		if e != nil {
			t.Fatal(e)
		}
		return k.Device.ID()
	}
	var listeners []net.Listener
	defer func() {
		for _, l := range listeners {
			l.Close()
		}
	}()
	for _, name := range []string{"A", "B", "C"} {
		l, e := net.Listen("tcp4", "127.0.0.1:0")
		if e != nil {
			t.Fatal(e)
		}
		listeners = append(listeners, l)
		op := "request"
		if name == "A" {
			op = "create"
		}
		manage(name, op, "-name", name, "-addr", l.Addr().String())
		if name != "A" {
			manage("A", "invite", "-file", filepath.Join(dir(name), name+".request"), "-id", id(name))
			manage(name, "join", "-file", filepath.Join(dir("A"), "network.nri"), "-id", id("A"))
		}
	}
	// Installed commands must load the original mesh from an unrelated
	// working directory, with an explicit -dir still taking precedence.
	if err := os.WriteFile(filepath.Join(root, "norain.profile"), []byte(dir("A")+"\n"), 0600); err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"A", "B"} {
		args := []string{"network", "id"}
		if name == "B" {
			args = append([]string{"-dir", dir("B")}, args...)
		}
		check := exec.CommandContext(ctx, exe, args...)
		check.Dir = dir("C")
		if out, err := check.CombinedOutput(); err != nil || !strings.Contains(string(out), id(name)) {
			t.Fatalf("profile selection for %s: %s %v", name, out, err)
		}
	}
	// B only received version 2. It must discover C from A before ping succeeds.
	var processes []*exec.Cmd
	var logs []string
	stop := func(i int) {
		c := processes[i]
		if c.ProcessState == nil {
			_ = c.Process.Kill()
			_ = c.Wait()
		}
	}
	defer func() {
		for i := range processes {
			stop(i)
		}
	}()
	for i, name := range []string{"A", "B", "C"} {
		listeners[i].Close()
		target := []string{"10.66.0.2", "10.66.0.3", "10.66.0.2"}[i]
		c := cmd(name, "up", "-loopback", "-family", "4", "-ping", target)
		path := filepath.Join(dir(name), "run.log")
		logs = append(logs, path)
		f, e := os.Create(path)
		if e != nil {
			t.Fatal(e)
		}
		c.Stdout = f
		c.Stderr = f
		e = c.Start()
		f.Close()
		if e != nil {
			t.Fatal(e)
		}
		processes = append(processes, c)
	}
	replies := func(i int) int { b, _ := os.ReadFile(logs[i]); return bytes.Count(b, []byte("ICMP reply")) }
	wait := func(check func() bool) {
		t.Helper()
		until := time.Now().Add(18 * time.Second)
		for time.Now().Before(until) {
			if check() {
				return
			}
			time.Sleep(150 * time.Millisecond)
		}
		for _, s := range logs {
			raw, _ := os.ReadFile(s)
			t.Log(string(raw[max(0, len(raw)-800):]))
		}
		t.Fatal("timed out waiting for independent CLI processes")
	}
	wait(func() bool { return replies(0) > 0 && replies(1) > 0 && replies(2) > 0 })
	state, e := cmd("B", "status").CombinedOutput()
	if e != nil || !strings.Contains(string(state), "v3") || !strings.Contains(string(state), "direct/udp4") {
		t.Fatal(fmt.Errorf("status %v: %s", e, state))
	}
	t.Log(string(state))
	stop(0)
	x, y := replies(1), replies(2)
	wait(func() bool { return replies(1) >= x+2 && replies(2) >= y+2 })
	t.Log("owner process stopped, B and C each received at least two more virtual ICMP replies")
}
