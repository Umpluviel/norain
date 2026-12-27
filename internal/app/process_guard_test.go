//go:build linux || windows

package app

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/netip"

	"io"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"sync/atomic"
	"testing"
	"time"

	"norain.local/norain/internal/config"
)

func TestProcessGuard(t *testing.T) {
	if target := os.Getenv("NORAIN_GUARD_FIXTURE"); target != "" {
		ap, err := netip.ParseAddrPort(target)
		a := net.TCPAddrFromAddrPort(ap)
		if err != nil || !ap.Addr().IsLoopback() || !ap.Addr().Is4() {
			t.Fatal("invalid test address")
		}
		c, err := net.DialTCP("tcp4", nil, a)
		if err != nil {
			t.Fatal(err)
		}
		defer c.Close()
		c.SetDeadline(time.Now().Add(30 * time.Second))
		var b [1]byte
		if _, err := io.ReadFull(c, b[:]); err != nil || b[0] != 1 {
			t.Fatal("fixture failed")
		}
		var proxy string
		var port int
		if _, err := fmt.Fscan(c, &proxy, &port); err != nil {
			t.Fatal(err)
		}
		addr, err := netip.ParseAddrPort(proxy)
		if err != nil || !addr.Addr().IsLoopback() {
			t.Fatal("bad proxy")
		}
		routeRequest(t, proxy, "127.0.0.1", port, false, 200)
		return
	}
	l, err := net.ListenTCP("tcp4", &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	path, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(t.Context(), 40*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, path, "-test.run=^TestProcessGuard$", "-test.count=1")
	cmd.Env = []string{"NORAIN_GUARD_FIXTURE=" + l.Addr().String(), "GOMAXPROCS=1"}
	if runtime.GOOS == "windows" {
		cmd.Env = append(cmd.Env, "SystemRoot="+os.Getenv("SystemRoot"))
	}
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	defer func() {
		cancel()
		if cmd.ProcessState == nil {
			cmd.Wait()
		}
	}()
	l.SetDeadline(time.Now().Add(30 * time.Second))
	c, err := l.AcceptTCP()
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	v := config.Defaults()
	v["policy.application"] = filepath.Base(path)
	v["policy.application_pid"] = int64(cmd.Process.Pid)
	fn, err := loadProcessGuard(v)
	if err != nil || fn == nil || !fn(c) {
		if os.Getenv("NORAIN_DISPOSABLE") == "1" {
			t.Skip("INET_DIAG not available in diskless guest; dedicated module-enabled guest must pass")
		}
		t.Fatal("expected local child to own TCP socket, requires a same-user TCP owner lookup")
	}
	v["policy.application"] = "unmatched"
	other, err := loadProcessGuard(v)
	if err == nil && other != nil && other(c) {
		t.Fatal("wrong executable accepted")
	}
	if verifyProcess(c, os.Getpid(), filepath.Base(path)) {
		t.Fatal("accepted server pid")
	}
	root := filepath.Join(t.TempDir(), "lab")
	run(t, "S1", 0, "lab", "init", "--home", root, "--yes")
	var hits atomic.Int32
	origin := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { hits.Add(1); fmt.Fprint(w, "reply "+r.Host) }))
	defer origin.Close()
	ip := origin.Listener.Addr().String()
	host, port, err := net.SplitHostPort(ip)
	if err != nil || host != "127.0.0.1" {
		t.Fatal("origin address")
	}
	v["features.proxy"] = true
	v["policy.default"] = "deny"
	v["policy.application"] = filepath.Base(path)
	v["policy.routes"] = []string{"10 direct 127.0.0.1 " + port + " app:" + filepath.Base(path)}
	cfg := filepath.Join(root, "guard.toml")
	if err := config.SaveTOML(cfg, v); err != nil {
		t.Fatal(err)
	}
	proxy, stop := c17Forward(t, filepath.Join(root, "C1"), ip, map[string]string{"--config": cfg})
	unowned, err := net.DialTimeout("tcp4", proxy, time.Second*3)
	if err != nil {
		t.Fatal(err)
	}
	unowned.SetDeadline(time.Now().Add(3 * time.Second))
	fmt.Fprintf(unowned, "CONNECT %s HTTP/1.1\r\nHost: %s\r\n\r\n", ip, ip)
	var one [1]byte
	n, readErr := unowned.Read(one[:])
	unowned.Close()
	if n != 0 || readErr == nil || hits.Load() != 0 {
		t.Fatal("unauthorized proxy use")
	}
	if _, err := c.Write([]byte{1}); err != nil {
		t.Fatal(err)
	}
	if _, err := fmt.Fprintln(c, proxy, port); err != nil {
		t.Fatal(err)
	}
	if err := cmd.Wait(); err != nil {
		t.Fatal(err)
	}
	stats := stop()
	if stats.Denied != 1 || stats.Connected != 1 || hits.Load() != 1 {
		t.Fatalf("denied=%d connected=%d hits=%d", stats.Denied, stats.Connected, hits.Load())
	}
	t.Log("process proxy denied=1 connected=1 hits=1")
}
