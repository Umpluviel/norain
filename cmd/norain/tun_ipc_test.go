package main

import (
	"context"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"os"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"norain.local/norain/internal/app"
	"norain.local/norain/internal/identity"
	"norain.local/norain/internal/instancelock"
	"norain.local/norain/internal/multitun"
	"norain.local/norain/internal/network"
)

func TestSharedPortVerifiesLocalProcessAndLock(t *testing.T) {
	d, k, r := testOwner(t)
	var calls atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		calls.Add(1)
		if req.URL.Path != "/mesh-tun" || req.Method != "POST" {
			t.Error("shared port followed redirect or used wrong method")
		}
		http.Redirect(w, req, "/elsewhere", http.StatusTemporaryRedirect)
	}))
	defer srv.Close()
	ep := endpoint{PID: os.Getpid(), Addr: srv.Listener.Addr().String(), CoreVersion: version, Token: strings.Repeat("T", 44)}
	check := func(want int32) {
		t.Helper()
		if err := identity.Write(d.path("control.key"), ep); err != nil {
			t.Fatal(err)
		}
		if conn, err := d.connectSharedPort(t.Context(), k.Device.ID(), r.Members[0].IP, r.Signature); err == nil {
			conn.Close()
			t.Fatal("unverified endpoint accepted")
		} else if strings.Contains(err.Error(), ep.Token) {
			t.Fatal("control secret in diagnostics")
		}
		if got := calls.Load(); got != want {
			t.Fatalf("got %d requests, want %d", got, want)
		}
	}
	check(0) // No core lock.
	lock, err := instancelock.Acquire(string(d))
	if err != nil {
		t.Fatal(err)
	}
	defer lock.Close()
	ep.PID++
	check(0)
	ep.PID--
	ep.CoreVersion = "3.3.0"
	check(0)
	ep.CoreVersion = version
	check(1) // Reject redirects.
}

func TestSharedPortKeepsFirstBufferedFrame(t *testing.T) {
	d, k, r := testOwner(t)
	lock, err := instancelock.Acquire(string(d))
	if err != nil {
		t.Fatal(err)
	}
	defer lock.Close()
	frame := strings.Repeat("P", 28)
	token := strings.Repeat("B", 44)
	ip := r.Members[0].IP
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		if req.Header.Get("Authorization") != "Bearer "+token ||
			req.Header.Get("Norain-IP") != ip.String() || req.Header.Get("Norain-Device") != k.Device.ID() {
			http.Error(w, "incorrect request", http.StatusBadRequest)
			return
		}
		c, _, err := http.NewResponseController(w).Hijack()
		if err != nil {
			t.Error(err)
			return
		}
		defer c.Close()
		_, err = io.WriteString(c, "HTTP/1.1 101 Switching Protocols\r\nConnection: Upgrade\r\nUpgrade: norain-mesh/1\r\n\r\n\x00\x1c"+frame)
		if err != nil {
			t.Error(err)
		}
	}))
	defer srv.Close()
	ep := endpoint{PID: os.Getpid(), Addr: srv.Listener.Addr().String(), CoreVersion: version, Token: token}
	if err := identity.Write(d.path("control.key"), ep); err != nil {
		t.Fatal(err)
	}
	c, err := d.connectSharedPort(t.Context(), k.Device.ID(), ip, r.Signature)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	if got, err := multitun.ReadPacket(c); err != nil || string(got) != frame {
		t.Fatal("lost bytes after upgrade", err)
	}
}

func TestSharedPortAuthenticatedLifetime(t *testing.T) {
	d, k, r := testOwner(t)
	ip := r.Members[0].IP
	id := k.Device.ID()
	admin, err := d.local()
	if err != nil {
		t.Fatal(err)
	}
	defer admin.close()
	n, err := network.Start(t.Context(), k, r, network.Options{Loopback: true, Family: "4"})
	if err != nil {
		t.Fatal(err)
	}
	defer n.Close()
	lifetime, shutdown := context.WithCancel(t.Context())
	defer shutdown()
	rt, err := app.New(lifetime, n, r, string(d))
	if err != nil {
		t.Fatal(err)
	}
	defer rt.Close()
	deny := func(device string, address netip.Addr) {
		t.Helper()
		if c, err := d.connectSharedPort(t.Context(), device, address, r.Signature); err == nil {
			c.Close()
			t.Fatal("unexpected attachment")
		}
	}
	deny(id, ip) // Initialization in progress.
	admin.active.Store(rt)
	defer admin.active.Store(nil)
	if c, err := d.connectSharedPort(t.Context(), id, ip, make([]byte, 64)); err == nil {
		c.Close()
		t.Fatal("attached to a different signed roster")
	}
	deny(strings.Repeat("0", 64), ip)
	deny(id, ip.Next())
	deny(id, netip.MustParseAddr("198.19.1.1"))
	changed := admin.endpoint
	changed.Token = strings.Repeat("A", 44)
	if err := identity.Write(d.path("control.key"), changed); err != nil {
		t.Fatal(err)
	}
	deny(id, ip)
	if err := identity.Write(d.path("control.key"), admin.endpoint); err != nil {
		t.Fatal(err)
	}
	open := func(ctx context.Context) net.Conn {
		t.Helper()
		var last error
		for limit := time.Now().Add(3 * time.Second); time.Now().Before(limit); {
			c, err := d.connectSharedPort(ctx, id, ip, r.Signature)
			if err == nil {
				return c
			}
			last = err
			time.Sleep(20 * time.Millisecond)
		}
		t.Fatal(last)
		return nil
	}
	closed := func(c net.Conn) {
		t.Helper()
		c.SetReadDeadline(time.Now().Add(3 * time.Second))
		_, err := c.Read(make([]byte, 1))
		if err == nil || errors.Is(err, os.ErrDeadlineExceeded) {
			t.Fatal("shared IPC remained open", err)
		}
	}
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	c := open(ctx)
	defer c.Close()
	deny(id, ip) // Only one broker at a time.
	cancel()
	closed(c)
	bad := open(t.Context())
	defer bad.Close()
	if _, err := io.WriteString(bad, "\x00\x10"); err != nil {
		t.Fatal(err)
	}
	closed(bad)
	next := open(t.Context())
	defer next.Close()
	admin.active.Store(nil)
	shutdown()
	closed(next)
}
