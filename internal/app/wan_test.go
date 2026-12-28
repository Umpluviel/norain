package app

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"testing"
	"time"

	"norain.local/norain/internal/identity"
	"norain.local/norain/internal/network"
)

// Only run with a fresh profile and a dedicated, consenting test receiver.
// The test performs a TLS GET via the virtual exit and restarts mid-transfer.
func TestWANApplications(t *testing.T) {
	dir := os.Getenv("NORAIN_TEST_APPS")
	if dir == "" {
		t.Skip("set NORAIN_TEST_APPS for a dedicated outbound test profile")
	}
	k, e := identity.Read[identity.Keys](filepath.Join(dir, "device.key"))
	if e != nil {
		t.Fatal(e)
	}
	r, e := identity.Read[identity.Roster](filepath.Join(dir, "network.nri"))
	if e != nil {
		t.Fatal(e)
	}
	peer := r.Members[0]
	var n *network.Node
	var a *Runtime
	start := func() {
		n, e = network.Start(t.Context(), k, r, network.Options{Family: "4"})
		if e != nil {
			t.Fatal(e)
		}
		a, e = New(t.Context(), n, r, dir)
		if e != nil {
			t.Fatal(e)
		}
	}
	cleanup := func() {
		if a != nil {
			a.Close()
			a = nil
		}
		if n != nil {
			n.Close()
			n = nil
		}
	}
	defer cleanup()
	start()
	until := time.Now().Add(25 * time.Second)
	for time.Now().Before(until) {
		if _, ok := a.lookup(peer.ID()); ok {
			break
		}
		time.Sleep(250 * time.Millisecond)
	}
	x, ok := a.lookup(peer.ID())
	if !ok {
		t.Fatalf("exit unavailable: %+v", n.Status())
	}
	client := http.Client{Timeout: 30 * time.Second, Transport: &http.Transport{DisableKeepAlives: true, DialContext: func(ctx context.Context, _, addr string) (net.Conn, error) { return x.Dial(ctx, n.Tunnel, "tcp", addr) }}}
	res, e := client.Get("https://example.com/")
	if e != nil {
		t.Fatal(e)
	}
	size, e := io.Copy(io.Discard, res.Body)
	res.Body.Close()
	if e != nil || size == 0 || res.StatusCode != 200 {
		t.Fatalf("HTTPS %d %v", res.StatusCode, e)
	}
	t.Log("TLS via SOCKS5 exit", res.StatusCode, size, "bytes")
	src := filepath.Join(t.TempDir(), "payload.bin")
	data := make([]byte, 3<<20)
	rand.Read(data)
	if e = os.WriteFile(src, data, 0600); e != nil {
		t.Fatal(e)
	}
	id, e := a.files.Send(peer, []string{src})
	if e != nil {
		t.Fatal(e)
	}
	t.Logf("sha256=%x", sha256.Sum256(data))
	restarted := false
	deadline := time.Now().Add(150 * time.Second)
	for time.Now().Before(deadline) {
		for _, j := range a.files.List() {
			if j.ID != id {
				continue
			}
			if j.State == "failed" || j.State == "rejected" {
				t.Fatal(j.Error, j.State)
			}
			if !restarted && j.Done > 0 && j.Done < j.Total {
				t.Log("shutting down sender at committed offset", j.Done)
				cleanup()
				time.Sleep(time.Second)
				start()
				restarted = true
				break
			}
			if j.State == "completed" {
				if !restarted || j.Done != j.Total {
					t.Fatal("restart or final offset not verified")
				}
				t.Log(fmt.Sprintf("resumed and completed %d bytes", j.Done))
				return
			}
		}
		time.Sleep(50 * time.Millisecond)
	}
	t.Fatalf("timeout: %+v", a.files.List())
}
