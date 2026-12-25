//go:build hy2interop

package proto

import (
	"bytes"
	"context"
	"debug/buildinfo"
	"fmt"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"sync"
	"testing"
	"time"
)

func hyTestAddress(t *testing.T, network string) string {
	t.Helper()
	if network == "tcp" {
		l, e := net.Listen("tcp4", "127.0.0.1:0")
		if e != nil {
			t.Fatal(e)
		}
		defer l.Close()
		return l.Addr().String()
	}
	l, e := net.ListenPacket("udp4", "127.0.0.1:0")
	if e != nil {
		t.Fatal(e)
	}
	defer l.Close()
	return l.LocalAddr().String()
}

func (h hyLab) cli(t *testing.T, mode, config string) func() {
	t.Helper()
	binary, name := os.Getenv("NORAIN_HY2_TEST_CLIENT"), "norain"
	if mode == "serve" {
		binary, name = os.Getenv("NORAIN_HY2_TEST_SERVER"), "norain-server"
	}
	info, err := buildinfo.ReadFile(binary)
	if !filepath.IsAbs(binary) || err != nil || info.Path != "norain.local/norain/cmd/"+name {
		t.Fatal("build dedicated CLI binaries; see scripts/hy2interop")
	}
	home := t.TempDir()
	files := map[string][]byte{"test.toml": []byte(config), "cert.pem": h.Cert}
	if mode == "serve" {
		files["key.pem"] = h.Key
	}
	for n, b := range files {
		if err := os.WriteFile(filepath.Join(home, n), b, 0600); err != nil {
			t.Fatal(err)
		}
	}
	ctx, cancel := context.WithTimeout(t.Context(), time.Minute)
	cmd := exec.CommandContext(ctx, binary, "hy2", mode, "--config", "test.toml", "--home", home, "--json")
	cmd.Dir = home
	if err := cmd.Start(); err != nil {
		cancel()
		t.Fatal(err)
	}
	stop := sync.OnceFunc(func() { cancel(); _ = cmd.Wait() })
	t.Cleanup(stop)
	return stop
}

func echoThroughCLI(t *testing.T, network, addr string) {
	t.Helper()
	until := time.Now().Add(6 * time.Second)
	for time.Now().Before(until) {
		conn, err := net.DialTimeout(network, addr, 500*time.Millisecond)
		if err == nil {
			_ = conn.SetDeadline(time.Now().Add(time.Second))
			b := hyNonce()
			r := make([]byte, len(b)+1)
			_, we := conn.Write(b)
			n, re := conn.Read(r)
			conn.Close()
			if we == nil && re == nil && bytes.Equal(r[:n], b) {
				return
			}
		}
		time.Sleep(30 * time.Millisecond)
	}
	t.Fatalf("%s forwarding did not return a fresh nonce", network)
}

func TestHY2CLIInterop(t *testing.T) {
	peer := independentPeer(t)
	t.Run("H01", func(t *testing.T) {
		h := testHY(t)
		stop := h.referenceServer(t, peer)
		tcp := hyTestAddress(t, "tcp")
		udp := hyTestAddress(t, "udp")
		for _, item := range []struct{ network, listen, target string }{{"tcp", tcp, h.TCP}, {"udp", udp, h.UDP}} {
			conf := fmt.Sprintf("listen='%s'\nnetwork='%s'\ntarget='%s'\nca='cert.pem'\nuri='hy2://%s@%s/?sni=hy.test&insecure=0'\n", item.listen, item.network, item.target, h.Auth, h.Endpoint)
			h.cli(t, "forward", conf)
			echoThroughCLI(t, item.network, item.listen)
		}
		stop()
		h.referenceServer(t, peer)
		echoThroughCLI(t, "tcp", tcp)
		echoThroughCLI(t, "udp", udp)
	})
	t.Run("H02", func(t *testing.T) {
		h := testHY(t)
		h.Endpoint = hyTestAddress(t, "udp")
		conf := fmt.Sprintf("listen='%s'\nauth='%s'\nallow=['%s','%s']\ncert='cert.pem'\nkey='key.pem'\n", h.Endpoint, h.Auth, h.TCP, h.UDP)
		for range 2 {
			stop := h.cli(t, "serve", conf)
			// Wait for this test process to take ownership of the loopback UDP port.
			until := time.Now().Add(5 * time.Second)
			for {
				c, e := net.ListenPacket("udp4", h.Endpoint)
				if e != nil {
					break
				}
				c.Close()
				if time.Now().After(until) {
					t.Fatal("server did not bind")
				}
				time.Sleep(50 * time.Millisecond)
			}
			h.referenceClient(t, peer, "tcp", "ECHO_OK")
			h.referenceClient(t, peer, "udp", "ECHO_OK")
			stop()
		}
	})
}
