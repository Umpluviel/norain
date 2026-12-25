//go:build hy2interop

package proto

import (
	"bufio"
	"bytes"
	"context"
	"crypto/sha256"
	"debug/buildinfo"
	"encoding/json"
	"io"
	"net"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"
)

func independentPeer(t *testing.T) string {
	t.Helper()
	path := os.Getenv("NORAIN_HY2_TEST_PEER")
	if !filepath.IsAbs(path) {
		t.Fatal("build the dedicated peer in scripts/hy2interop first")
	}
	info, err := buildinfo.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	found := false
	for _, d := range info.Deps {
		if d.Path == "github.com/sagernet/sing-quic" && d.Version == "v0.7.1" && d.Replace == nil {
			found = true
		}
		if strings.Contains(d.Path, "apernet/") || strings.Contains(d.Path, "norain.local") {
			t.Fatal("shared implementation")
		}
	}
	if !found || info.Main.Path != "example.org/p4reference" {
		t.Fatal("expected independent SagerNet peer")
	}
	f, err := os.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	hash := sha256.New()
	if _, err := io.Copy(hash, f); err != nil {
		t.Fatal(err)
	}
	t.Logf("independent SagerNet sing-quic v0.7.1 sha256=%x", hash.Sum(nil))
	return path
}

func (h hyLab) command(ctx context.Context, path string) *exec.Cmd {
	if h.Mode != "serve" {
		h.Key = nil
	}
	b, _ := json.Marshal(h)
	cmd := exec.CommandContext(ctx, path)
	cmd.Stdin = bytes.NewReader(b)
	return cmd
}

func (h *hyLab) referenceServer(t *testing.T, path string) func() {
	t.Helper()
	ctx, cancel := context.WithCancel(t.Context())
	h.Mode = "serve"
	cmd := h.command(ctx, path)
	out, err := cmd.StdoutPipe()
	if err != nil {
		cancel()
		t.Fatal(err)
	}
	if err = cmd.Start(); err != nil {
		cancel()
		t.Fatal(err)
	}
	stop := sync.OnceFunc(func() { cancel(); _ = cmd.Wait() })
	t.Cleanup(stop)
	deadline := time.AfterFunc(8*time.Second, cancel)
	defer deadline.Stop()
	line, err := bufio.NewReader(out).ReadString('\n')
	addr, e := netip.ParseAddrPort(strings.TrimSpace(line))
	if err != nil || e != nil || !addr.Addr().IsLoopback() || addr.Port() == 0 {
		t.Fatal("reference server failed to bind", err)
	}
	if h.Endpoint != "127.0.0.1:0" && h.Endpoint != addr.String() {
		t.Fatal("wrong restart endpoint")
	}
	h.Endpoint = addr.String()
	return stop
}
func (h hyLab) referenceClient(t *testing.T, path, mode, want string) {
	t.Helper()
	ctx, cancel := context.WithTimeout(t.Context(), 8*time.Second)
	defer cancel()
	h.Mode = mode
	h.Nonce = hyNonce()
	raw, e := h.command(ctx, path).Output()
	if ctx.Err() != nil || strings.TrimSpace(string(raw)) != want || (e == nil) != (want == "ECHO_OK") {
		t.Fatalf("peer %s want %s got %q (%v)", mode, want, raw, e)
	}
}

func TestHY2Interop(t *testing.T) {
	path := independentPeer(t)
	t.Run("H01", func(t *testing.T) {
		h := testHY(t)
		stop := h.referenceServer(t, path)
		h.reject(t)
		h.exercise(t)
		stop()
		h.referenceServer(t, path)
		h.exercise(t)
	})
	t.Run("H02", func(t *testing.T) {
		h := testHY(t)
		stop := h.start(t)
		for _, mode := range []string{"tcp", "udp"} {
			t.Run(mode, func(t *testing.T) {
				wrong := h
				wrong.Auth += "x"
				wrong.referenceClient(t, path, mode, "HANDSHAKE")
				wrong = h
				wrong.SNI = "other.test"
				wrong.referenceClient(t, path, mode, "HANDSHAKE")
				wrong = h
				wrong.Cert, _, _ = GenerateTLS([]string{h.SNI}, time.Hour)
				wrong.referenceClient(t, path, mode, "HANDSHAKE")
				h.referenceClient(t, path, mode, "ECHO_OK")
				h.referenceClient(t, path, mode, "ECHO_OK")
			})
		}
		t.Run("unauthorized-target", func(t *testing.T) {
			tcp, e := net.Listen("tcp4", "127.0.0.1:0")
			if e != nil {
				t.Fatal(e)
			}
			defer tcp.Close()
			udp, e := net.ListenPacket("udp4", "127.0.0.1:0")
			if e != nil {
				t.Fatal(e)
			}
			defer udp.Close()
			denied := h
			denied.TCP = tcp.Addr().String()
			denied.UDP = udp.LocalAddr().String()
			denied.referenceClient(t, path, "tcp", "TCP_REPLY")
			denied.referenceClient(t, path, "udp", "UDP_REPLY")
			_ = tcp.(*net.TCPListener).SetDeadline(time.Now().Add(100 * time.Millisecond))
			if c, e := tcp.Accept(); e == nil {
				c.Close()
				t.Fatal("unauthorized TCP connection")
			}
			_ = udp.SetReadDeadline(time.Now().Add(100 * time.Millisecond))
			if _, _, e := udp.ReadFrom(make([]byte, 8)); e == nil {
				t.Fatal("unauthorized UDP")
			}
		})
		stop()
		h.start(t)
		h.referenceClient(t, path, "tcp", "ECHO_OK")
		h.referenceClient(t, path, "udp", "ECHO_OK")
	})
}
