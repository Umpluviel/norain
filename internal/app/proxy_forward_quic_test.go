package app

import (
	"bytes"
	"context"
	"fmt"
	"io"
	"net"
	"path/filepath"
	"testing"
	"time"

	"norain.local/norain/internal/nrp"
	"norain.local/norain/internal/proto"
)

// Verify QUIC against an independently counted TCP origin. Even a working
// TCP exit with an active grant must not be used when QUIC is unavailable.
func TestForwardQUICStreams(t *testing.T) {
	t.Run("no-fallback", func(t *testing.T) { checkForwardStreams(t, "quic", false) })
	t.Run("reliable-stream", func(t *testing.T) { checkForwardStreams(t, "quic", true) })
}

func TestForwardTransportModes(t *testing.T) {
	for _, mode := range []string{"auto", "udp"} {
		for _, enabled := range []bool{true, false} {
			t.Run(fmt.Sprintf("%s/quic=%t", mode, enabled), func(t *testing.T) { checkForwardStreams(t, mode, enabled) })
		}
	}
}

func TestForwardTCPReverseHalfClose(t *testing.T) {
	checkForwardStreams(t, "tcp", false)
}

func checkForwardStreams(t *testing.T, transport string, enableQUIC bool) {
	enabled := transport == "tcp" || enableQUIC || transport == "auto"
	actual := "quic"
	var fallbacks uint64
	if transport == "tcp" || transport == "auto" && !enableQUIC {
		actual = "tcp"
		if transport == "auto" {
			fallbacks = 2
		}
	}
	ctx, cancel := context.WithTimeout(t.Context(), 40*time.Second)
	defer cancel()
	root := filepath.Join(t.TempDir(), "lab")
	run(t, "S1", 0, "lab", "init", "--home", root, "--yes")
	origin, e := net.Listen("tcp4", "127.0.0.1:0")
	if e != nil {
		t.Fatal(e)
	}
	defer origin.Close()
	target := origin.Addr().String()
	server, e := nrp.Load(filepath.Join(root, "S1"))
	if e != nil {
		t.Fatal(e)
	}
	ready := make(chan nrp.Address, 1)
	done := make(chan error, 1)
	options := nrp.ServiceOptions{EnableQUIC: enableQUIC, TCPExit: nrp.TCPPolicy{Allow: map[string][]string{"C1": {target}}}}
	go func() {
		done <- nrp.ServeHostWithOptions(ctx, server, "127.0.0.1", 0, func(a nrp.Address) { ready <- a }, options)
	}()
	var addr nrp.Address
	select {
	case addr = <-ready:
	case err := <-done:
		t.Fatalf("server start: %v", err)
	case <-ctx.Done():
		t.Fatal(ctx.Err())
	}
	defer func() {
		cancel()
		select {
		case e := <-done:
			if e != nil {
				t.Error(e)
			}
		case <-time.After(6 * time.Second):
			t.Error("server shutdown timeout")
		}
	}()
	home := filepath.Join(root, "C1")
	c17Node(t, home, nrp.TCPPolicy{})
	run(t, "C1", 0, "connect", fmt.Sprintf("S1@127.0.0.1:%d", addr.Port), "--home", home)
	grant := run(t, "C1", 0, "client", "S1", "request", "tcp_connect", "--ttl", "120", "--home", home)["grant"].(map[string]any)
	id := grant["id"].(string)
	run(t, "S1", 0, "client", "approve", id, "--home", server.Home)
	fctx, stop := context.WithCancel(ctx)
	defer stop()
	bound := make(chan string, 1)
	ended := make(chan error, 1)
	go func() {
		_, err := serveProxyForward(fctx, "C1", map[string]string{"--home": home, "--protocol": "nrp", "--transport": transport, "--allow": target, "--endpoint": "S1", "--listen": "127.0.0.1:0"}, func(a string) { bound <- a })
		ended <- err
	}()
	var proxy string
	select {
	case proxy = <-bound:
	case err := <-ended:
		t.Fatalf("forward start: %v", err)
	case <-ctx.Done():
		t.Fatal(ctx.Err())
	}
	before, err := readForwardRuntime(filepath.Join(home, "forward-runtime.json"))
	if err != nil || before.Transport != transport || before.Paths["nrp"].Transport != "" {
		t.Fatalf("premature transport: %+v %v", before, err)
	}
	dial := func(protocol string) (net.Conn, error) {
		return proto.Dial(ctx, proto.DialOptions{Protocol: protocol, Endpoint: proxy, Target: target, Timeout: 11 * time.Second})
	}
	upload := bytes.Repeat([]byte("upload\x00"), 9000)
	download := bytes.Repeat([]byte("download\xff"), 11000)
	if !enabled {
		if c, e := dial("http"); e == nil {
			c.Close()
			t.Fatal("fell back to TCP")
		} else if e.Error() != "TARGET_UNAVAILABLE" {
			t.Fatalf("unexpected rejection: %v", e)
		}
	} else {
		for _, scheme := range []string{"http", "socks5"} {
			c, e := dial(scheme)
			if e != nil {
				t.Fatalf("%s: %v", scheme, e)
			}
			defer c.Close()
			deadline := time.Now().Add(6 * time.Second)
			_ = origin.(*net.TCPListener).SetDeadline(deadline)
			peer, e := origin.Accept()
			if e != nil {
				t.Fatal(e)
			}
			defer peer.Close()
			_ = c.SetDeadline(deadline)
			_ = peer.SetDeadline(deadline)
			// The target finishes sending first. Wait for the FIN at the
			// application before writing any of the reverse payload.
			if _, err := peer.Write(download); err != nil {
				t.Fatal(err)
			}
			if err := peer.(*net.TCPConn).CloseWrite(); err != nil {
				t.Fatal(err)
			}
			got, err := io.ReadAll(io.LimitReader(c, int64(len(download)+1)))
			if err != nil || !bytes.Equal(got, download) {
				t.Fatalf("%s response or FIN: %d bytes, %v", scheme, len(got), err)
			}
			if _, err := c.Write(upload); err != nil {
				t.Fatalf("%s upload after EOF: %v", scheme, err)
			}
			if err := c.(*net.TCPConn).CloseWrite(); err != nil {
				t.Fatal(err)
			}
			got, err = io.ReadAll(io.LimitReader(peer, int64(len(upload)+1)))
			if err != nil || !bytes.Equal(got, upload) {
				t.Fatalf("%s upload or FIN after response EOF: %d bytes, %v", scheme, len(got), err)
			}
			_ = c.Close()
			_ = peer.Close()
		}
		run(t, "S1", 0, "client", "revoke", id, "--home", server.Home)
		if c, e := dial("http"); e == nil {
			c.Close()
			t.Fatal("revocation ignored")
		} else if e.Error() != "POLICY_DENIED" {
			t.Fatalf("revocation: %v", e)
		}
	}
	limit := time.Now().Add(5 * time.Second)
	for {
		live, err := readForwardRuntime(filepath.Join(home, "forward-runtime.json"))
		path := live.Paths["nrp"]
		if err != nil {
			t.Fatal(err)
		}
		if live.Paths["direct"].Connected != 0 || live.Paths["upstream"].Connected != 0 {
			t.Fatal("unexpected fallback")
		}
		if !enabled && live.Errors == 1 && path.Connected == 0 && path.Transport == "" && path.LastError != "" {
			break
		}
		if enabled && path.Transport == actual && live.Fallbacks == fallbacks && path.Connected == 2 && live.Denied == 1 && path.Active == 0 && path.BytesSent == uint64(2*len(upload)) && path.BytesReceived == uint64(2*len(download)) {
			break
		}
		if time.Now().After(limit) {
			t.Fatalf("unexpected forward stats: %+v", live)
		}
		time.Sleep(50 * time.Millisecond)
	}
	state := run(t, "S1", 0, "status", "--home", server.Home)["tcp_exit"].(map[string]any)
	if state["quic_enabled"] != enableQUIC {
		t.Fatalf("unexpected exit: %v", state)
	}
	found := false
	for _, entry := range state["transports"].([]any) {
		tr := entry.(map[string]any)
		var sent, received int
		if tr["transport"] == actual {
			found = true
			sent, received = 2*len(upload), 2*len(download)
		}
		if tr["bytes_in"] != float64(sent) || tr["bytes_out"] != float64(received) || tr["active"] != float64(0) {
			t.Fatalf("unexpected transport: %v", tr)
		}
	}
	if found != enabled {
		t.Fatalf("unexpected transports: %v", state)
	}
	stop()
	select {
	case e := <-ended:
		if e != nil {
			t.Fatal(e)
		}
	case <-ctx.Done():
		t.Fatal(ctx.Err())
	}
	if forwardStatus(home)["state"] != "stopped" {
		t.Fatal("stale forward runtime")
	}
}
