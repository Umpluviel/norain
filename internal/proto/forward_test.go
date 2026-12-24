package proto

import (
	"bufio"
	"context"
	"fmt"
	"io"
	"net"
	"strings"
	"testing"
	"time"
)

func TestServeForwardStopsPromptlyWithIdleConn(t *testing.T) {
	echoAddr, stopEcho := startTCPEcho(t)
	defer stopEcho()

	_, proxyAddr, stopProxy := startServer(t, Options{
		Protocol: ProtocolHTTP,
		Listen:   "127.0.0.1:0",
		Allow:    []string{echoAddr},
	})
	defer stopProxy()

	ctx, cancel := context.WithCancel(context.Background())
	ready := make(chan string, 1)
	done := make(chan error, 1)
	go func() {
		done <- ServeForward(ctx, ForwardOptions{
			Listen:         "127.0.0.1:0",
			RemoteProtocol: ProtocolHTTP,
			RemoteEndpoint: proxyAddr,
		}, func(addr string) {
			ready <- addr
		})
	}()

	var fwdAddr string
	select {
	case fwdAddr = <-ready:
	case err := <-done:
		t.Fatalf("ServeForward exited before ready: %v", err)
	case <-time.After(3 * time.Second):
		t.Fatal("timed out waiting for ServeForward ready")
	}

	// Establish a forwarded HTTP CONNECT tunnel and verify traffic flows,
	// then leave the client connection open and idle.
	clientConn, err := net.DialTimeout("tcp4", fwdAddr, 2*time.Second)
	if err != nil {
		t.Fatalf("dial forwarder: %v", err)
	}
	defer clientConn.Close()

	req := fmt.Sprintf("CONNECT %s HTTP/1.1\r\nHost: %s\r\n\r\n", echoAddr, echoAddr)
	if _, err := io.WriteString(clientConn, req); err != nil {
		t.Fatalf("write CONNECT: %v", err)
	}
	br := bufio.NewReader(clientConn)
	statusLine, err := br.ReadString('\n')
	if err != nil || !strings.Contains(statusLine, "200") {
		t.Fatalf("unexpected CONNECT status: %q (err=%v)", statusLine, err)
	}
	for {
		line, err := br.ReadString('\n')
		if err != nil {
			t.Fatalf("read CONNECT headers: %v", err)
		}
		if line == "\r\n" {
			break
		}
	}

	// Exchange one payload to confirm bidirectional io.Copy is active.
	payload := "ping-idle"
	if _, err := io.WriteString(clientConn, payload); err != nil {
		t.Fatalf("write payload: %v", err)
	}
	got := make([]byte, len(payload))
	if _, err := io.ReadFull(br, got); err != nil {
		t.Fatalf("read echoed payload: %v", err)
	}
	if string(got) != payload {
		t.Fatalf("echo mismatch: got %q want %q", string(got), payload)
	}

	// Cancel context while clientConn remains open and idle.
	start := time.Now()
	cancel()

	select {
	case err := <-done:
		if err != nil {
			t.Fatalf("ServeForward returned error: %v", err)
		}
	case <-time.After(2 * time.Second):
		t.Fatalf("ServeForward hung shutting down with active idle connection (>2s)")
	}
	if elapsed := time.Since(start); elapsed > 2*time.Second {
		t.Fatalf("ServeForward shutdown took too long: %s", elapsed)
	}
}
