package proto

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

func TestForwardRecoveryAndPayloadCounts(t *testing.T) {
	target, stop := startTCPEcho(t)
	defer stop()
	var dials atomic.Int32
	stats := new(ForwardStats)
	opt := ForwardOptions{Listen: "127.0.0.1:0", RemoteProtocol: "nrp", Allow: []string{target}, Stats: stats,
		DialTarget: func(ctx context.Context, addr string) (net.Conn, error) {
			if addr != target {
				t.Errorf("unexpected target %q", addr)
				return nil, errors.New("POLICY_DENIED")
			}
			switch dials.Add(1) {
			case 1:
				return nil, errors.New("GRANT_REQUIRED")
			case 2:
				return nil, errors.New("synthetic private diagnostic")
			default:
				return new(net.Dialer).DialContext(ctx, "tcp", addr)
			}
		},
	}
	ctx, cancel := context.WithTimeout(t.Context(), 8*time.Second)
	defer cancel()
	ready, done := make(chan string, 1), make(chan error, 1)
	go func() { done <- ServeForward(ctx, opt, func(bound string) { ready <- bound }) }()
	var addr string
	select {
	case addr = <-ready:
	case err := <-done:
		t.Fatal(err)
	case <-ctx.Done():
		t.Fatal(ctx.Err())
	}
	const payload = "first packet"
	connect := func(target string, want int) {
		t.Helper()
		c, e := net.DialTimeout("tcp", addr, time.Second)
		if e != nil {
			t.Fatal(e)
		}
		defer c.Close()
		_ = c.SetDeadline(time.Now().Add(2 * time.Second))
		// Send application bytes with the initial request to exercise buffered input.
		if _, e = fmt.Fprintf(c, "CONNECT %s HTTP/1.1\r\nHost: %s\r\n\r\n%s", target, target, payload); e != nil {
			t.Fatal(e)
		}
		br := bufio.NewReader(c)
		resp, e := http.ReadResponse(br, &http.Request{Method: "CONNECT"})
		if e != nil {
			t.Fatal(e)
		}
		defer resp.Body.Close()
		if resp.StatusCode != want {
			t.Fatalf("got %d, want %d", resp.StatusCode, want)
		}
		if want == 200 {
			got := make([]byte, len(payload))
			if _, e = io.ReadFull(br, got); e != nil || string(got) != payload {
				t.Fatalf("echo %q, err %v", got, e)
			}
		}
	}
	connect("other.test:443", 403)
	connect(target, 403)
	connect(target, 502)
	connect(target, 200)
	cancel()
	select {
	case err := <-done:
		if err != nil {
			t.Fatal(err)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("shutdown timeout")
	}
	st := stats.Snapshot()
	if st.Accepted != 4 || st.Connected != 1 || st.Reconnects != 1 || st.Active != 0 || st.Denied != 2 || st.Errors != 1 || st.BytesSent != uint64(len(payload)) || st.BytesReceived != st.BytesSent || st.LastError != "TARGET_UNAVAILABLE" || dials.Load() != 3 {
		t.Fatalf("stats %+v, dials %d", st, dials.Load())
	}
}

func TestForwardRefusesInvalidConfiguration(t *testing.T) {
	for _, target := range []string{"", "*.test:80", "test:65536", "user@test:443", "0.0.0.0:1", "bad\r\nname:1"} {
		opt := ForwardOptions{Listen: "127.0.0.1:0", RemoteProtocol: "nrp", DialTarget: func(context.Context, string) (net.Conn, error) { return nil, errors.New("unexpected dial") }}
		if target != "" {
			opt.Allow = []string{target}
		}
		ctx, cancel := context.WithCancel(t.Context())
		err := ServeForward(ctx, opt, func(string) { cancel(); t.Error("unexpected listener") })
		cancel()
		if err == nil || !strings.Contains(err.Error(), "INVALID_ARGUMENT") {
			t.Fatalf("%q: %v", target, err)
		}
	}
}

// When the target half-closes and the application leaves its upload idle,
// cancellation must interrupt the pending read without waiting for expiry.
func TestForwardStopDuringReverseHalfClose(t *testing.T) {
	ln, e := net.Listen("tcp4", "127.0.0.1:0")
	if e != nil {
		t.Fatal(e)
	}
	defer ln.Close()
	target := ln.Addr().String()
	ctx, cancel := context.WithTimeout(t.Context(), 8*time.Second)
	defer cancel()
	ready, done := make(chan string, 1), make(chan error, 1)
	opts := ForwardOptions{Listen: "127.0.0.1:0", RemoteProtocol: "nrp", Allow: []string{target}, Stats: new(ForwardStats), DialTarget: func(c context.Context, addr string) (net.Conn, error) {
		return new(net.Dialer).DialContext(c, "tcp", addr)
	}}
	go func() { done <- ServeForward(ctx, opts, func(addr string) { ready <- addr }) }()
	var addr string
	select {
	case addr = <-ready:
	case err := <-done:
		t.Fatal(err)
	case <-ctx.Done():
		t.Fatal(ctx.Err())
	}
	c, e := Dial(ctx, DialOptions{Protocol: "http", Endpoint: addr, Target: target, Timeout: 3 * time.Second})
	if e != nil {
		t.Fatal(e)
	}
	defer c.Close()
	_ = ln.(*net.TCPListener).SetDeadline(time.Now().Add(2 * time.Second))
	peer, e := ln.Accept()
	if e != nil {
		t.Fatal(e)
	}
	defer peer.Close()
	if e = peer.(*net.TCPConn).CloseWrite(); e != nil {
		t.Fatal(e)
	}
	_ = c.SetReadDeadline(time.Now().Add(2 * time.Second))
	if _, e = c.Read(make([]byte, 1)); e != io.EOF {
		t.Fatalf("missing half-close %v", e)
	}
	if st := opts.Stats.Snapshot(); st.Active != 1 {
		t.Fatalf("upload not active: %+v", st)
	}
	cancel()
	select {
	case e = <-done:
		if e != nil {
			t.Fatal(e)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("shutdown stalled after half-close")
	}
	if st := opts.Stats.Snapshot(); st.Active != 0 || st.Errors != 0 {
		t.Fatalf("shutdown: %+v", st)
	}
}
