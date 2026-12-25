package proto

import (
	"bufio"
	"context"
	"fmt"
	"io"
	"net"
	"testing"
	"time"
)

// An unbuffered pipe fixes the precise point where a non-reading consumer
// blocks forwarding. Shorten only deadlines actually set by the forwarder.
type stalledForwardConn struct {
	net.Conn
	writing chan struct{}
	maxWait time.Duration
}

func (c *stalledForwardConn) Write(p []byte) (int, error) {
	close(c.writing)
	return c.Conn.Write(p)
}

func (c *stalledForwardConn) SetWriteDeadline(d time.Time) error {
	if limit := time.Now().Add(c.maxWait); c.maxWait > 0 && d.After(limit) {
		d = limit
	}
	return c.Conn.SetWriteDeadline(d)
}

func TestForwardStalledDownloadWriteTimeout(t *testing.T) {
	local, app := net.Pipe()
	defer local.Close()
	defer app.Close()
	up, origin := net.Pipe()
	defer up.Close()
	defer origin.Close()
	raw := &stalledForwardConn{Conn: local, writing: make(chan struct{}), maxWait: 100 * time.Millisecond}
	stats := new(ForwardStats)
	done := make(chan struct{})
	go func() {
		defer close(done)
		copyForward(t.Context(), raw, bufio.NewReader(raw), up, stats, &stats.nrp)
	}()
	if err := origin.SetWriteDeadline(time.Now().Add(3 * time.Second)); err != nil {
		t.Fatal(err)
	}
	if _, err := io.WriteString(origin, "unread"); err != nil {
		t.Fatal(err)
	}
	select {
	case <-raw.writing:
	case <-time.After(3 * time.Second):
		t.Fatal("download did not reach local writer")
	}
	// Neither application nor origin closes. A timeout must release both
	// the blocked download and the upload waiting for its first byte.
	select {
	case <-done:
	case <-time.After(2 * time.Second):
		t.Fatal("stalled download prevented forwarding from exiting")
	}
	snap := stats.Snapshot()
	if snap.BytesReceived != 0 || snap.Errors != 1 || snap.LastError != "CHANNEL_FAILED" {
		t.Fatalf("unexpected timeout stats: %+v", snap)
	}
}

func TestForwardStopDuringStalledUpload(t *testing.T) {
	up, origin := net.Pipe()
	defer up.Close()
	defer origin.Close()
	// Keep the full production deadline here. Only stop can release this
	// write during the test's short shutdown window.
	stalled := &stalledForwardConn{Conn: up, writing: make(chan struct{})}
	ctx, stop := context.WithCancel(t.Context())
	defer stop()
	const target = "127.0.0.1:12345"
	stats := new(ForwardStats)
	opt := ForwardOptions{
		Listen: "127.0.0.1:0", RemoteProtocol: "nrp", Stats: stats, Allow: []string{target},
		DialTarget: func(context.Context, string) (net.Conn, error) { return stalled, nil },
	}
	ready, done := make(chan string, 1), make(chan error, 1)
	go func() { done <- ServeForward(ctx, opt, func(addr string) { ready <- addr }) }()
	var addr string
	select {
	case addr = <-ready:
	case err := <-done:
		t.Fatalf("startup: %v", err)
	case <-time.After(3 * time.Second):
		t.Fatal("forwarder not ready")
	}
	app, err := net.DialTimeout("tcp4", addr, 3*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer app.Close()
	if err := app.SetDeadline(time.Now().Add(3 * time.Second)); err != nil {
		t.Fatal(err)
	}
	if _, err := fmt.Fprintf(app, "CONNECT %s HTTP/1.1\r\nHost: %s\r\n\r\nunread", target, target); err != nil {
		t.Fatal(err)
	}
	select {
	case <-stalled.writing:
	case <-time.After(3 * time.Second):
		t.Fatal("upload did not reach stalled upstream")
	}
	stop()
	select {
	case err := <-done:
		if err != nil {
			t.Fatal(err)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("stop did not interrupt the blocked upload")
	}
	snap := stats.Snapshot()
	if snap.Connected != 1 || snap.Active != 0 || snap.BytesSent != 0 || snap.Errors != 0 {
		t.Fatalf("unexpected shutdown stats: %+v", snap)
	}
	if err := origin.SetReadDeadline(time.Now().Add(time.Second)); err != nil && err != io.ErrClosedPipe {
		t.Fatal(err)
	}
	if _, err := origin.Read(make([]byte, 1)); err != io.EOF {
		t.Fatalf("upstream was not closed: %v", err)
	}
}
