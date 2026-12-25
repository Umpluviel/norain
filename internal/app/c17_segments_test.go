//go:build norain_crosshost

package app

import (
	"context"
	"fmt"
	"net"
	"net/http"
	"net/http/httptrace"
	"os"
	"runtime"
	"sync/atomic"
	"testing"
	"time"
)

// No payload, certificate, address or stack frame is logged. Only writes
// after the proxy handshake are relevant to the tunnel counters.
type c17Trace struct {
	tls            atomic.Bool
	writes, notify atomic.Uint64
}
type c17Meter struct {
	net.Conn
	tracker *c17Trace
}

func (c c17Meter) Write(p []byte) (int, error) {
	n, err := c.Conn.Write(p)
	if n > 0 && c.tracker.tls.Load() {
		c.tracker.writes.Add(uint64(n))
		var pc [32]uintptr
		frames := runtime.CallersFrames(pc[:runtime.Callers(2, pc[:])])
		for {
			f, more := frames.Next()
			if f.Function == "crypto/tls.(*Conn).closeNotify" {
				c.tracker.notify.Add(uint64(n))
				break
			}
			if !more {
				break
			}
		}
	}
	return n, err
}
func (s *c17Trace) track(tr *http.Transport, req *http.Request) *http.Request {
	tr.DialContext = func(ctx context.Context, network, address string) (net.Conn, error) {
		c, e := new(net.Dialer).DialContext(ctx, network, address)
		if e != nil {
			return nil, e
		}
		return c17Meter{c, s}, nil
	}
	return req.WithContext(httptrace.WithClientTrace(req.Context(), &httptrace.ClientTrace{TLSHandshakeStart: func() { s.tls.Store(true) }}))
}

type c17Segment struct {
	id                string
	active, connected int
	minTx, minRx      uint64
}

var c17Segments = []c17Segment{
	{"01-open", 1, 1, 32768, 32774}, {"02-open", 2, 2, 32768, 32774},
	{"01-close", 1, 2, 0, 0}, {"02-close", 0, 2, 0, 0},
	{"03-chat", 0, 3, 1, 1}, {"04-open", 1, 4, 1, 5}, {"04-revoke", 0, 4, 0, 0}, {"05-restored", 0, 5, 32768, 32774},
}

type c17Counts [4]uint64

func (c c17Counts) check(t *testing.T, prev c17Counts, phase c17Segment, trace *c17Trace) {
	t.Helper()
	var delta c17Counts
	for i := range c {
		if c[i] < prev[i] {
			t.Fatal("counter decreased", phase.id)
		}
		delta[i] = c[i] - prev[i]
		if delta[i] < []uint64{phase.minTx, phase.minRx}[i%2] {
			t.Fatal("missing application data", phase.id, delta)
		}
	}
	fmt.Fprintf(os.Stderr, "C17 segment=%s client_tx=%d client_rx=%d exit_in=%d exit_out=%d difference_tx=%d difference_rx=%d tls_write_total=%d tls_close_notify_total=%d\n", phase.id, delta[0], delta[1], delta[2], delta[3], int64(delta[0])-int64(delta[2]), int64(delta[1])-int64(delta[3]), trace.writes.Load(), trace.notify.Load())
	// Compare the new flow independently of any preceding shutdown residual.
	if phase.minTx > 0 && phase.active > 0 && (delta[0] != delta[2] || delta[1] != delta[3] || delta[0] != trace.writes.Load()) {
		t.Fatal("active accounting mismatch", phase.id, delta)
	}
}

// Rehearse the exact cross-host stages over an in-memory control pipe and
// disposable loopback sockets. No external node or shell login is required.
func TestC17SegmentAccounting(t *testing.T) {
	t.Setenv("NORAIN_C17_SAME_HOST", "1")
	a, b := net.Pipe()
	defer a.Close()
	defer b.Close()
	_ = a.SetDeadline(time.Now().Add(time.Minute))
	_ = b.SetDeadline(time.Now().Add(time.Minute))
	wire := func(c net.Conn) *c17Wire {
		w := &c17Wire{control: make(chan c17Frame, 8), input: c, output: c}
		go w.receive()
		return w
	}
	left, right := wire(a), wire(b)
	done := make(chan struct{})
	go func() {
		defer close(done)
		t.Run("exit", func(t *testing.T) { defer b.Close(); c17RemoteServer(t, right) })
	}()
	defer func() { a.Close(); <-done }()
	t.Run("client", func(t *testing.T) { c17RemoteClient(t, left) })
}
