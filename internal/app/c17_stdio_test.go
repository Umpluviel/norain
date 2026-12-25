//go:build norain_crosshost

package app

import (
	"bufio"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"os"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

// Test-only stdio transport. Each direction terminates exclusively at this
// test's freshly started loopback NRP listener. The other side never chooses
// a destination. A separate channel handles the disposable lab's test steps.
type c17Frame struct {
	Kind   string
	Stream int    `json:",omitempty"`
	Body   []byte `json:",omitempty"`
	Port   int    `json:",omitempty"`
	Target string `json:",omitempty"`
	Grant  string `json:",omitempty"`
}

type c17Wire struct {
	input   io.Reader
	output  io.Writer
	writeMu sync.Mutex
	bytes   int
	streams sync.Map
	control chan c17Frame
	local   atomic.Value
	round   int
}

func (w *c17Wire) send(f c17Frame) {
	b, err := json.Marshal(f)
	if err != nil {
		panic("C17 frame encoding")
	}
	w.writeMu.Lock()
	defer w.writeMu.Unlock()
	w.bytes += len(b) + 1
	if w.bytes > 4<<20 {
		panic("C17 transport budget exhausted")
	}
	if _, err := w.output.Write(append(b, '\n')); err != nil {
		return
	}
}

func (w *c17Wire) next(t *testing.T, kind string) c17Frame {
	t.Helper()
	select {
	case f := <-w.control:
		if f.Kind != kind {
			t.Fatalf("expected %s control message", kind)
		}
		return f
	case <-time.After(20 * time.Second):
		t.Fatalf("timeout waiting for %s", kind)
	}
	return c17Frame{}
}

// A local EOF only finishes the direction going to the peer. Keep forwarding
// peer data until its FIN, an abort, or the bounded drain interval expires.
type c17Stream struct {
	*net.TCPConn
	peerDone chan struct{}
	endPeer  sync.Once
}

func (s *c17Stream) stop() {
	_ = s.Close()
	s.endPeer.Do(func() { close(s.peerDone) })
}

func (w *c17Wire) closeStreams() {
	w.streams.Range(func(_, v any) bool { v.(*c17Stream).stop(); return true })
}

func (w *c17Wire) attach(c net.Conn, id int, open bool) {
	s := &c17Stream{TCPConn: c.(*net.TCPConn), peerDone: make(chan struct{})}
	_ = c.SetDeadline(time.Now().Add(45 * time.Second))
	w.streams.Store(id, s)
	if open {
		w.send(c17Frame{Kind: "open", Stream: id})
	}
	go func() {
		defer s.stop()
		defer w.streams.Delete(id)
		buf := make([]byte, 16384)
		for {
			n, err := c.Read(buf)
			if n > 0 {
				w.send(c17Frame{Kind: "data", Stream: id, Body: buf[:n]})
			}
			if err == io.EOF {
				w.send(c17Frame{Kind: "fin", Stream: id})
				select {
				case <-s.peerDone:
				case <-time.After(10 * time.Second):
					w.send(c17Frame{Kind: "abort", Stream: id})
				}
				return
			}
			if err != nil {
				w.send(c17Frame{Kind: "abort", Stream: id})
				return
			}
		}
	}()
}

func (w *c17Wire) bridge(t *testing.T, local string, port, sign int) string {
	t.Helper()
	// During local rehearsal the advertised callback port is already bound
	// by the peer in this same OS network namespace.
	w.local.Store(local)
	t.Cleanup(w.closeStreams)
	base := 100 * w.round
	w.round++
	if port != 0 && os.Getenv("NORAIN_C17_SAME_HOST") == "1" {
		return fmt.Sprintf("127.0.0.1:%d", port)
	}
	listener, err := net.Listen("tcp4", fmt.Sprintf("127.0.0.1:%d", port))
	if err != nil {
		t.Fatal("cannot bind temporary callback port")
	}
	t.Cleanup(func() { listener.Close() })
	go func() {
		for i := 1; i <= 64; i++ {
			c, err := listener.Accept()
			if err != nil {
				return
			}
			w.attach(c, sign*(base+i), true)
		}
	}()
	return listener.Addr().String()
}

func (w *c17Wire) receive() {
	defer close(w.control)
	defer w.closeStreams()
	scan := bufio.NewScanner(io.LimitReader(w.input, 4<<20))
	for scan.Scan() {
		var f c17Frame
		if json.Unmarshal(scan.Bytes(), &f) != nil {
			return
		}
		switch f.Kind {
		case "open":
			target, _ := w.local.Load().(string)
			if target == "" {
				return
			}
			c, err := net.DialTimeout("tcp4", target, 2*time.Second)
			if err != nil {
				return
			}
			w.attach(c, f.Stream, false)
		case "data", "fin", "abort":
			if v, ok := w.streams.Load(f.Stream); ok {
				s := v.(*c17Stream)
				switch f.Kind {
				case "fin":
					s.endPeer.Do(func() {
						_ = s.SetReadDeadline(time.Now().Add(10 * time.Second))
						if err := s.CloseWrite(); err != nil {
							_ = s.Close()
						}
						close(s.peerDone)
					})
				case "abort":
					s.stop()
				case "data":
					if _, err := s.Write(f.Body); err != nil {
						s.stop()
					}
				}
			}
		default:
			w.control <- f
		}
	}
}

// Invoke the two test binaries with -test.run=^TestC17CrossHost$ and no
// verbose output. Stdio is an authenticated, dedicated pipe between peers.
func TestC17CrossHost(t *testing.T) {
	c17PairedTest(t, c17RemoteClient, c17RemoteServer)
}
func TestC03CrossHost(t *testing.T) {
	c17PairedTest(t, c03Windows, c03Linux)
}
func TestC17AndC03CrossHost(t *testing.T) {
	both := func(first, second func(*testing.T, *c17Wire)) func(*testing.T, *c17Wire) {
		return func(t *testing.T, w *c17Wire) {
			if !t.Run("proxy", func(t *testing.T) { first(t, w) }) {
				return
			}
			t.Run("mesh", func(t *testing.T) { second(t, w) })
		}
	}
	c17PairedTest(t, both(c17RemoteClient, c03Windows), both(c17RemoteServer, c03Linux))
}
func c17PairedTest(t *testing.T, windows, linux func(*testing.T, *c17Wire)) {
	role := os.Getenv("NORAIN_C17_TEST_ROLE")
	if role == "" {
		t.Skip("requires paired test processes")
	}
	if testing.Verbose() {
		t.Fatal("stdout reserved for the test protocol")
	}
	w := &c17Wire{control: make(chan c17Frame, 8), input: os.Stdin, output: os.Stdout}
	go w.receive()
	switch role {
	case "server":
		linux(t, w)
	case "client":
		windows(t, w)
	default:
		t.Fatal("invalid test role")
	}
	w.writeMu.Lock()
	fmt.Fprintf(os.Stderr, "C17 %s framed_bytes=%d\n", role, w.bytes)
	w.writeMu.Unlock()
}
