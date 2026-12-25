//go:build norain_crosshost

package app

import (
	"bytes"
	"io"
	"net"
	"testing"
	"time"
)

// Two independent stdio adapters, two TCP endpoints and no SSH dependency.
// The second writer waits for EOF before writing any response.
func TestC17WireHalfClose(t *testing.T) {
	for _, first := range []string{"caller", "origin"} {
		t.Run(first, func(t *testing.T) {
			abIn, abOut := io.Pipe()
			baIn, baOut := io.Pipe()
			a := &c17Wire{input: baIn, output: abOut, control: make(chan c17Frame, 1)}
			b := &c17Wire{input: abIn, output: baOut, control: make(chan c17Frame, 1)}
			go a.receive()
			go b.receive()
			t.Cleanup(func() {
				abOut.Close()
				baOut.Close()
				abIn.Close()
				baIn.Close()
				for _, w := range []*c17Wire{a, b} {
					select {
					case <-w.control:
					case <-time.After(2 * time.Second):
						t.Error("adapter did not exit")
					}
				}
			})
			origin, e := net.ListenTCP("tcp4", &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1)})
			if e != nil {
				t.Fatal(e)
			}
			defer origin.Close()
			b.local.Store(origin.Addr().String())
			entry := a.bridge(t, origin.Addr().String(), 0, 1)
			caller, e := net.DialTimeout("tcp4", entry, 2*time.Second)
			if e != nil {
				t.Fatal(e)
			}
			defer caller.Close()
			deadline := time.Now().Add(5 * time.Second)
			origin.SetDeadline(deadline)
			peer, e := origin.AcceptTCP()
			if e != nil {
				t.Fatal(e)
			}
			defer peer.Close()
			left, right := caller.(*net.TCPConn), peer
			if first == "origin" {
				left, right = right, left
			}
			left.SetDeadline(deadline)
			right.SetDeadline(deadline)
			check := func(from, to *net.TCPConn, data []byte) {
				t.Helper()
				write := make(chan error, 1)
				go func() {
					_, err := from.Write(data)
					if err == nil {
						err = from.CloseWrite()
					}
					write <- err
				}()
				got, err := io.ReadAll(io.LimitReader(to, int64(len(data)+1)))
				if err != nil || !bytes.Equal(got, data) {
					t.Fatalf("after FIN got %d of %d bytes, err=%v", len(got), len(data), err)
				}
				if e := <-write; e != nil {
					t.Fatal(e)
				}
			}
			check(left, right, []byte("first direction"))
			check(right, left, bytes.Repeat([]byte("after EOF\x00"), 32768))
			for _, w := range []*c17Wire{a, b} {
				for {
					if _, ok := w.streams.Load(1); !ok {
						break
					}
					if time.Now().After(deadline) {
						t.Fatal("finished stream still registered")
					}
					time.Sleep(time.Millisecond)
				}
			}
		})
	}
}
