package nlan

import (
	"bytes"
	"io"
	"net"
	"sync"
	"testing"
)

func newTestSessionPair(t *testing.T) (*Session, *Session) {
	t.Helper()
	c1, c2 := net.Pipe()
	const psk = "test-nlan-psk-secret"

	var cliSess, srvSess *Session
	var cliErr, srvErr error
	var wg sync.WaitGroup
	wg.Add(2)
	go func() {
		defer wg.Done()
		cliSess, cliErr = HandshakeClient(c1, psk)
	}()
	go func() {
		defer wg.Done()
		srvSess, srvErr = HandshakeServer(c2, psk)
	}()
	wg.Wait()
	if cliErr != nil {
		t.Fatalf("HandshakeClient: %v", cliErr)
	}
	if srvErr != nil {
		t.Fatalf("HandshakeServer: %v", srvErr)
	}
	t.Cleanup(func() {
		_ = cliSess.Close()
		_ = srvSess.Close()
	})
	return cliSess, srvSess
}

func TestNLANMultiplexedStreamsAndSingleStreamClose(t *testing.T) {
	cliSess, srvSess := newTestSessionPair(t)

	cliS1 := cliSess.OpenStreamConn(OpStreamData, 1)
	cliS2 := cliSess.OpenStreamConn(OpStreamData, 2)
	srvS1 := srvSess.OpenStreamConn(OpStreamData, 1)
	srvS2 := srvSess.OpenStreamConn(OpStreamData, 2)

	// Interleaved writes on stream 1 and stream 2 before reading either stream
	msg1a := []byte("stream1-partA-")
	msg2a := []byte("stream2-partA-")
	msg1b := []byte("stream1-partB")
	msg2b := []byte("stream2-partB")

	var wg sync.WaitGroup
	wg.Add(1)
	go func() {
		defer wg.Done()
		if _, err := cliS1.Write(msg1a); err != nil {
			t.Errorf("cliS1 write A: %v", err)
		}
		if _, err := cliS2.Write(msg2a); err != nil {
			t.Errorf("cliS2 write A: %v", err)
		}
		if _, err := cliS1.Write(msg1b); err != nil {
			t.Errorf("cliS1 write B: %v", err)
		}
		if _, err := cliS2.Write(msg2b); err != nil {
			t.Errorf("cliS2 write B: %v", err)
		}
	}()

	// Read stream 2 first, then stream 1 (verifies frames for stream 1 are queued, not dropped)
	want2 := append(append([]byte(nil), msg2a...), msg2b...)
	got2 := make([]byte, len(want2))
	if _, err := io.ReadFull(srvS2, got2); err != nil {
		t.Fatalf("srvS2 read: %v", err)
	}
	if !bytes.Equal(got2, want2) {
		t.Fatalf("srvS2 got %q, want %q", got2, want2)
	}

	want1 := append(append([]byte(nil), msg1a...), msg1b...)
	got1 := make([]byte, len(want1))
	if _, err := io.ReadFull(srvS1, got1); err != nil {
		t.Fatalf("srvS1 read: %v", err)
	}
	if !bytes.Equal(got1, want1) {
		t.Fatalf("srvS1 got %q, want %q", got1, want1)
	}
	wg.Wait()

	// Closing stream 1 must send FIN to srvS1 without killing stream 2
	if err := cliS1.Close(); err != nil {
		t.Fatalf("cliS1 close: %v", err)
	}
	var eofBuf [8]byte
	if n, err := srvS1.Read(eofBuf[:]); err != io.EOF || n != 0 {
		t.Fatalf("expected srvS1 EOF after cliS1.Close(), got n=%d err=%v", n, err)
	}
	_ = srvS1.Close()

	// Stream 2 must remain fully usable in both directions
	ping := []byte("still-alive-ping")
	pong := []byte("still-alive-pong")
	if _, err := cliS2.Write(ping); err != nil {
		t.Fatalf("cliS2 write after s1 close: %v", err)
	}
	buf := make([]byte, len(ping))
	if _, err := io.ReadFull(srvS2, buf); err != nil {
		t.Fatalf("srvS2 read after s1 close: %v", err)
	}
	if !bytes.Equal(buf, ping) {
		t.Fatalf("srvS2 got %q, want %q", buf, ping)
	}

	if _, err := srvS2.Write(pong); err != nil {
		t.Fatalf("srvS2 write after s1 close: %v", err)
	}
	buf2 := make([]byte, len(pong))
	if _, err := io.ReadFull(cliS2, buf2); err != nil {
		t.Fatalf("cliS2 read after s1 close: %v", err)
	}
	if !bytes.Equal(buf2, pong) {
		t.Fatalf("cliS2 got %q, want %q", buf2, pong)
	}
}
