package proto

import (
	"bytes"
	"context"
	"errors"
	"net"
	"sync/atomic"
	"testing"
	"time"
)

func TestForwardUDPLifecycle(t *testing.T) {
	echo, closeEcho := startUDPEcho(t)
	defer closeEcho()
	stalled := "pending.test:1234"
	direct := "other.test:80"
	stats := new(ForwardStats)
	var calls atomic.Int32
	started, stopped := make(chan struct{}), make(chan struct{})
	opt := ForwardOptions{
		Stats: stats, Listen: "127.0.0.1:0", RemoteProtocol: "nrp", RemoteEndpoint: "S1", Transport: "udp", Allow: []string{echo, stalled},
		DialTarget: func(context.Context, string) (net.Conn, error) {
			t.Error("stream fallback")
			return nil, errors.New("POLICY_DENIED")
		},
		UDPIdle:       500 * time.Millisecond,
		UDPMaxPayload: func(ctx context.Context) (int, error) { return 1100, nil },
		DialUDP: func(ctx context.Context, target string) (net.Conn, error) {
			calls.Add(1)
			switch target {
			case stalled:
				close(started)
				<-ctx.Done()
				close(stopped)
				return nil, ctx.Err()
			case echo:
				return new(net.Dialer).DialContext(ctx, "udp4", echo)
			default:
				t.Error("unauthorized target")
				return nil, errors.New("POLICY_DENIED")
			}
		},
	}
	ctx, cancel := context.WithTimeout(t.Context(), 15*time.Second)
	defer cancel()
	ready, done := make(chan string, 1), make(chan error, 1)
	go func() { done <- ServeForward(ctx, opt, func(addr string) { ready <- addr }) }()
	var addr string
	select {
	case addr = <-ready:
	case e := <-done:
		t.Fatal(e)
	case <-ctx.Done():
		t.Fatal(ctx.Err())
	}
	dial := func() *SOCKS5UDPConn {
		c, e := DialSOCKS5UDP(ctx, DialOptions{Endpoint: addr})
		if e != nil {
			t.Fatal(e)
		}
		return c
	}
	wait := func(check func(UDPStats) bool) UDPStats {
		t.Helper()
		until := time.Now().Add(3 * time.Second)
		for {
			s := stats.Snapshot().UDP
			if check(s) {
				return s
			}
			if time.Now().After(until) {
				t.Fatal(s)
			}
			time.Sleep(5 * time.Millisecond)
		}
	}
	a, b := dial(), dial()
	defer a.Close()
	defer b.Close()
	if e := a.SendTo(stalled, []byte("blocked")); e != nil {
		t.Fatal(e)
	}
	select {
	case <-started:
	case <-time.After(2 * time.Second):
		t.Fatal("missing pending dial")
	}
	roundtrip := func(c *SOCKS5UDPConn, payload []byte) {
		t.Helper()
		if e := c.SendTo(echo, payload); e != nil {
			t.Fatal(e)
		}
		host, got, e := c.RecvFrom(2 * time.Second)
		if e != nil || host != echo || !bytes.Equal(got, payload) {
			t.Fatalf("echo: %v %d", e, len(got))
		}
	}
	roundtrip(a, []byte("one"))
	roundtrip(b, []byte("two"))
	wait(func(s UDPStats) bool { return s.Active == 2 && s.Associations == 2 })
	packet, e := buildSOCKS5UDP(echo, []byte("bad"))
	if e != nil {
		t.Fatal(e)
	}
	// A different source port on the same host cannot inject traffic into
	// an association already pinned by the first accepted packet.
	if _, e = b.udp.WriteToUDP(packet, a.udp.RemoteAddr().(*net.UDPAddr)); e == nil {
		t.Fatal("connected socket accepted alternate address")
	}
	other, e := net.DialUDP("udp4", nil, a.udp.RemoteAddr().(*net.UDPAddr))
	if e != nil {
		t.Fatal(e)
	}
	if _, e = other.Write(packet); e != nil {
		t.Fatal(e)
	}
	other.Close()
	packet[2] = 1
	if _, e = a.udp.Write(packet); e != nil {
		t.Fatal(e)
	}
	if e = a.SendTo(direct, []byte("deny")); e != nil {
		t.Fatal(e)
	}
	if e = a.SendTo(echo, make([]byte, 1101)); e != nil {
		t.Fatal(e)
	}
	got := wait(func(s UDPStats) bool { return s.Dropped == 4 })
	if got.Denied != 2 || got.Errors != 1 || got.PacketsSent != 2 || got.PacketsReceived != 2 {
		t.Fatal(got)
	}
	a.Close()
	select {
	case <-stopped:
	case <-time.After(time.Second):
		t.Fatal("dial leaked after TCP close")
	}
	wait(func(s UDPStats) bool { return s.Active == 0 && s.Associations == 1 })
	roundtrip(b, []byte("again"))
	s := wait(func(s UDPStats) bool { return s.PacketsReceived == 3 })
	if calls.Load() != 4 || s.Connected != 3 || s.Reconnects != 1 || s.BytesSent != 11 || s.BytesReceived != 11 {
		t.Fatal(s)
	}
	cancel()
	select {
	case e := <-done:
		if e != nil {
			t.Fatal(e)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("stop leaked")
	}
	if s := stats.Snapshot().UDP; s.Active != 0 || s.Associations != 0 {
		t.Fatal(s)
	}
}
