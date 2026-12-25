package nrp

import (
	"bytes"
	"context"
	"crypto/tls"
	"encoding/binary"
	"errors"
	"io"
	"net"
	"os"
	"strconv"
	"sync"
	"testing"
	"time"
)

func udpEcho(t *testing.T) string {
	t.Helper()
	ln, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = ln.Close() })
	go func() {
		b := make([]byte, 65536)
		for {
			n, a, err := ln.ReadFromUDP(b)
			if err != nil {
				return
			}
			if _, err = ln.WriteToUDP(b[:n], a); err != nil {
				return
			}
		}
	}()
	return ln.LocalAddr().String()
}

func (l *tcpLab) client(t *testing.T, mode string) *ExitClient {
	t.Helper()
	c, err := NewExitClient(l.nodes["C1"], "S1", mode)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { c.Close() })
	return c
}
func udpRoundTrip(t *testing.T, c net.Conn, b []byte) {
	t.Helper()
	_ = c.SetDeadline(time.Now().Add(3 * time.Second))
	if n, err := c.Write(b); err != nil || n != len(b) {
		t.Fatalf("write %d/%d %v", n, len(b), err)
	}
	recv := make([]byte, MaxUDPPayload)
	n, err := c.Read(recv)
	if err != nil || !bytes.Equal(recv[:n], b) {
		t.Fatalf("read %d/%d %v", n, len(b), err)
	}
	_ = c.SetDeadline(time.Time{})
}
func udpOpen(t *testing.T, x *ExitClient, target string) *packetConn {
	t.Helper()
	c, err := x.DialUDP(t.Context(), target)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { c.Close() })
	return c.(*packetConn)
}
func waitUDPActive(t *testing.T, l *tcpLab, want int) {
	t.Helper()
	deadline := time.Now().Add(3 * time.Second)
	for {
		st := l.call(t, "S1", Object{"action": "status"})["udp_exit"].(Object)
		if st["active"] == float64(want) {
			return
		}
		if time.Now().After(deadline) {
			t.Fatalf("want %d active UDP, got %+v", want, st)
		}
		time.Sleep(10 * time.Millisecond)
	}
}
func TestMuxDatagramAndStreams(t *testing.T) {
	target := udpEcho(t)
	l := newTCPServiceLab(t, ServiceOptions{EnableQUIC: true, TCPExit: TCPPolicy{MaxSessions: 3}, UDPExit: TCPPolicy{Allow: map[string][]string{"C1": {target}}, MaxSessions: 3}})
	x := l.client(t, "auto")
	f, err := x.Capabilities(t.Context())
	if err != nil || !f.Datagram || !f.TCP || !f.QUIC || !f.Multiplex || f.MaxPayload != MaxUDPPayload {
		t.Fatalf("caps %+v %v", f, err)
	}
	grantAction(t, l.nodes, l.addrs, "C1", "S1", "tcp_connect")
	if _, err = x.DialUDP(t.Context(), target); err == nil || err.Error() != "GRANT_REQUIRED" {
		t.Fatalf("UDP without grant: %v", err)
	}
	grant := grantAction(t, l.nodes, l.addrs, "C1", "S1", "udp_connect")
	if _, err = x.DialUDP(t.Context(), "127.0.0.1:1"); err == nil || err.Error() != "POLICY_DENIED" {
		t.Fatalf("wrong target: %v", err)
	}
	a := udpOpen(t, x, target)
	b := udpOpen(t, x, target)
	state := a.m.conn.ConnectionState()
	if state.TLS.NegotiatedProtocol != muxALPN || state.TLS.Version != tls.VersionTLS13 || state.Used0RTT || !state.SupportsDatagrams.Local || !state.SupportsDatagrams.Remote {
		t.Fatal("bad negotiated transport")
	}
	t.Logf("transport=%s version=%v tls=1.3 alpn=%s early=%v datagram_local=%v datagram_remote=%v stream_ids=%d,%d", a.RemoteAddr().Network(), state.Version, state.TLS.NegotiatedProtocol, state.Used0RTT, state.SupportsDatagrams.Local, state.SupportsDatagrams.Remote, a.st.StreamID(), b.st.StreamID())
	if a.m != b.m || a.st.StreamID() == b.st.StreamID() {
		t.Fatal("streams not multiplexed")
	}
	for _, d := range [][]byte{nil, []byte("test"), bytes.Repeat([]byte{23}, MaxUDPPayload)} {
		udpRoundTrip(t, a, d)
	}
	if _, err = a.Write(make([]byte, MaxUDPPayload+1)); err == nil || err.Error() != "DATAGRAM_TOO_LARGE" {
		t.Fatal(err)
	}
	if _, err = x.DialUDP(t.Context(), target); err != nil {
		t.Fatal(err)
	}
	if _, err = x.DialUDP(t.Context(), target); err == nil || err.Error() != "BUSY" {
		t.Fatalf("want BUSY: %v", err)
	}
	c, err := x.DialTCP(t.Context(), l.target)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	if c.(*muxStream).m != a.m {
		t.Fatal("mixed connections")
	}
	_ = l.listener.SetDeadline(time.Now().Add(3 * time.Second))
	up, err := l.listener.AcceptTCP()
	if err != nil {
		t.Fatal(err)
	}
	defer up.Close()
	exchangeTCP(t, c, up, "tcp")
	a.Close()
	// DATAGRAM may overtake a stream FIN. Observe retirement at the receiver
	// before injecting a deliberately late packet for that stream ID.
	waitUDPActive(t, l, 2)
	for _, id := range []uint64{uint64(a.st.StreamID()), 99999} {
		msg := make([]byte, 10)
		binary.BigEndian.PutUint64(msg, id)
		if err := b.m.conn.SendDatagram(msg); err != nil {
			t.Fatal(err)
		}
	}
	udpRoundTrip(t, b, []byte("survives"))
	st := l.call(t, "S1", Object{"action": "status"})
	if st["quic_sessions"] != float64(1) || st["udp_exit"].(Object)["bytes_in"] != float64(MaxUDPPayload+12) {
		t.Fatalf("statistics: %v", st["udp_exit"])
	}
	l.call(t, "S1", Object{"action": "grant_revoke", "id": grant})
	expectTCPClosed(t, b)
	exchangeTCP(t, up, c, "still working")
	if err = up.CloseWrite(); err != nil {
		t.Fatal(err)
	}
	if _, err = io.ReadAll(c); err != nil {
		t.Fatal(err)
	}
	exchangeTCP(t, c, up, "last")
	if err = c.(*muxStream).CloseWrite(); err != nil {
		t.Fatal(err)
	}
	if err = c.Close(); err != nil {
		t.Fatal(err)
	}
	l.status(t, 0)
}
func TestMuxDatagramIsolationAndRecovery(t *testing.T) {
	target := udpEcho(t)
	l := newTCPServiceLab(t, ServiceOptions{EnableQUIC: true, UDPExit: TCPPolicy{Allow: map[string][]string{"C1": {target}}, IdleTimeout: time.Second}})
	grantAction(t, l.nodes, l.addrs, "C1", "S1", "udp_connect")
	x, y := l.client(t, "udp"), l.client(t, "quic")
	a, b := udpOpen(t, x, target), udpOpen(t, y, target)
	if a.st.StreamID() != b.st.StreamID() || a.m == b.m {
		t.Fatal("expected identical stream IDs on different connections")
	}
	_ = a.SetReadDeadline(time.Now().Add(50 * time.Millisecond))
	if _, err := a.Read(make([]byte, 1)); !errors.Is(err, os.ErrDeadlineExceeded) {
		t.Fatal(err)
	}
	udpRoundTrip(t, a, []byte("a"))
	udpRoundTrip(t, b, []byte("b"))
	a.m.close()
	expectTCPClosed(t, a)
	fresh := udpOpen(t, x, target)
	if fresh.m == a.m {
		t.Fatal("reused dead pool")
	}
	udpRoundTrip(t, fresh, []byte("reconnected"))
	udpRoundTrip(t, b, []byte("independent"))
	expectTCPClosed(t, b, fresh)
}
func TestMuxForcedAndAuto(t *testing.T) {
	l := newTCPLab(t, TCPPolicy{MaxSessions: 1})
	grantAction(t, l.nodes, l.addrs, "C1", "S1", "tcp_connect")
	for _, mode := range []string{"tcp", "auto"} {
		x := l.client(t, mode)
		c, err := x.DialTCP(t.Context(), l.target)
		if err != nil {
			t.Fatal(err)
		}
		if c.(interface{ Transport() string }).Transport() != "tcp" {
			t.Fatal("unexpected transport")
		}
		up, err := l.listener.AcceptTCP()
		if err != nil {
			t.Fatal(err)
		}
		exchangeTCP(t, c, up, "tcp")
		c.Close()
		up.Close()
		l.status(t, 0)
	}
	x := l.client(t, "udp")
	ctx, cancel := context.WithTimeout(t.Context(), 500*time.Millisecond)
	defer cancel()
	if _, err := x.DialTCP(ctx, l.target); err == nil {
		t.Fatal("forced UDP used TCP")
	}
}

// Keep TLS reachability while dropping UDP on the same loopback port.
// The node sees the real authenticated capability reply through the bridge.
func TestMuxAutoUnavailableAndLocatorChange(t *testing.T) {
	l := newTCPServiceLab(t, ServiceOptions{EnableQUIC: true, TCPExit: TCPPolicy{MaxSessions: 3}})
	grantAction(t, l.nodes, l.addrs, "C1", "S1", "tcp_connect")
	x := l.client(t, "auto")
	ln, err := net.ListenTCP("tcp4", &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	port := ln.Addr().(*net.TCPAddr).Port
	sink, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: port})
	if err != nil {
		t.Fatal(err)
	}
	defer sink.Close()
	original := l.addrs["S1"].Port
	go func() {
		for {
			c, err := ln.AcceptTCP()
			if err != nil {
				return
			}
			go func() {
				defer c.Close()
				dst, err := net.DialTCP("tcp4", nil, &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1), Port: original})
				if err != nil {
					return
				}
				defer dst.Close()
				go func() { _, _ = io.Copy(dst, c); _ = dst.CloseWrite() }()
				_, _ = io.Copy(c, dst)
			}()
		}
	}()
	for _, v := range []struct {
		port int
		want string
	}{{port, "tcp"}, {original, "quic"}} {
		l.call(t, "C1", Object{"action": "connect", "locator": "S1@" + strconv.Itoa(v.port)})
		ctx, cancel := context.WithTimeout(t.Context(), 8*time.Second)
		c, err := x.DialTCP(ctx, l.target)
		cancel()
		if err != nil {
			t.Fatal(err)
		}
		if got := c.(interface{ Transport() string }).Transport(); got != v.want {
			t.Fatalf("got %s want %s", got, v.want)
		}
		_ = l.listener.SetDeadline(time.Now().Add(2 * time.Second))
		up, err := l.listener.AcceptTCP()
		if err != nil {
			t.Fatal(err)
		}
		exchangeTCP(t, c, up, v.want)
		_ = c.Close()
		_ = up.Close()
		l.status(t, 0)
		t.Logf("auto negotiated=%s", v.want)
	}
}

func TestMuxParallelCloseAndExpiry(t *testing.T) {
	target := udpEcho(t)
	l := newTCPServiceLab(t, ServiceOptions{EnableQUIC: true, UDPExit: TCPPolicy{Allow: map[string][]string{"C1": {target}}, MaxSessions: 2}})
	x := l.client(t, "quic")
	r := l.call(t, "C1", Object{"action": "request_send", "target": "S1", "grant_action": "udp_connect", "ttl_seconds": 3})
	l.call(t, "S1", Object{"action": "grant_approve", "id": r["grant"].(Object)["id"]})
	a, b := udpOpen(t, x, target), udpOpen(t, x, target)
	blocked := make(chan error, 1)
	go func() { _, err := a.Read(make([]byte, 1)); blocked <- err }()
	var wg sync.WaitGroup
	for range 8 {
		wg.Go(func() { a.Close() })
	}
	wg.Wait()
	select {
	case err := <-blocked:
		if !errors.Is(err, net.ErrClosed) {
			t.Fatal(err)
		}
	case <-time.After(time.Second):
		t.Fatal("blocked read")
	}
	waitUDPActive(t, l, 1)
	c := udpOpen(t, x, target)
	if c.st.StreamID() == a.st.StreamID() {
		t.Fatal("reused ID")
	}
	if _, err := a.Write([]byte("old")); !errors.Is(err, net.ErrClosed) {
		t.Fatal(err)
	}
	udpRoundTrip(t, c, []byte("new"))
	expectTCPClosed(t, b, c)
	waitUDPActive(t, l, 0)
	if _, err := x.DialUDP(t.Context(), target); err == nil || err.Error() != "GRANT_REQUIRED" {
		t.Fatalf("expired grant accepted %v", err)
	}
}
