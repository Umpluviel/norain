package nrp

import (
	"bytes"
	"context"
	"crypto/tls"
	"errors"
	"io"
	"net"
	"os"
	"path/filepath"
	"strconv"
	"testing"
	"time"
)

func (l *tcpLab) quicDial(t *testing.T) (*quicExitStream, *net.TCPConn) {
	t.Helper()
	c, err := DialQUIC(t.Context(), l.nodes["C1"], l.addrs["S1"], l.target)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { c.Close() })
	q := c.(*quicExitStream)
	if !q.LocalAddr().(*net.UDPAddr).IP.IsLoopback() {
		t.Fatalf("client socket outside loopback: %v", q.LocalAddr())
	}
	state := q.conn.ConnectionState()
	if q.RemoteAddr().Network() != "udp" || !state.TLS.HandshakeComplete || state.TLS.Version != tls.VersionTLS13 || state.Used0RTT || state.TLS.NegotiatedProtocol != quicExitALPN || len(state.TLS.VerifiedChains) == 0 || state.TLS.PeerCertificates[0].Subject.CommonName != "S1" {
		t.Fatal("QUIC transport did not negotiate the expected identity and ALPN")
	}
	t.Logf("transport=%s version=%v tls=1.3 alpn=%s early=%v", q.RemoteAddr().Network(), state.Version, state.TLS.NegotiatedProtocol, state.Used0RTT)
	l.listener.SetDeadline(time.Now().Add(4 * time.Second))
	up, err := l.listener.AcceptTCP()
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { up.Close() })
	return q, up
}

func (l *tcpLab) rejectQUIC(t *testing.T, target, code string) {
	t.Helper()
	c, err := DialQUIC(t.Context(), l.nodes["C1"], l.addrs["S1"], target)
	if c != nil {
		c.Close()
	}
	if err == nil || (code != "" && err.Error() != code) {
		t.Fatalf("expected %q refusal, got %v", code, err)
	}
}
func TestQUICExitLifecycle(t *testing.T) {
	l := newTCPServiceLab(t, ServiceOptions{EnableQUIC: true, TCPExit: TCPPolicy{MaxSessions: 2}})
	l.rejectQUIC(t, l.target, "GRANT_REQUIRED")
	id := grantAction(t, l.nodes, l.addrs, "C1", "S1", "tcp_connect")
	l.rejectQUIC(t, "127.0.0.1:1", "POLICY_DENIED")
	q, up := l.quicDial(t)
	tc, tu := l.open(t)
	l.rejectQUIC(t, l.target, "BUSY")
	l.reject(t, "C1", l.target, "BUSY")
	exchangeTCP(t, q, up, "client")
	exchangeTCP(t, up, q, "exit")
	exchangeTCP(t, tc, tu, "tcp")
	exchangeTCP(t, tu, tc, "reply")
	s := l.status(t, 2)
	if s["quic_enabled"] != true {
		t.Fatalf("QUIC status: %v", s)
	}
	l.call(t, "S1", Object{"action": "grant_revoke", "id": id})
	expectTCPClosed(t, q, up, tc, tu)
	s = l.status(t, 0)
	transports := s["transports"].([]any)
	if len(transports) != 2 {
		t.Fatal("missing transport counters")
	}
	for i, v := range []struct {
		name    string
		in, out float64
	}{{"tcp", 3, 5}, {"quic", 6, 4}} {
		stats := transports[i].(Object)
		if stats["transport"] != v.name || stats["bytes_in"] != v.in || stats["bytes_out"] != v.out || stats["active"] != float64(0) {
			t.Fatalf("transport counters: %v", stats)
		}
	}
	l.rejectQUIC(t, l.target, "GRANT_REQUIRED")
	result := l.call(t, "C1", Object{"action": "request_send", "target": "S1", "grant_action": "tcp_connect", "ttl_seconds": 2})
	l.call(t, "S1", Object{"action": "grant_approve", "id": result["grant"].(Object)["id"]})
	q, up = l.quicDial(t)
	exchangeTCP(t, up, q, "grant")
	expectTCPClosed(t, q, up)
	l.rejectQUIC(t, l.target, "GRANT_REQUIRED")
	l.status(t, 0)
}
func TestQUICExitReliableHalfClose(t *testing.T) {
	l := newTCPServiceLab(t, ServiceOptions{EnableQUIC: true, TCPExit: TCPPolicy{MaxSessions: 1}})
	grantAction(t, l.nodes, l.addrs, "C1", "S1", "tcp_connect")
	q, up := l.quicDial(t)
	for _, pair := range []struct {
		src  exitConn
		dst  net.Conn
		data []byte
	}{
		{q, up, bytes.Repeat([]byte("upload\x00\xff"), 32768)},
		{up, q, bytes.Repeat([]byte("down\xff\x00"), 65536)},
	} {
		deadline := time.Now().Add(12 * time.Second)
		_ = pair.src.SetWriteDeadline(deadline)
		_ = pair.dst.SetReadDeadline(deadline)
		sent := make(chan error, 1)
		go func() {
			_, err := io.Copy(pair.src, bytes.NewReader(pair.data))
			sent <- errors.Join(err, pair.src.CloseWrite())
		}()
		got, err := io.ReadAll(io.LimitReader(pair.dst, int64(len(pair.data)+1)))
		if sendErr := <-sent; err != nil || sendErr != nil || !bytes.Equal(pair.data, got) {
			t.Fatalf("got %d of %d bytes, write=%v read=%v", len(got), len(pair.data), sendErr, err)
		}
		t.Logf("stream bytes=%d", len(got))
	}
	if err := q.Close(); err != nil {
		t.Fatalf("missing completion: %v", err)
	}
	l.status(t, 0)
}

func TestQUICExitNoFallback(t *testing.T) {
	l := newTCPLab(t, TCPPolicy{MaxSessions: 1})
	grantAction(t, l.nodes, l.addrs, "C1", "S1", "tcp_connect")
	ctx, cancel := context.WithTimeout(t.Context(), 300*time.Millisecond)
	defer cancel()
	if c, err := DialQUIC(ctx, l.nodes["C1"], l.addrs["S1"], l.target); err == nil {
		c.Close()
		t.Fatal("unexpected TCP fallback")
	}
	if l.status(t, 0)["quic_enabled"] != false {
		t.Fatal("unexpected QUIC listener")
	}
	c, up := l.open(t)
	exchangeTCP(t, c, up, "tcp-only")
}
func TestQUICExitIdentityAndALPN(t *testing.T) {
	l := newTCPServiceLab(t, ServiceOptions{EnableQUIC: true, TCPExit: TCPPolicy{MaxSessions: 1}})
	grantAction(t, l.nodes, l.addrs, "C1", "S1", "tcp_connect")
	client, server := l.nodes["C1"], l.nodes["S1"]
	addr := net.JoinHostPort(Host, strconv.Itoa(l.addrs["S1"].Port))
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	cfg := client.Config.Clone()
	cfg.NextProtos = []string{"unrelated-test-protocol"}
	cfg.ServerName = server.Device
	if conn, err := dialQUICConn(ctx, addr, cfg, quicExitConfig()); err == nil {
		conn.CloseWithError(0, "")
		t.Fatal("unexpected ALPN negotiation")
	}
	if _, err := server.RevokeFingerprint(client.Fingerprint); err != nil {
		t.Fatal(err)
	}
	l.rejectQUIC(t, l.target, "")
	if _, err := client.RevokeFingerprint(server.Fingerprint); err != nil {
		t.Fatal(err)
	}
	l.rejectQUIC(t, l.target, "IDENTITY_MISMATCH")
	l.listener.SetDeadline(time.Now().Add(150 * time.Millisecond))
	if c, err := l.listener.Accept(); !errors.Is(err, os.ErrDeadlineExceeded) {
		if c != nil {
			c.Close()
		}
		t.Fatalf("target unexpectedly reached: %v", err)
	}
}

func TestQUICExitBindConflict(t *testing.T) {
	root := filepath.Join(t.TempDir(), "lab")
	if _, err := Init(root); err != nil {
		t.Fatal(err)
	}
	server, err := Load(filepath.Join(root, "S1"))
	if err != nil {
		t.Fatal(err)
	}
	ln, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.ParseIP(Host)})
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	port := ln.LocalAddr().(*net.UDPAddr).Port
	opts := ServiceOptions{EnableQUIC: true, TCPExit: TCPPolicy{Allow: map[string][]string{"C1": {"127.0.0.1:8080"}}}}
	ctx, cancel := context.WithTimeout(t.Context(), 2*time.Second)
	defer cancel()
	err = ServeHostWithOptions(ctx, server, Host, port, func(Address) { t.Error("ready on UDP conflict") }, opts)
	if err == nil || err.Error() != "LOCAL_CONFLICT" {
		t.Fatalf("UDP conflict: %v", err)
	}
	if _, err := Local(server); err == nil {
		t.Fatal("published failed service")
	}
	tcp, err := net.ListenTCP("tcp4", &net.TCPAddr{IP: net.ParseIP(Host), Port: port})
	if err != nil {
		t.Fatalf("TCP port left open: %v", err)
	}
	tcp.Close()
}

// A client offering DATAGRAM still negotiates only the server's reliable stream.
func TestQUICExitDatagramNegotiation(t *testing.T) {
	l := newTCPServiceLab(t, ServiceOptions{EnableQUIC: true, TCPExit: TCPPolicy{MaxSessions: 1}})
	addr := net.JoinHostPort(Host, strconv.Itoa(l.addrs["S1"].Port))
	cfg := l.nodes["C1"].Config.Clone()
	cfg.ServerName = "S1"
	cfg.NextProtos = []string{quicExitALPN}
	offered := quicExitConfig()
	offered.EnableDatagrams = true
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	c, err := dialQUICConn(ctx, addr, cfg, offered)
	if err != nil {
		t.Fatal(err)
	}
	defer c.CloseWithError(0, "")
	state := c.ConnectionState()
	t.Logf("DATAGRAM local=%v remote=%v", state.SupportsDatagrams.Local, state.SupportsDatagrams.Remote)
	if !state.SupportsDatagrams.Local || state.SupportsDatagrams.Remote || state.Used0RTT || c.SendDatagram([]byte("unused")) == nil {
		t.Fatal("unexpected DATAGRAM negotiation or early data")
	}
	stream, err := c.OpenStreamSync(ctx)
	if err != nil {
		t.Fatal(err)
	}
	stream.SetDeadline(time.Now().Add(3 * time.Second))
	if err := Send(stream, Object{"action": "status", "version": 1, "network": l.nodes["C1"].Network, "operation_id": ID()}); err != nil {
		t.Fatal(err)
	}
	rep, err := Receive(stream)
	if err != nil || rep["error"] != "INVALID_ARGUMENT" {
		t.Fatalf("unexpected QUIC control response: %v %v", rep, err)
	}
}

func TestQUICExitShutdown(t *testing.T) {
	var port int
	t.Cleanup(func() {
		if port == 0 {
			return
		}
		ip := net.ParseIP(Host)
		udp, err := net.ListenUDP("udp4", &net.UDPAddr{IP: ip, Port: port})
		if err != nil {
			t.Fatalf("UDP listener not released: %v", err)
		}
		udp.Close()
		tcp, err := net.ListenTCP("tcp4", &net.TCPAddr{IP: ip, Port: port})
		if err != nil {
			t.Fatalf("TCP listener not released: %v", err)
		}
		tcp.Close()
	})
	l := newTCPServiceLab(t, ServiceOptions{EnableQUIC: true, TCPExit: TCPPolicy{MaxSessions: 1}})
	port = l.addrs["S1"].Port
	grantAction(t, l.nodes, l.addrs, "C1", "S1", "tcp_connect")
	q, up := l.quicDial(t)
	exchangeTCP(t, up, q, "alive")
	l.call(t, "S1", Object{"action": "stop"})
	expectTCPClosed(t, q, up)
}

func TestQUICExitOriginHalfClose(t *testing.T) {
	l := newTCPServiceLab(t, ServiceOptions{EnableQUIC: true, TCPExit: TCPPolicy{MaxSessions: 1}})
	grantAction(t, l.nodes, l.addrs, "C1", "S1", "tcp_connect")
	q, up := l.quicDial(t)
	exchangeTCP(t, up, q, "response")
	if err := up.CloseWrite(); err != nil {
		t.Fatal(err)
	}
	if _, err := q.Read(make([]byte, 1)); !errors.Is(err, io.EOF) {
		t.Fatalf("expected server FIN: %v", err)
	}
	data := bytes.Repeat([]byte("final upload after response"), 4096)
	q.SetWriteDeadline(time.Now().Add(5 * time.Second))
	if _, err := q.Write(data); err != nil {
		t.Fatal(err)
	}
	if err := q.CloseWrite(); err != nil {
		t.Fatal(err)
	}
	// The client closes immediately after queuing the final payload and FIN.
	// Read concurrently so the target's receive window never stalls the test.
	closed := make(chan error, 1)
	go func() { closed <- q.Close() }()
	up.SetReadDeadline(time.Now().Add(6 * time.Second))
	got, err := io.ReadAll(up)
	if closeErr := <-closed; err != nil || closeErr != nil || !bytes.Equal(got, data) {
		t.Fatalf("got %d/%d, read=%v ack=%v", len(got), len(data), err, closeErr)
	}
	l.status(t, 0)
}

func TestQUICExitDelayedResponse(t *testing.T) {
	l := newTCPServiceLab(t, ServiceOptions{EnableQUIC: true, TCPExit: TCPPolicy{MaxSessions: 1, IdleTimeout: 15 * time.Second}})
	grantAction(t, l.nodes, l.addrs, "C1", "S1", "tcp_connect")
	q, up := l.quicDial(t)
	if err := q.CloseWrite(); err != nil {
		t.Fatal(err)
	}
	up.SetDeadline(time.Now().Add(5 * time.Second))
	if _, err := up.Read(make([]byte, 1)); !errors.Is(err, io.EOF) {
		t.Fatalf("missing upload FIN: %v", err)
	}
	const response = "keep this response until the client has read it"
	if _, err := io.WriteString(up, response); err != nil {
		t.Fatal(err)
	}
	if err := up.CloseWrite(); err != nil {
		t.Fatal(err)
	}
	// Regression: an unconditional 5-second QUIC close discarded unread bytes.
	time.Sleep(6 * time.Second)
	q.SetReadDeadline(time.Now().Add(4 * time.Second))
	got, err := io.ReadAll(q)
	if err != nil || string(got) != response {
		t.Fatalf("response=%q err=%v", got, err)
	}
	if err := q.Close(); err != nil {
		t.Fatalf("completion ack: %v", err)
	}
	l.status(t, 0)
}

func TestQUICExitActiveThenIdle(t *testing.T) {
	// Keep a one-way stream alive across multiple idle windows, then make
	// sure a stalled peer releases the only slot and an explicit re-dial works.
	l := newTCPServiceLab(t, ServiceOptions{EnableQUIC: true, TCPExit: TCPPolicy{MaxSessions: 1, IdleTimeout: time.Second}})
	grantAction(t, l.nodes, l.addrs, "C1", "S1", "tcp_connect")
	q, up := l.quicDial(t)
	until := time.Now().Add(2200 * time.Millisecond)
	for time.Now().Before(until) {
		exchangeTCP(t, up, q, "ongoing response")
		time.Sleep(160 * time.Millisecond)
	}
	expectTCPClosed(t, q, up)
	l.status(t, 0)
	q, up = l.quicDial(t)
	exchangeTCP(t, q, up, "recovered")
	if err := q.Close(); err != nil {
		t.Fatal(err)
	}
	expectTCPClosed(t, up)
	l.status(t, 0)
}
