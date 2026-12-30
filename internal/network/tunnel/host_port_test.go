package tunnel_test

import (
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"io"
	"net"
	"net/netip"
	"testing"
	"time"

	"gvisor.dev/gvisor/pkg/tcpip/checksum"

	"norain.local/norain/internal/identity"
	"norain.local/norain/internal/network/tunnel"
)

// Link two real WireGuard tunnels in memory, without installing any adapter.
func linkedPair(t *testing.T) (*tunnel.Tunnel, *tunnel.Tunnel) {
	t.Helper()
	ka, err := identity.Generate("a", "")
	if err != nil {
		t.Fatal(err)
	}
	kb, err := identity.Generate("b", "")
	if err != nil {
		t.Fatal(err)
	}
	r, err := identity.Create(ka)
	if err != nil {
		t.Fatal(err)
	}
	r, err = r.Invite(ka, kb.Request())
	if err != nil {
		t.Fatal(err)
	}
	a, err := tunnel.New(ka, r, false, "")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(a.Close)
	b, err := tunnel.New(kb, r, false, "")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(b.Close)
	ca, cb := net.Pipe()
	t.Cleanup(func() { ca.Close(); cb.Close() })
	a.Bind.Route(b.IP, ca, false)
	b.Bind.Route(a.IP, cb, false)
	go a.Bind.Receive(b.IP, ca, false)
	go b.Bind.Receive(a.IP, cb, false)
	return a, b
}

func udpPacket(src, dst netip.Addr, sport, dport uint16) []byte {
	p := []byte{0x45, 0, 0, 32, 0, 1, 0x40, 0, 64, 17, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 12, 0, 0, 't', 'e', 's', 't'}
	copy(p[12:], src.AsSlice())
	copy(p[16:], dst.AsSlice())
	binary.BigEndian.PutUint16(p[10:], ^checksum.Checksum(p[:20], 0))
	binary.BigEndian.PutUint16(p[20:], sport)
	binary.BigEndian.PutUint16(p[22:], dport)
	return p
}

func attachHost(t *testing.T, node *tunnel.Tunnel) *tunnel.HostPort {
	t.Helper()
	p, err := node.AttachHost()
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { p.Close() })
	return p
}

func TestHostPacketsCrossWireGuard(t *testing.T) {
	a, b := linkedPair(t)
	pa, pb := attachHost(t, a), attachHost(t, b)
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	want := udpPacket(a.IP, b.IP, 40001, 8000)
	packet := bytes.Clone(want)
	if err := pa.Send(packet); err != nil {
		t.Fatal(err)
	}
	clear(packet)
	if got, err := pb.Receive(ctx); err != nil || !bytes.Equal(got, want) {
		t.Fatalf("host UDP packet: %x, %v", got, err)
	}
}

func TestHostRespectsUserspaceSockets(t *testing.T) {
	a, b := linkedPair(t)
	service, err := b.ListenTCP(40663)
	if err != nil {
		t.Fatal(err)
	}
	defer service.Close()
	pa, pb := attachHost(t, a), attachHost(t, b)
	if err := a.Ping(b.IP, 3*time.Second); err != nil {
		t.Fatalf("mesh ping: %v", err)
	}
	ctx, cancel := context.WithTimeout(t.Context(), 4*time.Second)
	defer cancel()
	client, err := a.Dial(ctx, "tcp", netip.AddrPortFrom(b.IP, 40663))
	if err != nil {
		t.Fatal(err)
	}
	defer client.Close()
	server, err := service.Accept()
	if err != nil {
		t.Fatal(err)
	}
	defer server.Close()
	server.SetDeadline(time.Now().Add(2 * time.Second))
	client.SetDeadline(time.Now().Add(2 * time.Second))
	if _, err := server.Write([]byte("mesh")); err != nil {
		t.Fatal(err)
	}
	data := make([]byte, 4)
	if _, err := io.ReadFull(client, data); err != nil || string(data) != "mesh" {
		t.Fatalf("mesh TCP: %q, %v", data, err)
	}
	socket, err := b.ListenUDP(0)
	if err != nil {
		t.Fatal(err)
	}
	defer socket.Close()
	port := uint16(socket.LocalAddr().(*net.UDPAddr).Port)
	if err := pb.Send(udpPacket(b.IP, a.IP, port, 8000)); err == nil {
		t.Fatal("host shared an active mesh UDP port")
	}
	if err := pa.Send(udpPacket(a.IP, b.IP, 8000, port)); err != nil {
		t.Fatal(err)
	}
	socket.SetDeadline(time.Now().Add(2 * time.Second))
	n, _, err := socket.ReadFrom(data)
	if err != nil || n != 4 || string(data) != "test" {
		t.Fatalf("mesh UDP: %q, %v", data, err)
	}
	if err := socket.Close(); err != nil {
		t.Fatal(err)
	}
	if err := pa.Send(udpPacket(a.IP, b.IP, 8000, port)); err != nil {
		t.Fatal(err)
	}
	if packet, err := pb.Receive(ctx); err != nil || !bytes.Equal(packet, udpPacket(a.IP, b.IP, 8000, port)) {
		t.Fatalf("released port: %x, %v", packet, err)
	}
}

func TestHostLifetime(t *testing.T) {
	a, b := linkedPair(t)
	if _, err := new(tunnel.Tunnel).AttachHost(); err == nil {
		t.Fatal("system tunnel attached")
	}
	p := attachHost(t, a)
	if _, err := a.AttachHost(); err == nil {
		t.Fatal("duplicate attachment")
	}
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if _, err := p.Receive(ctx); !errors.Is(err, context.Canceled) {
		t.Fatal(err)
	}
	if err := p.Close(); err != nil {
		t.Fatal(err)
	}
	p2 := attachHost(t, a)
	p.Close()
	if err := p.Send(udpPacket(a.IP, b.IP, 8000, 8000)); !errors.Is(err, net.ErrClosed) {
		t.Fatal(err)
	}
	if _, err := p.Receive(t.Context()); !errors.Is(err, net.ErrClosed) {
		t.Fatal(err)
	}
	if err := a.Ping(b.IP, time.Second); err != nil {
		t.Fatal(err)
	}
	a.Close()
	if _, err := p2.Receive(t.Context()); !errors.Is(err, net.ErrClosed) {
		t.Fatal(err)
	}
	if _, err := a.AttachHost(); !errors.Is(err, net.ErrClosed) {
		t.Fatal(err)
	}
}

func TestHostRejectsMalformedOrMisaddressedPackets(t *testing.T) {
	a, b := linkedPair(t)
	p := attachHost(t, a)
	corrupt := udpPacket(a.IP, b.IP, 8000, 8001)
	corrupt[10] ^= 1
	fragment := udpPacket(a.IP, b.IP, 8000, 8001)
	fragment[6] = 0x20
	clear(fragment[10:12])
	binary.BigEndian.PutUint16(fragment[10:], ^checksum.Checksum(fragment[:20], 0))
	for _, packet := range [][]byte{
		corrupt, fragment, {}, udpPacket(a.IP, b.IP, 0, 20),
		udpPacket(a.IP, a.IP, 80, 80), udpPacket(b.IP, a.IP, 80, 80),
		udpPacket(a.IP, netip.MustParseAddr("10.66.0.3"), 80, 80),
		udpPacket(a.IP, netip.MustParseAddr("10.66.0.255"), 80, 80),
		udpPacket(a.IP, netip.MustParseAddr("198.19.2.3"), 80, 80),
	} {
		if err := p.Send(packet); err == nil || errors.Is(err, net.ErrClosed) {
			t.Errorf("unexpected response to %x: %v", packet, err)
		}
	}
}
