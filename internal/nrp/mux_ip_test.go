package nrp

import (
	"bytes"
	"context"
	"encoding/binary"
	"net"
	"net/netip"
	"testing"
	"time"

	"norain.local/norain/internal/netplane"
)

// A channel device keeps all IP frames in memory; only the authenticated
// QUIC transport uses the loopback network.
type muxIPDevice struct{ out, in chan []byte }

func (d muxIPDevice) ReadPacket(ctx context.Context) ([]byte, error) {
	select {
	case p := <-d.out:
		return p, nil
	case <-ctx.Done():
		return nil, ctx.Err()
	}
}
func (d muxIPDevice) WritePacket(ctx context.Context, p []byte) error {
	select {
	case d.in <- bytes.Clone(p):
		return nil
	case <-ctx.Done():
		return ctx.Err()
	}
}
func (d muxIPDevice) Close() error { return nil }

func TestMuxIPTunnel(t *testing.T) {
	a, b := muxIPDevice{make(chan []byte, 1), make(chan []byte, 1)}, muxIPDevice{make(chan []byte, 1), make(chan []byte, 1)}
	p1 := []netip.Prefix{netip.MustParsePrefix("10.8.0.1/32"), netip.MustParsePrefix("fd00::1/128")}
	p2 := []netip.Prefix{netip.MustParsePrefix("10.8.0.2/32"), netip.MustParsePrefix("fd00::2/128")}
	done := make(chan error, 2)
	server := func(ctx context.Context, peer string, c net.Conn) {
		if peer != "C1" {
			t.Errorf("unexpected peer %s", peer)
			return
		}
		done <- netplane.RunTunnel(ctx, b, c, netplane.TunnelConfig{MTU: 1400, Local: p2, Remote: p1})
	}
	l := newTCPServiceLab(t, ServiceOptions{EnableQUIC: true, IPHandler: server})
	x := l.client(t, "quic")
	grantAction(t, l.nodes, l.addrs, "C1", "S1", "udp_connect")
	if _, err := x.DialIP(t.Context()); err == nil || err.Error() != "GRANT_REQUIRED" {
		t.Fatalf("UDP grant must not allow IP: %v", err)
	}
	id := grantAction(t, l.nodes, l.addrs, "C1", "S1", "ip_tunnel")
	c, err := x.DialIP(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	go func() {
		done <- netplane.RunTunnel(t.Context(), a, c, netplane.TunnelConfig{MTU: 1400, Local: p1, Remote: p2})
	}()
	for _, v := range []int{4, 6} {
		for i := range 2 {
			src, dst, sa, da := a, b, p1, p2
			if i == 1 {
				src, dst, sa, da = b, a, p2, p1
			}
			data := bytes.Repeat([]byte{0x33}, 1400)
			if v == 4 {
				data[0] = 0x45
				binary.BigEndian.PutUint16(data[2:], uint16(len(data)))
				copy(data[12:], sa[0].Addr().AsSlice())
				copy(data[16:], da[0].Addr().AsSlice())
			} else {
				data[0] = 0x60
				binary.BigEndian.PutUint16(data[4:], uint16(len(data)-40))
				copy(data[8:], sa[1].Addr().AsSlice())
				copy(data[24:], da[1].Addr().AsSlice())
			}
			src.out <- data
			select {
			case got := <-dst.in:
				if !bytes.Equal(got, data) {
					t.Fatal("packet changed")
				}
			case err := <-done:
				t.Fatalf("early termination %v", err)
			case <-time.After(4 * time.Second):
				t.Fatalf("IPv%d delivery timeout", v)
			}
		}
	}
	l.call(t, "S1", Object{"action": "grant_revoke", "id": id})
	for range 2 {
		select {
		case <-done:
		case <-time.After(4 * time.Second):
			t.Fatal("tunnel survived revocation")
		}
	}
}
