package tunnel

import (
	"context"
	"net"
	"net/netip"
)

func (t *Tunnel) ListenTCP(port uint16) (net.Listener, error) {
	a := netip.AddrPortFrom(t.IP, port)
	if t.Net != nil {
		return t.Net.ListenTCPAddrPort(a)
	}
	return net.ListenTCP("tcp4", net.TCPAddrFromAddrPort(a))
}
func (t *Tunnel) ListenUDP(port uint16) (net.PacketConn, error) {
	a := netip.AddrPortFrom(t.IP, port)
	if t.Net != nil {
		return t.Net.ListenUDPAddrPort(a)
	}
	return net.ListenUDP("udp4", net.UDPAddrFromAddrPort(a))
}
func (t *Tunnel) Dial(ctx context.Context, proto string, dst netip.AddrPort) (net.Conn, error) {
	if t.Net != nil {
		if proto == "tcp" {
			return t.Net.DialContextTCPAddrPort(ctx, dst)
		}
		return t.Net.DialUDPAddrPort(netip.AddrPortFrom(t.IP, 0), dst)
	}
	d := net.Dialer{}
	if proto == "tcp" {
		d.LocalAddr = &net.TCPAddr{IP: t.IP.AsSlice()}
	} else {
		d.LocalAddr = &net.UDPAddr{IP: t.IP.AsSlice()}
	}
	return d.DialContext(ctx, proto, dst.String())
}
