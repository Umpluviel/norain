// Package physical keeps ICE sockets on their originating interfaces, even
// before a candidate pair is known or after the proxy changes the routes.
package physical

import (
	"context"
	"fmt"
	"net"
	"net/netip"
	"strings"

	"github.com/pion/transport/v5"
	"github.com/pion/transport/v5/stdnet"
)

type ICE struct {
	*stdnet.Net
	skip string
}

func New(skip string) (*ICE, error) {
	n, err := stdnet.NewNet()
	if err != nil {
		return nil, err
	}
	return &ICE{n, skip}, nil
}
func (n *ICE) ListenUDP(network string, addr *net.UDPAddr) (transport.UDPConn, error) {
	return Listen(network, addr, n.skip)
}
func (n *ICE) ListenPacket(network, address string) (net.PacketConn, error) {
	addr, err := net.ResolveUDPAddr(network, address)
	if err != nil {
		return nil, err
	}
	return Listen(network, addr, n.skip)
}
func Listen(network string, addr *net.UDPAddr, skip string) (*net.UDPConn, error) {
	lc, err := Listener(addr.AddrPort().Addr(), skip)
	if err != nil {
		return nil, err
	}
	pc, err := lc.ListenPacket(context.Background(), network, addr.String())
	if err != nil {
		return nil, err
	}
	return pc.(*net.UDPConn), nil
}

// Listener also pins replies sent before an inbound peer has authenticated.
func Listener(ip netip.Addr, skip string) (*net.ListenConfig, error) {
	ip = ip.Unmap().WithZone("")
	if ip.IsLoopback() {
		return &net.ListenConfig{}, nil
	}
	devices, err := net.Interfaces()
	if err != nil {
		return nil, err
	}
	for _, dev := range devices {
		if dev.Flags&net.FlagUp == 0 || strings.EqualFold(dev.Name, skip) {
			continue
		}
		locals, err := dev.Addrs()
		if err != nil {
			continue
		}
		for _, v := range locals {
			p, e := netip.ParsePrefix(v.String())
			if e != nil || p.Addr().Unmap() != ip {
				continue
			}
			d := new(net.Dialer)
			Bind(d, &dev, ip.Is4())
			return &net.ListenConfig{Control: d.Control}, nil
		}
	}
	return nil, fmt.Errorf("no physical interface for ICE address %s", ip)
}
