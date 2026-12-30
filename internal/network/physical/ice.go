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

	"norain.local/norain/internal/identity"
	"norain.local/norain/internal/network/tunnel"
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
	dev, _, err := interfaceFor(ip, skip)
	if err != nil {
		return nil, err
	}
	d := new(net.Dialer)
	Bind(d, dev, ip.Is4())
	return &net.ListenConfig{Control: d.Control}, nil
}

// Route asks the kernel for the source address of an unicast destination.
// A UDP connect does not send anything. Pin the real socket separately before
// connecting, so a later default route change cannot move it to a Norain TUN.
func Route(target netip.AddrPort, skip string) (*net.Interface, bool, error) {
	c, err := net.DialUDP("udp", nil, net.UDPAddrFromAddrPort(target))
	if err != nil {
		return nil, false, err
	}
	ip := c.LocalAddr().(*net.UDPAddr).AddrPort().Addr().Unmap()
	c.Close()
	dev, prefix, err := interfaceFor(ip, skip)
	return dev, prefix.Contains(target.Addr()), err
}

// Underlay excludes both the signed mesh and all local shared-TUN views.
func Underlay(ip netip.Addr) bool {
	return ip.IsGlobalUnicast() && !ip.Is4In6() && !identity.IsVirtualIP(ip) &&
		ip != netip.MustParseAddr("fd66:6e6f:7261:696e::1")
}

func IsSharedInterface(name string) bool {
	return strings.EqualFold(name, tunnel.SharedAdapterName)
}

func interfaceFor(ip netip.Addr, skip string) (*net.Interface, netip.Prefix, error) {
	if !Underlay(ip) {
		return nil, netip.Prefix{}, fmt.Errorf("invalid physical source address %s", ip)
	}
	devices, err := net.Interfaces()
	if err != nil {
		return nil, netip.Prefix{}, err
	}
	var selected *net.Interface
	var prefix netip.Prefix
	for _, dev := range devices {
		if dev.Flags&net.FlagUp == 0 || dev.Flags&net.FlagLoopback != 0 || strings.EqualFold(dev.Name, skip) || IsSharedInterface(dev.Name) {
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
			if selected != nil && selected.Index != dev.Index {
				return nil, netip.Prefix{}, fmt.Errorf("ambiguous physical source address %s", ip)
			}
			selected, prefix = &dev, p
		}
	}
	if selected == nil {
		return nil, netip.Prefix{}, fmt.Errorf("no physical interface for source address %s", ip)
	}
	return selected, prefix, nil
}
