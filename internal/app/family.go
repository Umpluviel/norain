package app

import (
	"context"
	"errors"
	"net"
	"net/netip"
	"syscall"

	"norain.local/norain/internal/network/physical"
)

func chooseCapture(family string, probe func() bool) (string, []netip.Prefix, netip.Addr) {
	if family == "" || family == "auto" {
		family = "4"
		if probe() {
			family = "both"
		}
	}
	v4 := []netip.Prefix{netip.MustParsePrefix("0.0.0.0/1"), netip.MustParsePrefix("128.0.0.0/1")}
	v6 := []netip.Prefix{netip.MustParsePrefix("::/1"), netip.MustParsePrefix("8000::/1")}
	if family == "6" {
		return family, v6, netip.MustParseAddr("fd66:6e6f:7261:696e::53")
	}
	if family == "both" {
		v4 = append(v4, v6...)
	}
	return family, v4, netip.MustParseAddr("198.18.0.53")
}

// Check the kernel's route selection without sending a probe. A remote
// firewall or an unresponsive HTTPS server must not disable IPv6 capture.
func usableIPv6(ctx context.Context, dev *net.Interface) bool {
	addrs, err := dev.Addrs()
	if err != nil {
		return true
	} // avoid silently excluding IPv6 on inspection failure
	for _, a := range addrs {
		p, err := netip.ParsePrefix(a.String())
		if err != nil || !p.Addr().Is6() || !p.Addr().IsGlobalUnicast() || p.Addr().IsPrivate() {
			continue
		}
		d := net.Dialer{}
		physical.Bind(&d, dev, false)
		return hasIPv6Route(func(target string) error {
			c, err := d.DialContext(ctx, "udp6", target)
			if err == nil {
				c.Close()
			}
			return err
		})
	}
	return false
}

func hasIPv6Route(probe func(string) error) bool {
	for _, target := range []string{"[2606:4700:4700::1111]:443", "[2001:4860:4860::8888]:443"} {
		err := probe(target)
		if !errors.Is(err, syscall.ENETUNREACH) && !errors.Is(err, syscall.EHOSTUNREACH) && !errors.Is(err, syscall.EADDRNOTAVAIL) && !errors.Is(err, syscall.EAFNOSUPPORT) {
			return true
		}
	}
	return false
}
