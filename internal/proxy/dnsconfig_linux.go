//go:build linux

package proxy

import (
	"net"
	"net/netip"
	"os"
	"os/exec"
	"strconv"
	"strings"
)

// On systems without systemd-resolved leave the system resolver untouched.
func ConfigureDNS(_ string, iface, dns string) (func() error, error) {
	if _, err := exec.LookPath("resolvectl"); err != nil {
		return nil, nil
	}
	if _, err := command("resolvectl", "status"); err != nil {
		return nil, nil
	}
	dev, err := net.InterfaceByName(iface)
	if err != nil {
		return nil, err
	}
	return configureResolved(*dev, dns, command)
}

// systemd-resolved discards per-link settings when the nonpersistent TUN
// disappears, including after a crash. Never modify a reused interface name.
func RecoverDNS(string, string) error { return nil }

func interfaceDNS(index int) []netip.Addr {
	if text, err := command("resolvectl", "dns", strconv.Itoa(index)); err == nil {
		var list []netip.Addr
		for _, field := range strings.Fields(text) {
			if a, e := netip.ParseAddr(field); e == nil && a.IsGlobalUnicast() {
				list = append(list, a)
			}
		}
		if len(list) > 0 {
			return list
		}
	}
	return nil
}

// LocalDNS lists the host's current resolvers from /etc/resolv.conf.
func LocalDNS(index int) []netip.Addr {
	if list := interfaceDNS(index); len(list) != 0 {
		return list
	}
	b, err := os.ReadFile("/etc/resolv.conf")
	if err == nil {
		var list []netip.Addr
		for _, line := range strings.Split(string(b), "\n") {
			f := strings.Fields(line)
			if len(f) >= 2 && f[0] == "nameserver" {
				if a, e := netip.ParseAddr(f[1]); e == nil && a.IsGlobalUnicast() {
					list = append(list, a)
				}
			}
		}
		if len(list) > 0 {
			return list
		}
	}
	return []netip.Addr{netip.MustParseAddr("223.5.5.5"), netip.MustParseAddr("119.29.29.29")}
}
