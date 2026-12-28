//go:build windows

package proxy

import (
	"errors"
	"fmt"
	"net"
	"net/netip"
	"slices"
	"strconv"
	"strings"
)

func dnsCommand(script string) (string, error) {
	return command("powershell.exe", "-NoProfile", "-NonInteractive", "-Command", "$ErrorActionPreference='Stop';"+script)
}

// Scope clean-up to this exact adapter. Other Norain instances can coexist.
func removeDNSRule(iface string) string {
	name := strings.ReplaceAll("norain3:"+iface, "'", "''")
	return "Get-DnsClientNrptRule | Where-Object { $_.DisplayName -eq '" + name + "' -and $_.Namespace -contains '.' } | ForEach-Object { Remove-DnsClientNrptRule -Name $_.Name -Force };"
}

func CleanDNS(iface string) {
	_, _ = dnsCommand(removeDNSRule(iface))
}

func ConfigureDNS(iface, dns string) (func() error, error) {
	dev, err := net.InterfaceByName(iface)
	if err != nil {
		return nil, err
	}
	ip, err := netip.ParseAddr(dns)
	if err != nil {
		return nil, err
	}
	name := strings.ReplaceAll("norain3:"+iface, "'", "''")
	base := "Set-DnsClientServerAddress -InterfaceIndex " + strconv.Itoa(dev.Index)
	cleanup := func() error {
		_, e := dnsCommand(removeDNSRule(iface) + base + " -ResetServerAddresses; Clear-DnsClientCache")
		return e
	}
	q := removeDNSRule(iface) + base + " -ServerAddresses '" + ip.String() + "'; Add-DnsClientNrptRule -DisplayName '" + name + "' -Namespace '.' -NameServers '" + ip.String() + "'; Clear-DnsClientCache"
	if _, err = dnsCommand(q); err != nil {
		if e := cleanup(); e != nil {
			return cleanup, errors.Join(err, e)
		}
		return nil, err
	}
	return cleanup, nil
}

func LocalDNS(index int) []netip.Addr {
	out, err := dnsCommand(fmt.Sprintf("(Get-DnsClientServerAddress -InterfaceIndex %d).ServerAddresses", index))
	var list []netip.Addr
	if err == nil {
		for _, field := range strings.Fields(out) {
			a, e := netip.ParseAddr(field)
			if e == nil && a.IsGlobalUnicast() && !slices.Contains(list, a) {
				list = append(list, a)
			}
		}
	}
	if len(list) == 0 {
		return []netip.Addr{netip.MustParseAddr("223.5.5.5"), netip.MustParseAddr("119.29.29.29")}
	}
	return list
}
