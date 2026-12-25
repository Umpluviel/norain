//go:build windows

package netplane

import (
	"fmt"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"

	"golang.org/x/sys/windows"
)

func inspectOS() Capabilities {
	elevated := false
	if tok := windows.GetCurrentProcessToken(); tok != 0 {
		elevated = tok.IsElevated()
	}
	wintunOK := false
	if exe, err := os.Executable(); err == nil {
		// Discovery must not execute a DLL during a read-only inspection.
		info, e := os.Lstat(filepath.Join(filepath.Dir(exe), "wintun.dll"))
		wintunOK = e == nil && info.Mode().IsRegular()
	}
	routeTool, _ := exec.LookPath("route.exe")
	return Capabilities{
		Privileged:      elevated,
		TUNBackend:      "wintun.dll",
		TUNAvailable:    wintunOK,
		FirewallBackend: "netsh-advfirewall",
		RouteTool:       routeTool,
	}
}

// These netsh interface ip steps cover IPv4 only. Reject the whole list if
// any entry cannot be restored, preserving the original resolver order.
func validDNSSnapshot(s *DNSSnapshot) bool {
	if s == nil {
		return false
	}
	if s.Mode == "dhcp" {
		return len(s.Servers) == 0
	}
	if s.Mode != "static" || len(s.Servers) == 0 {
		return false
	}
	seen := make(map[netip.Addr]bool)
	for _, server := range s.Servers {
		addr, err := netip.ParseAddr(server)
		if err != nil || !addr.Is4() || addr.IsUnspecified() || addr.IsMulticast() || server == "255.255.255.255" || seen[addr] {
			return false
		}
		seen[addr] = true
	}
	return true
}

func buildOSPlan(instanceID, cidr, dnsServer string, priorDNS *DNSSnapshot) (apply []ActionStep, rollback []ActionStep) {
	owner := "Norain-" + instanceID
	ruleName := owner + "-Mesh"
	apply = append(apply, ActionStep{
		Kind:    "firewall",
		Owner:   owner,
		Command: []string{"netsh", "advfirewall", "firewall", "add", "rule", "name=" + ruleName, "dir=in", "action=allow", "remoteip=" + cidr},
	})
	rollback = append(rollback, ActionStep{
		Kind:    "firewall",
		Owner:   owner,
		Command: []string{"netsh", "advfirewall", "firewall", "delete", "rule", "name=" + ruleName},
	})
	if dnsServer != "" {
		apply = append(apply, ActionStep{
			Kind:    "dns",
			Owner:   owner,
			Command: []string{"netsh", "interface", "ip", "set", "dns", "name=" + owner, "static", dnsServer},
		})
		if !validDNSSnapshot(priorDNS) {
			return apply, rollback
		}
		if priorDNS.Mode == "static" {
			rollback = append(rollback, ActionStep{
				Kind:    "dns",
				Owner:   owner,
				Command: []string{"netsh", "interface", "ip", "set", "dns", "name=" + owner, "static", priorDNS.Servers[0]},
			})
			for i := 1; i < len(priorDNS.Servers); i++ {
				rollback = append(rollback, ActionStep{
					Kind:    "dns",
					Owner:   owner,
					Command: []string{"netsh", "interface", "ip", "add", "dns", "name=" + owner, priorDNS.Servers[i], fmt.Sprintf("index=%d", i+1)},
				})
			}
		} else if priorDNS.Mode == "dhcp" {
			rollback = append(rollback, ActionStep{
				Kind:    "dns",
				Owner:   owner,
				Command: []string{"netsh", "interface", "ip", "set", "dns", "name=" + owner, "dhcp"},
			})
		}
	}
	return apply, rollback
}
