//go:build !windows

package netplane

import (
	"errors"
	"os"
	"os/exec"
	"syscall"
	"unsafe"
)

func inspectOS() Capabilities {
	_, tunErr := os.Stat("/dev/net/tun")
	routeTool, _ := exec.LookPath("ip")
	fwBackend := "nftables"
	if _, err := exec.LookPath("nft"); err != nil {
		fwBackend = "iptables"
	}
	return Capabilities{
		Privileged:      os.Geteuid() == 0,
		TUNBackend:      "/dev/net/tun",
		TUNAvailable:    tunErr == nil,
		FirewallBackend: fwBackend,
		RouteTool:       routeTool,
	}
}

// OpenTUN opens a real Linux /dev/net/tun virtual interface via TUNSETIFF (requires root/CAP_NET_ADMIN).
func OpenTUN(ifName string) (*os.File, error) {
	if len(ifName) == 0 || len(ifName) >= 16 {
		return nil, errors.New("INVALID_ARGUMENT")
	}
	f, err := os.OpenFile("/dev/net/tun", os.O_RDWR, 0)
	if err != nil {
		return nil, err
	}
	const (
		iffTun   = 0x0001
		iffNoPI  = 0x1000
		tunSetIf = 0x400454ca
	)
	var ifr [40]byte
	copy(ifr[:15], ifName)
	*(*uint16)(unsafe.Pointer(&ifr[16])) = iffTun | iffNoPI
	if _, _, errno := syscall.Syscall(syscall.SYS_IOCTL, f.Fd(), tunSetIf, uintptr(unsafe.Pointer(&ifr[0]))); errno != 0 {
		f.Close()
		return nil, errno
	}
	return f, nil
}

func buildOSPlan(instanceID, cidr, dnsServer string, priorDNS *DNSSnapshot) (apply []ActionStep, rollback []ActionStep) {
	owner := "norain-" + instanceID
	ifName := "norain0"
	table := "norain_" + instanceID
	apply = append(apply,
		ActionStep{Kind: "tun", Owner: owner, Command: []string{"ip", "addr", "add", cidr, "dev", ifName}},
		ActionStep{Kind: "tun", Owner: owner, Command: []string{"ip", "link", "set", "dev", ifName, "up"}},
		ActionStep{Kind: "firewall", Owner: owner, Command: []string{"nft", "add", "table", "inet", table}},
	)
	rollback = append(rollback,
		ActionStep{Kind: "firewall", Owner: owner, Command: []string{"nft", "delete", "table", "inet", table}},
		ActionStep{Kind: "tun", Owner: owner, Command: []string{"ip", "link", "set", "dev", ifName, "down"}},
		ActionStep{Kind: "tun", Owner: owner, Command: []string{"ip", "addr", "del", cidr, "dev", ifName}},
	)
	if dnsServer != "" {
		apply = append(apply, ActionStep{Kind: "dns", Owner: owner, Command: []string{"resolvectl", "dns", ifName, dnsServer}})
		if priorDNS != nil && priorDNS.Mode == "static" && len(priorDNS.Servers) > 0 {
			cmd := append([]string{"resolvectl", "dns", ifName}, priorDNS.Servers...)
			rollback = append(rollback, ActionStep{Kind: "dns", Owner: owner, Command: cmd})
		} else {
			rollback = append(rollback, ActionStep{Kind: "dns", Owner: owner, Command: []string{"resolvectl", "revert", ifName}})
		}
	}
	return apply, rollback
}
