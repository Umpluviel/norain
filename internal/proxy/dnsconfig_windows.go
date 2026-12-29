//go:build windows

package proxy

import (
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"

	"norain.local/norain/internal/identity"
	"norain.local/norain/internal/network/tunnel"
)

func dnsCommand(script string) (string, error) {
	return command("powershell.exe", "-NoProfile", "-NonInteractive", "-Command", "$ErrorActionPreference='Stop';"+script)
}

// Scope DNS to one temporary NRPT rule. Never overwrite adapter DNS or
// remove a rule based only on a reusable adapter name.
type dnsLease struct {
	Interface, DNS, Owner string
	RuleID                string `json:",omitempty"`
}

var nrptID = regexp.MustCompile(`^\{?[a-fA-F0-9]{8}(-[a-fA-F0-9]{4}){3}-[a-fA-F0-9]{12}\}?$`)

func (l dnsLease) valid() bool {
	id, err := hex.DecodeString(l.Owner)
	return err == nil && len(id) == 16 && tunnel.ValidateName(l.Interface) == nil &&
		(l.RuleID == "" || nrptID.MatchString(l.RuleID)) &&
		(l.DNS == "198.18.0.53" || l.DNS == "fd66:6e6f:7261:696e::53")
}

func (l dnsLease) script(add bool) string {
	// ValidateName and valid limit these values to names, IP literals and hex.
	preamble := "$label='norain3:" + l.Interface + "';$owner='Norain3-DNS:" + l.Owner + "';$server='" + l.DNS + "';$ruleID='" + l.RuleID + "';"
	if add {
		return preamble + `
$existing=@(Get-DnsClientNrptRule | Where-Object { $_.DisplayName -eq $label -or $_.Namespace -contains '.' })
if ($existing.Count -gt 0) { throw 'Existing DNS policy conflicts with Norain. Original rule preserved.' }
$added=Add-DnsClientNrptRule -DisplayName $label -Comment $owner -Namespace '.' -NameServers $server -PassThru
Clear-DnsClientCache
$added.Name
`
	}
	return preamble + `
$owned=@(Get-DnsClientNrptRule | Where-Object { $_.Comment -ceq $owner })
if ($owned.Count -gt 1) { throw 'Ambiguous Norain DNS ownership.' }
if ($owned.Count -eq 1) {
  $r=$owned[0]
  if ($r.DisplayName -cne $label -or @($r.Namespace).Count -ne 1 -or $r.Namespace -notcontains '.' -or
      @($r.NameServers).Count -ne 1 -or [ipaddress](@($r.NameServers)[0]) -ne [ipaddress]$server -or
      ($ruleID -and $r.Name -ne $ruleID) -or
      $r.Name -notmatch '^\{?[a-fA-F0-9]{8}(-[a-fA-F0-9]{4}){3}-[a-fA-F0-9]{12}\}?$') { throw 'Norain DNS rule changed. Original rule preserved.' }
  Remove-DnsClientNrptRule -Name $r.Name -Force
  if (@(Get-DnsClientNrptRule | Where-Object { $_.Comment -ceq $owner }).Count) { throw 'Norain DNS rule remains after cleanup.' }
  Clear-DnsClientCache
}
`
}

func readDNSLease(path string) (dnsLease, error) {
	info, err := os.Lstat(path)
	if err != nil {
		return dnsLease{}, err
	}
	if !info.Mode().IsRegular() || info.Size() > 4096 {
		return dnsLease{}, errors.New("DNS 接管记录类型或大小异常")
	}
	l, err := identity.Read[dnsLease](path)
	if err != nil || !l.valid() {
		return dnsLease{}, errors.New("DNS 接管记录损坏，请核对 dns-lease.json 及原 DNS 策略")
	}
	return l, nil
}

func recoverDNS(path string, expected *dnsLease, run func(string) (string, error)) error {
	current, err := readDNSLease(path)
	if os.IsNotExist(err) {
		// The live callback still knows the owner even when the profile
		// disappeared. Do not use this fallback for an invalid/replaced file.
		if expected != nil && expected.valid() {
			_, err = run(expected.script(false))
			return err
		}
		return nil
	}
	if err != nil {
		return err
	}
	if expected != nil && current != *expected {
		return errors.New("DNS 接管记录已变更，保留原 DNS 策略")
	}
	if _, err = run(current.script(false)); err != nil {
		return err
	}
	return os.Remove(path)
}

// Recover the profile's own previous lease even if its TUN was renamed.
func RecoverDNS(dir, _ string) error {
	return recoverDNS(filepath.Join(dir, "dns-lease.json"), nil, dnsCommand)
}

func ConfigureDNS(dir, iface, dns string) (func() error, error) {
	if _, err := net.InterfaceByName(iface); err != nil {
		return nil, err
	}
	return configureDNSLease(filepath.Join(dir, "dns-lease.json"), iface, dns, dnsCommand)
}

func configureDNSLease(path, iface, dns string, run func(string) (string, error)) (func() error, error) {
	var id [16]byte
	rand.Read(id[:])
	lease := dnsLease{Interface: iface, DNS: dns, Owner: hex.EncodeToString(id[:])}
	if !lease.valid() {
		return nil, errors.New("虚拟 DNS 地址或网卡名称无效")
	}
	if _, err := os.Lstat(path); !os.IsNotExist(err) {
		return nil, errors.New("请先完成上次 DNS 接管的恢复")
	}
	// The core owns the profile lock. Persist the random tag before invoking
	// PowerShell, so even a crash during Add leaves a recoverable transaction.
	if err := identity.Write(path, lease); err != nil {
		return nil, err
	}
	cleanup := func() error { return recoverDNS(path, &lease, run) }
	idText, err := run(lease.script(true))
	if err == nil {
		if !nrptID.MatchString(idText) {
			err = errors.New("无法确认新建 DNS 规则的标识")
		} else {
			confirmed := lease
			confirmed.RuleID = idText
			if err = identity.Write(path, confirmed); err == nil {
				lease = confirmed
			}
		}
	}
	if err != nil {
		if e := cleanup(); e != nil {
			return cleanup, errors.Join(err, e)
		}
		return nil, err
	}
	return cleanup, nil
}

func interfaceDNS(index int) []netip.Addr {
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
	return list
}

func LocalDNS(index int) []netip.Addr {
	list := interfaceDNS(index)
	if len(list) == 0 {
		return []netip.Addr{netip.MustParseAddr("223.5.5.5"), netip.MustParseAddr("119.29.29.29")}
	}
	return list
}
