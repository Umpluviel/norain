// Package resourceguard coordinates host networking across profiles and users.
// A userspace tunnel never acquires the host lease.
package resourceguard

import (
	"errors"
	"fmt"
	"net"
	"net/netip"
	"strings"
	"sync"

	"norain.local/norain/internal/identity"
	"norain.local/norain/internal/network/tunnel"
)

var ErrBusy = errors.New("系统网卡、路由或代理资源正在使用，已保留原有设置")

// TUN names may differ, but every 3.x system tunnel claims the same subnet,
// policy routing space and resolver policy. The scope must not depend on the
// user's profile, session, home, program version or chosen adapter name.
const systemKey = "Norain3.SystemTunnel"

var proxyIP = netip.MustParseAddr("fd66:6e6f:7261:696e::1")

type Lease struct {
	close func() error
}

func (l *Lease) Close() error { return l.close() }

// AcquireSystem is held until all route, proxy, DNS and tunnel cleanup ends.
// The OS releases the lease even if a process dies without running defers.
func AcquireSystem(name string) (*Lease, error) {
	return acquire(systemKey, name, inspect)
}

// AcquireRecovery requires the same exclusive lease, but a stale route
// is precisely what recovery is intended to remove. It never creates a TUN.
func AcquireRecovery() (*Lease, error) {
	release, err := reserve(systemKey)
	if err != nil {
		return nil, fmt.Errorf("系统网卡仍由其他实例占用: %w", err)
	}
	return &Lease{sync.OnceValue(release)}, nil
}

func acquire(key, name string, check func(string) error) (*Lease, error) {
	if name == "" {
		name = tunnel.InterfaceName
	}
	if err := tunnel.ValidateName(name); err != nil {
		return nil, err
	}
	release, err := reserve(key)
	if err != nil {
		return nil, fmt.Errorf("无法独占系统网络资源: %w", err)
	}
	if err := check(name); err != nil {
		return nil, errors.Join(err, release())
	}
	return &Lease{sync.OnceValue(release)}, nil
}

func inspect(name string) error {
	interfaces, err := net.Interfaces()
	if err != nil {
		return fmt.Errorf("无法检查已有网卡: %w", err)
	}
	if err := checkName(name, interfaces); err != nil {
		return err
	}
	routes, err := routePrefixes()
	if err != nil {
		return fmt.Errorf("无法核对系统路由: %w", err)
	}
	return checkMesh(routes)
}

func checkName(name string, interfaces []net.Interface) error {
	for _, dev := range interfaces {
		if strings.EqualFold(name, dev.Name) {
			return fmt.Errorf("网卡 %q 已存在: %w", dev.Name, ErrBusy)
		}
	}
	return nil
}

// A broader existing route, including a default route, is normal. An equal
// or more specific entry in the virtual subnet could divert member traffic.
func checkMesh(routes []netip.Prefix) error {
	for _, r := range routes {
		mesh := r.Bits() >= identity.Subnet.Bits() && identity.Subnet.Contains(r.Addr())
		if mesh || r.Addr() == proxyIP && r.Bits() == 128 {
			return fmt.Errorf("已有路由 %s 与虚拟网络冲突: %w", r, ErrBusy)
		}
	}
	return nil
}

// CheckProxy runs before the first route mutation. More specific LAN paths
// and original default gateways must remain usable during capture.
func CheckProxy(capture []netip.Prefix) error {
	routes, err := routePrefixes()
	if err != nil {
		return fmt.Errorf("无法核对代理路由: %w", err)
	}
	return checkCapture(capture, routes)
}

func checkCapture(capture, routes []netip.Prefix) error {
	seen := make(map[netip.Prefix]bool, len(capture))
	for _, p := range capture {
		if seen[p] {
			return fmt.Errorf("代理路由 %s 重复", p)
		}
		seen[p] = true
	}
	for _, p := range routes {
		if seen[p] {
			return fmt.Errorf("其他路由已占用代理范围 %s: %w", p, ErrBusy)
		}
	}
	return nil
}

// ValidateListeners catches conflicts before binding the first socket.
// TCP control can legitimately share an IP:port with UDP ICE. The actual
// listen calls remain authoritative for ports occupied by other programs.
func ValidateListeners(udp, relay string, stun []string) error {
	if len(stun) > 4 {
		return errors.New("最多支持四个 STUN 监听地址")
	}
	owners := make(map[netip.AddrPort]string)
	add := func(role, address string) error {
		if !identity.ValidAddress(address) {
			return fmt.Errorf("%s 需要有效的本地 IP 和非零 UDP 端口", role)
		}
		addr := netip.MustParseAddrPort(address)
		if addr.Addr() == proxyIP {
			return fmt.Errorf("%s 不能占用代理虚拟地址", role)
		}
		if prev, found := owners[addr]; found {
			return fmt.Errorf("%s 与 %s 的 UDP 监听地址 %s 冲突", role, prev, addr)
		}
		owners[addr] = role
		return nil
	}
	if udp != "" {
		if err := add("ICE", udp); err != nil {
			return err
		}
	}
	if relay != "" {
		if err := add("TURN", relay); err != nil {
			return err
		}
	}
	for i, s := range stun {
		if err := add(fmt.Sprintf("STUN %d", i+1), s); err != nil {
			return err
		}
	}
	return nil
}
