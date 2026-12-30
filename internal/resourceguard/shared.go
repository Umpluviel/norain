package resourceguard

import (
	"fmt"
	"net"
	"net/netip"

	"norain.local/norain/internal/network/tunnel"
)

// AcquireShared guards the single system adapter across all participating
// profiles. Its connected routes use the host's aliases, not 10.66.0.0/24.
// Close the lease only after closing the shared adapter.
func AcquireShared(ips []netip.Addr) (*Lease, error) {
	if err := tunnel.ValidateSharedIPs(ips); err != nil {
		return nil, err
	}
	return acquire(systemKey, tunnel.SharedAdapterName, func(string) error {
		interfaces, err := net.Interfaces()
		if err != nil {
			return fmt.Errorf("无法检查已有网卡: %w", err)
		}
		routes, err := routePrefixes()
		if err != nil {
			return fmt.Errorf("无法核对系统路由: %w", err)
		}
		return checkShared(ips, interfaces, routes)
	})
}

func checkShared(ips []netip.Addr, interfaces []net.Interface, routes []netip.Prefix) error {
	if err := checkName(tunnel.SharedAdapterName, interfaces); err != nil {
		return err
	}
	// Never take part of a VPN or enterprise route, even if the shared
	// adapter's /24 would win by longest prefix. A default route is fine.
	for _, ip := range ips {
		subnet := netip.PrefixFrom(ip, 24).Masked()
		for _, route := range routes {
			if route.Bits() > 0 && route.Overlaps(subnet) {
				return fmt.Errorf("已有路由 %s 与共享子网 %s 冲突: %w", route, subnet, ErrBusy)
			}
		}
	}
	return nil
}
