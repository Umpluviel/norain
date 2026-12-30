package identity

import "net/netip"

// SharedSubnet is the local view of the meshes attached to the shared TUN.
// Roster addresses and WireGuard selectors always remain in Subnet.
var SharedSubnet = netip.MustParsePrefix("198.19.0.0/16")

func IsVirtualIP(ip netip.Addr) bool {
	ip = ip.Unmap()
	return Subnet.Contains(ip) || SharedSubnet.Contains(ip)
}
