package multitun

import (
	"encoding/binary"
	"net/netip"

	"gvisor.dev/gvisor/pkg/tcpip/checksum"
)

// Translate rewrites a host packet to its mesh addresses (outbound) or a
// decrypted peer packet to the host's selected /24. Rejection leaves it intact.
func Translate(packet []byte, local netip.Addr, outbound bool) bool {
	if len(packet) < 28 || len(packet) > maxIP || !local.Is4() {
		return false
	}
	ip, segment := packet[:20], packet[20:]
	// This is a local endpoint, not a router. Reject IP options (including
	// source routing) and fragments. Only the Don't Fragment bit may be set.
	if ip[0] != 0x45 || int(binary.BigEndian.Uint16(ip[2:4])) != len(packet) ||
		binary.BigEndian.Uint16(ip[6:8]) & ^uint16(0x4000) != 0 || ip[8] == 0 ||
		checksum.Checksum(ip, 0) != 0xffff {
		return false
	}
	a := local.As4()
	if a[0] != 198 || a[1] != 19 || a[2] == 0 || a[2] == 255 || a[3] == 0 || a[3] == 255 {
		return false
	}
	from, to := [3]byte(a[:3]), [3]byte{10, 66, 0}
	self, peer := ip[15], ip[19]
	if !outbound {
		from, to = to, from
		self, peer = peer, self
	}
	if [3]byte(ip[12:15]) != from || [3]byte(ip[16:19]) != from ||
		self != a[3] || peer == 0 || peer == 255 || peer == self {
		return false
	}
	var field []byte
	switch ip[9] {
	case 1:
		if (segment[0] != 0 && segment[0] != 8) || segment[1] != 0 || checksum.Checksum(segment, 0) != 0xffff {
			return false
		}
	case 6:
		if len(segment) < 20 || binary.BigEndian.Uint16(segment[:2]) == 0 || binary.BigEndian.Uint16(segment[2:4]) == 0 {
			return false
		}
		if offset := int(segment[12]>>4) * 4; offset < 20 || offset > len(segment) {
			return false
		}
		field = segment[16:18]
	case 17:
		if int(binary.BigEndian.Uint16(segment[4:6])) != len(segment) || binary.BigEndian.Uint16(segment[2:4]) == 0 {
			return false
		}
		if binary.BigEndian.Uint16(segment[6:8]) != 0 {
			field = segment[6:8]
		}
	default:
		return false
	}
	if field != nil {
		// Verify the original transport checksum before adjusting only
		// the two IPv4 addresses in the pseudo-header (RFC 1624).
		old := checksum.Checksum(ip[12:20], 0)
		pseudo := checksum.Combine(old, checksum.Combine(uint16(ip[9]), uint16(len(segment))))
		if checksum.Checksum(segment, pseudo) != 0xffff {
			return false
		}
		next := [8]byte{to[0], to[1], to[2], ip[15], to[0], to[1], to[2], ip[19]}
		updated := ^checksum.Checksum(next[:], checksum.Combine(^binary.BigEndian.Uint16(field), ^old))
		if updated == 0 && ip[9] == 17 {
			updated = 0xffff
		}
		binary.BigEndian.PutUint16(field, updated)
	}
	copy(ip[12:15], to[:])
	copy(ip[16:19], to[:])
	binary.BigEndian.PutUint16(ip[10:12], 0)
	binary.BigEndian.PutUint16(ip[10:12], ^checksum.Checksum(ip, 0))
	return true
}
