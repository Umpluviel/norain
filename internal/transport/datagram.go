package transport

import (
	"errors"
	"net"
	"net/netip"
)

// MaxPayload is the package's conservative cap for ordinary UDP payloads.
// Transport adapters must supply any smaller path-specific limit.
const MaxPayload = 65507

var ErrTooLarge = errors.New("datagram exceeds negotiated payload limit")

// CheckDatagram validates one entire message. Empty datagrams are valid.
func (d Decision) CheckDatagram(payload []byte) error {
	if d.State != Active || d.Actual != UDP || d.Service != Datagram || d.Limit <= 0 || d.Limit > MaxPayload {
		return ErrNotNegotiated
	}
	if len(payload) > d.Limit {
		return ErrTooLarge
	}
	return nil
}

// UDPReader reads ordinary UDP, not QUIC packets. One reader per receive loop.
// Reserve a full UDP packet so an oversized message is dropped in its entirety,
// even on systems that silently truncate short receive buffers.
type UDPReader struct {
	buf [65535]byte
}

// Read returns an independent copy and its sender. The caller owns deadlines,
// source validation and authorization. No packet is read without negotiation.
func (r *UDPReader) Read(conn *net.UDPConn, d Decision) ([]byte, netip.AddrPort, error) {
	if err := d.CheckDatagram(nil); err != nil {
		return nil, netip.AddrPort{}, err
	}
	n, from, err := conn.ReadFromUDPAddrPort(r.buf[:])
	if err != nil {
		return nil, netip.AddrPort{}, err
	}
	if err := d.CheckDatagram(r.buf[:n]); err != nil {
		return nil, from, err
	}
	return append([]byte{}, r.buf[:n]...), from, nil
}
