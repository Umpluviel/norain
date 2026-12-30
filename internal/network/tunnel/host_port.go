package tunnel

import (
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"net"
	"net/netip"

	"gvisor.dev/gvisor/pkg/buffer"
	"gvisor.dev/gvisor/pkg/tcpip"
	"gvisor.dev/gvisor/pkg/tcpip/checksum"
	"gvisor.dev/gvisor/pkg/tcpip/network/ipv4"
	"gvisor.dev/gvisor/pkg/tcpip/stack"
	"gvisor.dev/gvisor/pkg/tcpip/transport/icmp"
	"gvisor.dev/gvisor/pkg/tcpip/transport/tcp"
	"gvisor.dev/gvisor/pkg/tcpip/transport/udp"
)

// HostPort exchanges complete IPv4 datagrams in the signed mesh's address
// space. Only the system adapter process knows the host-side address aliases.
type HostPort struct {
	u    *userStack
	in   chan []byte
	done chan struct{}
}

func (t *Tunnel) AttachHost() (*HostPort, error) {
	u := t.Net
	if u == nil {
		return nil, errors.New("共享网卡仅可连接用户态网络")
	}
	u.mu.Lock()
	defer u.mu.Unlock()
	if u.closed {
		return nil, net.ErrClosed
	}
	if u.host != nil {
		return nil, errors.New("此网络已连接共享网卡")
	}
	u.host = &HostPort{u: u, in: make(chan []byte, 256), done: make(chan struct{})}
	return u.host, nil
}

func (p *HostPort) Close() error {
	p.u.mu.Lock()
	defer p.u.mu.Unlock()
	if p.u.host == p {
		p.u.host = nil
		close(p.done)
	}
	return nil
}

func (p *HostPort) Receive(ctx context.Context) ([]byte, error) {
	select {
	case <-p.done:
		return nil, net.ErrClosed
	case <-ctx.Done():
		return nil, ctx.Err()
	case b := <-p.in:
		select {
		case <-p.done:
			return nil, net.ErrClosed
		default:
			return b, nil
		}
	}
}

func (p *HostPort) Send(b []byte) error {
	u := p.u
	u.mu.RLock()
	defer u.mu.RUnlock()
	if u.host != p {
		return net.ErrClosed
	}
	if !u.forHost(b, true) {
		return errors.New("数据包地址、协议或端口不适用于此网络")
	}
	packet := stack.NewPacketBuffer(stack.PacketBufferOptions{Payload: buffer.MakeWithData(b)})
	defer packet.DecRef()
	var packets stack.PacketBufferList
	packets.PushBack(packet)
	n, err := u.link.WritePackets(packets)
	if err != nil {
		return errors.New(err.String())
	}
	if n == 0 {
		return errors.New("共享网卡队列已满")
	}
	return nil
}

func (u *userStack) deliverHost(b []byte) bool {
	u.mu.RLock()
	defer u.mu.RUnlock()
	if u.host == nil || !u.forHost(b, false) {
		return false
	}
	// A slow or dead broker cannot block userspace services. A missed
	// packet must not be reinjected into the other stack either.
	select {
	case u.host.in <- bytes.Clone(b):
	default:
	}
	return true
}

// Inspect the actual endpoint table, including ephemeral ports, connections
// in progress and wildcard listeners. A userspace socket always has priority.
func (u *userStack) forHost(b []byte, outgoing bool) bool {
	if len(b) < 28 || len(b) > MTU || b[0] != 0x45 || int(binary.BigEndian.Uint16(b[2:])) != len(b) ||
		binary.BigEndian.Uint16(b[6:]) & ^uint16(0x4000) != 0 || b[8] == 0 || checksum.Checksum(b[:20], 0) != 0xffff {
		return false
	}
	local, peer := netip.AddrFrom4([4]byte(b[16:20])), netip.AddrFrom4([4]byte(b[12:16]))
	if outgoing {
		local, peer = peer, local
	}
	if local != u.ip || !u.peers[peer] {
		return false
	}
	proto := tcpip.TransportProtocolNumber(b[9])
	id := stack.TransportEndpointID{LocalAddress: tcpip.AddrFrom4(local.As4()), RemoteAddress: tcpip.AddrFrom4(peer.As4())}
	switch proto {
	case tcp.ProtocolNumber, udp.ProtocolNumber:
		if proto == tcp.ProtocolNumber {
			if len(b) < 40 || b[32]>>4 < 5 || 20+int(b[32]>>4)*4 > len(b) {
				return false
			}
		} else if int(binary.BigEndian.Uint16(b[24:])) != len(b)-20 {
			return false
		}
		id.RemotePort = binary.BigEndian.Uint16(b[20:])
		id.LocalPort = binary.BigEndian.Uint16(b[22:])
		if outgoing {
			id.RemotePort, id.LocalPort = id.LocalPort, id.RemotePort
		}
		if id.RemotePort == 0 || id.LocalPort == 0 {
			return false
		}
	case icmp.ProtocolNumber4:
		// The mesh stack answers incoming echo requests even without a host.
		if b[21] != 0 || outgoing && b[20] != 8 || !outgoing && b[20] != 0 {
			return false
		}
		id.LocalPort = binary.BigEndian.Uint16(b[24:])
	default:
		return false
	}
	return u.stack.FindTransportEndpoint(ipv4.ProtocolNumber, proto, id, meshNIC) == nil
}
