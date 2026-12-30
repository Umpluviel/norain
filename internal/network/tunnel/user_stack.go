package tunnel

import (
	"bytes"
	"context"
	"errors"
	"net"
	"net/netip"
	"os"
	"sync"
	"time"

	"golang.zx2c4.com/wireguard/tun"
	"gvisor.dev/gvisor/pkg/buffer"
	"gvisor.dev/gvisor/pkg/tcpip"
	"gvisor.dev/gvisor/pkg/tcpip/adapters/gonet"
	"gvisor.dev/gvisor/pkg/tcpip/header"
	"gvisor.dev/gvisor/pkg/tcpip/link/channel"
	"gvisor.dev/gvisor/pkg/tcpip/network/ipv4"
	"gvisor.dev/gvisor/pkg/tcpip/stack"
	"gvisor.dev/gvisor/pkg/tcpip/transport/icmp"
	"gvisor.dev/gvisor/pkg/tcpip/transport/tcp"
	"gvisor.dev/gvisor/pkg/tcpip/transport/udp"
	"gvisor.dev/gvisor/pkg/waiter"

	"norain.local/norain/internal/identity"
)

// Drive the same gVisor stack directly so host and userspace sockets can
// share a WireGuard identity. Both use the same bounded packet queue.
type userStack struct {
	stack  *stack.Stack
	link   *channel.Endpoint
	events chan tun.Event
	ip     netip.Addr
	peers  map[netip.Addr]bool

	mu     sync.RWMutex
	closed bool
	host   *HostPort
}

const meshNIC = 1

func newUserStack(ip netip.Addr, r identity.Roster) (*userStack, error) {
	s := stack.New(stack.Options{
		NetworkProtocols:   []stack.NetworkProtocolFactory{ipv4.NewProtocol},
		TransportProtocols: []stack.TransportProtocolFactory{tcp.NewProtocol, udp.NewProtocol, icmp.NewProtocol4},
		HandleLocal:        true,
	})
	u := &userStack{stack: s, link: channel.New(1024, MTU, ""), events: make(chan tun.Event, 1), ip: ip, peers: make(map[netip.Addr]bool)}
	for _, m := range r.Members {
		if m.IP != ip && identity.Subnet.Contains(m.IP) {
			u.peers[m.IP] = true
		}
	}
	sack := tcpip.TCPSACKEnabled(true)
	err := s.SetTransportProtocolOption(tcp.ProtocolNumber, &sack)
	if err == nil {
		err = s.CreateNIC(meshNIC, u.link)
	}
	if err == nil {
		err = s.AddProtocolAddress(meshNIC, tcpip.ProtocolAddress{
			Protocol: ipv4.ProtocolNumber, AddressWithPrefix: tcpip.AddrFrom4(ip.As4()).WithPrefix(),
		}, stack.AddressProperties{})
	}
	if err != nil {
		u.Close()
		return nil, errors.New(err.String())
	}
	s.SetRouteTable([]tcpip.Route{{Destination: header.IPv4EmptySubnet, NIC: meshNIC}})
	u.events <- tun.EventUp
	return u, nil
}

func (*userStack) Name() (string, error)      { return "go", nil }
func (*userStack) File() *os.File             { return nil }
func (*userStack) MTU() (int, error)          { return MTU, nil }
func (*userStack) BatchSize() int             { return 1 }
func (u *userStack) Events() <-chan tun.Event { return u.events }
func (u *userStack) Close() error {
	u.mu.Lock()
	defer u.mu.Unlock()
	if !u.closed {
		u.closed = true
		if u.host != nil {
			close(u.host.done)
			u.host = nil
		}
		u.stack.Destroy()
		u.link.Close()
		close(u.events)
	}
	return nil
}

func (u *userStack) Read(bufs [][]byte, sizes []int, off int) (int, error) {
	p := u.link.ReadContext(context.Background())
	if p == nil {
		return 0, net.ErrClosed
	}
	view := p.ToView()
	p.DecRef()
	defer view.Release()
	sizes[0] = copy(bufs[0][off:], view.AsSlice())
	return 1, nil
}

func (u *userStack) Write(bufs [][]byte, off int) (int, error) {
	for _, b := range bufs {
		data := b[off:]
		if u.deliverHost(data) {
			continue
		}
		if len(data) < 20 || data[0]>>4 != 4 {
			continue
		}
		p := stack.NewPacketBuffer(stack.PacketBufferOptions{Payload: buffer.MakeWithData(data)})
		u.link.InjectInbound(ipv4.ProtocolNumber, p)
		p.DecRef()
	}
	return len(bufs), nil
}

func meshAddr(a netip.AddrPort) tcpip.FullAddress {
	return tcpip.FullAddress{NIC: meshNIC, Addr: tcpip.AddrFromSlice(a.Addr().AsSlice()), Port: a.Port()}
}
func (u *userStack) ListenTCPAddrPort(a netip.AddrPort) (*gonet.TCPListener, error) {
	return gonet.ListenTCP(u.stack, meshAddr(a), ipv4.ProtocolNumber)
}
func (u *userStack) DialContextTCPAddrPort(ctx context.Context, a netip.AddrPort) (*gonet.TCPConn, error) {
	return gonet.DialContextTCP(ctx, u.stack, meshAddr(a), ipv4.ProtocolNumber)
}
func (u *userStack) ListenUDPAddrPort(a netip.AddrPort) (*gonet.UDPConn, error) {
	local := meshAddr(a)
	return gonet.DialUDP(u.stack, &local, nil, ipv4.ProtocolNumber)
}
func (u *userStack) DialUDPAddrPort(local, remote netip.AddrPort) (*gonet.UDPConn, error) {
	dst := meshAddr(remote)
	if !local.IsValid() {
		return gonet.DialUDP(u.stack, nil, &dst, ipv4.ProtocolNumber)
	}
	src := meshAddr(local)
	return gonet.DialUDP(u.stack, &src, &dst, ipv4.ProtocolNumber)
}

func (u *userStack) echo(ip netip.Addr, data []byte, timeout time.Duration) ([]byte, netip.Addr, error) {
	var queue waiter.Queue
	ep, err := u.stack.NewEndpoint(icmp.ProtocolNumber4, ipv4.ProtocolNumber, &queue)
	if err != nil {
		return nil, netip.Addr{}, errors.New(err.String())
	}
	defer ep.Close()
	dst := meshAddr(netip.AddrPortFrom(ip, 0))
	if err := ep.Connect(dst); err != nil {
		return nil, netip.Addr{}, errors.New(err.String())
	}
	entry, ready := waiter.NewChannelEntry(waiter.EventIn)
	queue.EventRegister(&entry)
	defer queue.EventUnregister(&entry)
	if _, err := ep.Write(bytes.NewReader(data), tcpip.WriteOptions{}); err != nil {
		return nil, netip.Addr{}, errors.New(err.String())
	}
	select {
	case <-time.After(timeout):
		return nil, netip.Addr{}, os.ErrDeadlineExceeded
	case <-ready:
	}
	buf := make([]byte, MTU)
	w := tcpip.SliceWriter(buf)
	result, err := ep.Read(&w, tcpip.ReadOptions{NeedRemoteAddr: true})
	if err != nil {
		return nil, netip.Addr{}, errors.New(err.String())
	}
	from, _ := netip.AddrFromSlice(result.RemoteAddr.Addr.AsSlice())
	return buf[:result.Count], from, nil
}
