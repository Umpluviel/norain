package netplane

import (
	"errors"
	"net/netip"
	"sync"
)

// VirtualNIC is a 100% pure-Go in-process userspace virtual network interface & packet switch,
// allowing virtual mesh routing even when OS kernel TUN drivers (wintun.dll / /dev/net/tun) are unavailable.
type VirtualNIC struct {
	mu      sync.RWMutex
	Name    string
	CIDR    netip.Prefix
	LocalIP netip.Addr
	peers   map[netip.Addr]chan []byte
	closed  bool
}

func NewVirtualNIC(name, cidr string) (*VirtualNIC, error) {
	pfx, err := netip.ParsePrefix(cidr)
	if err != nil {
		return nil, errors.New("INVALID_ARGUMENT")
	}
	return &VirtualNIC{
		Name:    name,
		CIDR:    pfx.Masked(),
		LocalIP: pfx.Addr(),
		peers:   map[netip.Addr]chan []byte{},
	}, nil
}

func (v *VirtualNIC) RegisterPeer(ip netip.Addr) (<-chan []byte, error) {
	if !v.CIDR.Contains(ip) {
		return nil, errors.New("INVALID_ARGUMENT")
	}
	v.mu.Lock()
	defer v.mu.Unlock()
	if v.closed {
		return nil, errors.New("CLOSED")
	}
	ch := make(chan []byte, 64)
	v.peers[ip] = ch
	return ch, nil
}

// InjectIPv4 routes an IPv4 packet (reads destination IP from bytes 16..19) to the target peer channel.
func (v *VirtualNIC) InjectIPv4(pkt []byte) error {
	if len(pkt) < 20 || pkt[0]>>4 != 4 {
		return errors.New("INVALID_FRAME")
	}
	dst, ok := netip.AddrFromSlice(pkt[16:20])
	if !ok {
		return errors.New("INVALID_FRAME")
	}
	cp := append([]byte(nil), pkt...)
	v.mu.RLock()
	defer v.mu.RUnlock()
	if v.closed {
		return errors.New("CLOSED")
	}
	ch, exists := v.peers[dst]
	if !exists {
		return errors.New("TARGET_UNAVAILABLE")
	}
	select {
	case ch <- cp:
		return nil
	default:
		return errors.New("BACKPRESSURE_DROP")
	}
}

func (v *VirtualNIC) Close() {
	v.mu.Lock()
	defer v.mu.Unlock()
	if v.closed {
		return
	}
	v.closed = true
	for ip, ch := range v.peers {
		close(ch)
		delete(v.peers, ip)
	}
}
