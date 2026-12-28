package tunnel

import (
	"golang.zx2c4.com/wireguard/tun"
	"net/netip"
	"norain.local/norain/internal/identity"
	"sync"
)

// Every member destination, including the exit itself, stays on WireGuard.
type splitDevice struct {
	tun.Device
	mu     sync.RWMutex
	handle func([]byte)
}

func (t *Tunnel) SetHandler(f func([]byte)) { t.port.mu.Lock(); t.port.handle = f; t.port.mu.Unlock() }
func (t *Tunnel) Deliver(packet []byte) error {
	const pad = 16
	b := make([]byte, pad+len(packet))
	copy(b[pad:], packet)
	_, e := t.port.Write([][]byte{b}, pad)
	return e
}
func (d *splitDevice) Read(b [][]byte, sizes []int, off int) (int, error) {
	for {
		n, e := d.Device.Read(b, sizes, off)
		if e != nil {
			return n, e
		}
		count := 0
		for i := 0; i < n; i++ {
			if sizes[i] < 20 {
				continue
			}
			data := b[i][off : off+sizes[i]]
			if data[0]>>4 == 4 && identity.Subnet.Contains(netip.AddrFrom4([4]byte(data[16:20]))) {
				if i != count {
					copy(b[count][off:], data)
					sizes[count] = len(data)
				}
				count++
				continue
			}
			d.mu.RLock()
			if d.handle != nil {
				d.handle(data)
			}
			d.mu.RUnlock()
		}
		if count > 0 {
			return count, nil
		}
	}
}
