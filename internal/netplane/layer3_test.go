package netplane

import (
	"bytes"
	"encoding/binary"
	"net/netip"
	"testing"
	"time"
)

func fragment(id uint32, body []byte, pos int) []byte {
	start := pos * chunkSize
	b := make([]byte, headerSize)
	binary.BigEndian.PutUint32(b, id)
	binary.BigEndian.PutUint16(b[4:], uint16(len(body)))
	b[6] = byte(pos)
	return append(b, body[start:min(len(body), start+chunkSize)]...)
}
func TestIPFragmentWindow(t *testing.T) {
	now := time.Unix(987, 0)
	var a assembler
	id := uint32(0)
	for _, mtu := range []int{1280, 1400, 1500, 9000} {
		for _, n := range []int{chunkSize - 1, chunkSize, chunkSize + 1, mtu - 1, mtu, mtu + 1} {
			id++
			b := make([]byte, n)
			for i := range b {
				b[i] = byte(i * 7)
			}
			b[0] = 0x60
			binary.BigEndian.PutUint16(b[4:], uint16(n-40))
			for pos := (n - 1) / chunkSize; pos >= 0; pos-- {
				f := fragment(id, b, pos)
				got := a.add(f, mtu, now)
				if pos == 0 && n <= mtu {
					if !bytes.Equal(got, b) {
						t.Fatalf("mtu=%d len=%d: body mismatch", mtu, n)
					}
				} else if got != nil {
					t.Fatalf("mtu=%d len=%d premature or oversize delivery", mtu, n)
				}
				if a.add(f, mtu, now) != nil {
					t.Fatal("duplicate delivery")
				}
			}
		}
	}
	b := make([]byte, 1280)
	first, last := fragment(100, b, 0), fragment(100, b, 1)
	a.add(first, 1280, now)
	first[headerSize]++
	a.add(first, 1280, now)
	if a.add(last, 1280, now) != nil {
		t.Fatal("conflicting duplicate accepted")
	}
	a.add(fragment(101, b, 0), 1280, now)
	if a.add(fragment(101, b, 1), 1280, now.Add(3*time.Second)) != nil || a.slots[101%windowSize].buf != nil {
		t.Fatal("expired fragment retained")
	}
	a.add(fragment(102, b, 0), 1280, now)
	a.add(fragment(102+windowSize, b, 0), 1280, now)
	if a.add(fragment(102, b, 1), 1280, now) != nil {
		t.Fatal("out of window")
	}
	if !bytes.Equal(a.add(fragment(102+windowSize, b, 1), 1280, now), b) {
		t.Fatal("old id overwrote live slot")
	}
	for _, bad := range [][]byte{nil, make([]byte, headerSize), fragment(0, b, 0), fragment(200, b, 0)[:100], append(fragment(200, b, 1), 0), make([]byte, frameSize+1)} {
		if a.add(bad, 1280, now) != nil {
			t.Fatal("invalid fragment accepted")
		}
	}
}
func TestTunnelAddressPolicy(t *testing.T) {
	for _, addresses := range [][3]string{{"10.11.12.1", "10.11.12.2", "10.11.12.3"}, {"fd77::1", "fd77::2", "fd77::3"}} {
		src, dst, foreign := netip.MustParseAddr(addresses[0]), netip.MustParseAddr(addresses[1]), netip.MustParseAddr(addresses[2])
		local, remote := []netip.Prefix{netip.PrefixFrom(src, src.BitLen())}, []netip.Prefix{netip.PrefixFrom(dst, dst.BitLen())}
		packet := make([]byte, 80)
		start := 8
		if src.Is4() {
			start = 12
			packet[0] = 0x45
			packet[3] = 80
		} else {
			packet[0] = 0x60
			packet[5] = 40
		}
		offset := start + len(src.AsSlice())
		copy(packet[start:], src.AsSlice())
		copy(packet[offset:], dst.AsSlice())
		if !permitted(packet, local, remote) || permitted(packet, remote, local) || permitted(packet[:79], local, remote) {
			t.Fatal("wrong family/direction/length")
		}
		copy(packet[start:], foreign.AsSlice())
		if permitted(packet, local, remote) {
			t.Fatal("foreign source accepted")
		}
		copy(packet[start:], src.AsSlice())
		copy(packet[offset:], foreign.AsSlice())
		if permitted(packet, local, remote) {
			t.Fatal("foreign target accepted")
		}
	}
}
