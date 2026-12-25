package netplane

import (
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"slices"
	"strings"
	"time"
)

type PacketDevice interface {
	ReadPacket(context.Context) ([]byte, error)
	WritePacket(context.Context, []byte) error
	Close() error
}

type TUNConfig struct {
	Name              string
	Addresses, Routes []netip.Prefix
	DNS               []netip.Addr
	MTU               int
	Mode              string
}

func (c TUNConfig) Validate() error {
	if c.Name == "" || strings.ContainsAny(c.Name, "\x00/\\") || len(c.Addresses) == 0 || c.MTU < 1280 || c.MTU > 9000 {
		return errors.New("invalid interface or MTU")
	}
	families := map[bool]bool{}
	for _, p := range c.Addresses {
		a := p.Addr()
		if !a.IsGlobalUnicast() || a.Is4In6() || !p.IsValid() || families[a.Is4()] {
			return errors.New("expected at most one unicast address per family")
		}
		families[a.Is4()] = true
	}
	for _, a := range c.DNS {
		if !a.IsGlobalUnicast() || a.Is4In6() || a.Zone() != "" || !families[a.Is4()] {
			return errors.New("invalid DNS address")
		}
	}
	switch c.Mode {
	case "lan", "global":
		if len(c.Routes) != 0 {
			return errors.New("explicit routes require split mode")
		}
	case "split":
		if len(c.Routes) == 0 {
			return errors.New("missing split routes")
		}
		for _, r := range c.Routes {
			if !r.IsValid() || r.Bits() == 0 || r != r.Masked() || r.Addr().Is4In6() || !families[r.Addr().Is4()] {
				return errors.New("invalid split route")
			}
		}
	default:
		return errors.New("invalid tunnel mode")
	}
	return nil
}

// EffectiveRoutes computes desired networks only. No system settings are changed.
func (c TUNConfig) EffectiveRoutes() ([]netip.Prefix, error) {
	if err := c.Validate(); err != nil {
		return nil, err
	}
	var out []netip.Prefix
	for _, a := range c.Addresses {
		p := a.Masked()
		if c.Mode == "global" {
			p = netip.PrefixFrom(a.Addr(), 0).Masked()
		}
		out = append(out, p)
	}
	for _, r := range c.Routes {
		if !slices.Contains(out, r) {
			out = append(out, r)
		}
	}
	return out, nil
}

// TunnelConfig binds the authenticated peer to permitted source and destination ranges.
type TunnelConfig struct {
	MTU           int
	Local, Remote []netip.Prefix
}

func inPrefixes(a netip.Addr, ranges []netip.Prefix) bool {
	if !a.IsGlobalUnicast() || a.Is4In6() {
		return false
	}
	for _, p := range ranges {
		if p.Contains(a) {
			return true
		}
	}
	return false
}

func permitted(pkt []byte, src, dst []netip.Prefix) bool {
	if len(pkt) < 20 {
		return false
	}
	var s, d netip.Addr
	switch pkt[0] >> 4 {
	case 4:
		h := int(pkt[0]&15) * 4
		if h < 20 || h > len(pkt) || int(binary.BigEndian.Uint16(pkt[2:])) != len(pkt) {
			return false
		}
		s = netip.AddrFrom4([4]byte(pkt[12:16]))
		d = netip.AddrFrom4([4]byte(pkt[16:20]))
	case 6:
		if len(pkt) < 40 || int(binary.BigEndian.Uint16(pkt[4:]))+40 != len(pkt) {
			return false
		}
		s = netip.AddrFrom16([16]byte(pkt[8:24]))
		d = netip.AddrFrom16([16]byte(pkt[24:40]))
	default:
		return false
	}
	return s != d && inPrefixes(s, src) && inPrefixes(d, dst)
}

// Each message contains a sequence number, total IP length and fragment index.
// Fragments are fixed-size except the last. A bounded sliding window accepts
// reordering without retaining duplicate or incomplete packets indefinitely.
const (
	frameSize  = 1100
	headerSize = 7
	chunkSize  = frameSize - headerSize
	windowSize = 64
)

type partial struct {
	id    uint32
	mask  uint16
	buf   []byte
	until time.Time
}
type assembler struct {
	latest uint32
	slots  [windowSize]partial
}

func (a *assembler) add(b []byte, mtu int, now time.Time) []byte {
	if len(b) <= headerSize || len(b) > frameSize {
		return nil
	}
	id := binary.BigEndian.Uint32(b)
	n := int(binary.BigEndian.Uint16(b[4:]))
	i := int(b[6])
	start := i * chunkSize
	if id == 0 || n < 20 || n > mtu || start >= n || len(b)-headerSize != min(chunkSize, n-start) {
		return nil
	}
	if id > a.latest {
		a.latest = id
	} else if a.latest-id >= windowSize {
		return nil
	}
	s := &a.slots[id%windowSize]
	if s.id != id {
		*s = partial{id: id, buf: make([]byte, n), until: now.Add(3 * time.Second)}
	}
	if len(s.buf) != n || !now.Before(s.until) {
		s.buf = nil
		return nil
	}
	if s.mask&(1<<i) != 0 {
		if !bytes.Equal(s.buf[start:start+len(b)-headerSize], b[headerSize:]) {
			s.buf = nil
		}
		return nil
	}
	copy(s.buf[start:], b[headerSize:])
	s.mask |= 1 << i
	if s.mask != (1<<((n+chunkSize-1)/chunkSize))-1 {
		return nil
	}
	out := s.buf
	s.buf = nil
	return out
}

func sendPackets(ctx context.Context, dev PacketDevice, c net.Conn, cfg TunnelConfig) error {
	var frame [frameSize]byte
	var seq uint32
	for {
		pkt, err := dev.ReadPacket(ctx)
		if err != nil {
			return err
		}
		if len(pkt) > cfg.MTU || !permitted(pkt, cfg.Local, cfg.Remote) {
			continue
		}
		seq++
		if seq == 0 {
			return errors.New("tunnel sequence exhausted")
		}
		binary.BigEndian.PutUint32(frame[:], seq)
		binary.BigEndian.PutUint16(frame[4:], uint16(len(pkt)))
		for i := 0; len(pkt) > 0; i++ {
			frame[6] = byte(i)
			n := copy(frame[headerSize:], pkt)
			count, err := c.Write(frame[:headerSize+n])
			if err != nil {
				return err
			}
			if count != headerSize+n {
				return io.ErrShortWrite
			}
			pkt = pkt[n:]
		}
	}
}

func receivePackets(ctx context.Context, dev PacketDevice, c net.Conn, cfg TunnelConfig) error {
	var frame [frameSize + 1]byte
	var a assembler
	for {
		n, err := c.Read(frame[:])
		if err != nil {
			return err
		}
		if n == 0 {
			return io.ErrNoProgress
		}
		pkt := a.add(frame[:n], cfg.MTU, time.Now())
		if !permitted(pkt, cfg.Remote, cfg.Local) {
			continue
		}
		if err := dev.WritePacket(ctx, pkt); err != nil {
			return err
		}
	}
}

// RunTunnel owns both endpoints once validated. The connection must preserve
// datagram boundaries and must already be bound to an authorized IP peer.
func RunTunnel(ctx context.Context, dev PacketDevice, c net.Conn, cfg TunnelConfig) error {
	if dev == nil || c == nil || cfg.MTU < 1280 || cfg.MTU > 9000 || len(cfg.Local) == 0 || len(cfg.Remote) == 0 {
		return errors.New("invalid IP tunnel configuration")
	}
	for _, group := range [][]netip.Prefix{cfg.Local, cfg.Remote} {
		for _, p := range group {
			if !p.IsValid() || p.Addr().Is4In6() {
				return fmt.Errorf("invalid peer prefix %v", p)
			}
		}
	}
	child, cancel := context.WithCancel(ctx)
	done := make(chan error, 2)
	go func() { done <- sendPackets(child, dev, c, cfg) }()
	go func() { done <- receivePackets(child, dev, c, cfg) }()
	var err error
	pending := 2
	select {
	case <-ctx.Done():
		err = ctx.Err()
	case err = <-done:
		pending--
	}
	cancel()
	c.Close()
	dev.Close()
	for range pending {
		<-done
	}
	return err
}
