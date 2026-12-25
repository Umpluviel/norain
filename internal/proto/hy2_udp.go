package proto

import (
	"context"
	"crypto/tls"
	"errors"
	hc "github.com/apernet/hysteria/core/v2/client"
	"io"
	"net"
	"net/netip"
	"sync"
	"time"
)

// core/v2 serializes into a 4096-byte buffer before fragmentation and
// silently drops oversized messages. Reserve space for addresses and headers.
const maxHY2Payload = 3800

type hyDatagram struct {
	data []byte
	from string
	err  error
}
type hyUDPOutbound struct {
	allowed hyAllowed
	mu      sync.Mutex
	conns   map[netip.AddrPort]*net.UDPConn
	done    chan struct{}
	replies chan hyDatagram
}

func (a hyAllowed) newUDP() *hyUDPOutbound {
	return &hyUDPOutbound{allowed: a, conns: make(map[netip.AddrPort]*net.UDPConn), done: make(chan struct{}), replies: make(chan hyDatagram, 8)}
}

func (s *hyUDPOutbound) Close() error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.conns != nil {
		close(s.done)
		for _, c := range s.conns {
			_ = c.Close()
		}
		s.conns = nil
	}
	return nil
}
func (s *hyUDPOutbound) ReadFrom(b []byte) (int, string, error) {
	select {
	case <-s.done:
		return 0, "", net.ErrClosed
	case d := <-s.replies:
		if len(b) < len(d.data) || len(d.data) > maxHY2Payload {
			return 0, "", io.ErrShortBuffer
		}
		return copy(b, d.data), d.from, d.err
	}
}
func (s *hyUDPOutbound) receive(c *net.UDPConn, from string) {
	buf := make([]byte, 65535)
	for {
		n, err := c.Read(buf)
		select {
		case <-s.done:
			return
		case s.replies <- hyDatagram{append([]byte(nil), buf[:n]...), from, err}:
		}
		if err != nil {
			return
		}
	}
}
func (s *hyUDPOutbound) WriteTo(b []byte, target string) (int, error) {
	if len(b) > maxHY2Payload {
		return 0, io.ErrShortBuffer
	}
	dst, err := s.allowed.check(target)
	if err != nil {
		return 0, err
	}
	s.mu.Lock()
	if s.conns == nil {
		s.mu.Unlock()
		return 0, net.ErrClosed
	}
	c := s.conns[dst]
	if c == nil {
		c, err = net.DialUDP("udp", nil, net.UDPAddrFromAddrPort(dst))
		if err != nil {
			s.mu.Unlock()
			return 0, err
		}
		s.conns[dst] = c
		go s.receive(c, dst.String())
	}
	s.mu.Unlock()
	return c.Write(b)
}

// Hysteria2UDP is a single authenticated UDP association with one receiver.
// Send can address multiple destinations, subject to server authorization.
type Hysteria2UDP struct {
	sendMu  sync.Mutex
	closed  bool
	session hc.HyUDPConn
	close   func()
}

func (s *Hysteria2UDP) Close() error {
	s.sendMu.Lock()
	defer s.sendMu.Unlock()
	if !s.closed {
		s.closed = true
		s.close()
	}
	return nil
}
func (s *Hysteria2UDP) Send(payload []byte, addr string) error {
	s.sendMu.Lock()
	defer s.sendMu.Unlock()
	if s.closed {
		return net.ErrClosed
	}
	dst, err := hyTarget(addr)
	if err != nil || len(payload) > maxHY2Payload {
		return errors.New("INVALID_ARGUMENT")
	}
	return s.session.Send(payload, dst)
}
func (s *Hysteria2UDP) Receive() ([]byte, string, error) { return s.session.Receive() }

func DialHysteria2UDP(ctx context.Context, endpoint, pass string, cfg *tls.Config) (*Hysteria2UDP, error) {
	ctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	c, err := hyConnect(ctx, endpoint, pass, cfg)
	if err != nil {
		return nil, err
	}
	session, err := c.UDP()
	if err != nil {
		_ = c.Close()
		return nil, errors.New("UNSUPPORTED")
	}
	return &Hysteria2UDP{session: session, close: func() { _ = session.Close(); _ = c.Close() }}, nil
}
