package nrp

import (
	"context"
	"encoding/binary"
	"errors"
	"io"
	"net"
	"os"
	"sync"
	"time"

	"github.com/quic-go/quic-go"
)

// DATAGRAM frames have an eight-byte business stream ID in network order.
// IDs cannot be reused on the same QUIC connection. Queues are per association.
type packetConn struct {
	m           *muxSession
	st          *quic.Stream
	ctx         context.Context
	cancel      context.CancelFunc
	incoming    chan []byte
	read, write packetDeadline
	once        sync.Once
}
type packetWrite struct {
	packet []byte
	owner  *packetConn
	result chan error
}
type packetDeadline struct {
	mu      sync.Mutex
	t       time.Time
	changed chan struct{}
}

func (d *packetDeadline) set(t time.Time) error {
	d.mu.Lock()
	defer d.mu.Unlock()
	if d.changed != nil {
		close(d.changed)
	}
	d.t = t
	d.changed = make(chan struct{})
	return nil
}
func (d *packetDeadline) wait() (time.Time, <-chan struct{}) {
	d.mu.Lock()
	defer d.mu.Unlock()
	if d.changed == nil {
		d.changed = make(chan struct{})
	}
	return d.t, d.changed
}
func (p *packetConn) SetReadDeadline(t time.Time) error  { return p.read.set(t) }
func (p *packetConn) SetWriteDeadline(t time.Time) error { return p.write.set(t) }
func (p *packetConn) SetDeadline(t time.Time) error {
	_ = p.SetReadDeadline(t)
	return p.SetWriteDeadline(t)
}
func (p *packetConn) Transport() string                  { return "quic" }
func (p *packetConn) ConnectionContext() context.Context { return p.ctx }
func (p *packetConn) LocalAddr() net.Addr                { return p.m.conn.LocalAddr() }
func (p *packetConn) RemoteAddr() net.Addr               { return p.m.conn.RemoteAddr() }
func (m *muxSession) attach(st *quic.Stream) *packetConn {
	ctx, cancel := context.WithCancel(m.conn.Context())
	p := &packetConn{m: m, st: st, ctx: ctx, cancel: cancel, incoming: make(chan []byte, 64)}
	m.mu.Lock()
	m.packets[st.StreamID()] = p
	m.mu.Unlock()
	return p
}
func (p *packetConn) Close() error {
	p.once.Do(func() {
		p.cancel()
		p.m.mu.Lock()
		delete(p.m.packets, p.st.StreamID())
		p.m.mu.Unlock()
		_ = p.st.Close()
		p.st.CancelRead(0)
	})
	return nil
}
func (p *packetConn) watch() {
	var b [1]byte
	_, _ = p.st.Read(b[:])
	_ = p.Close()
}
func (m *muxSession) readPackets() {
	for {
		d, err := m.conn.ReceiveDatagram(m.conn.Context())
		if err != nil {
			return
		}
		if len(d) < 8 || len(d) > 8+MaxUDPPayload {
			continue
		}
		id := quic.StreamID(binary.BigEndian.Uint64(d))
		m.mu.Lock()
		p := m.packets[id]
		m.mu.Unlock()
		if p != nil {
			select {
			case p.incoming <- d[8:]:
			default:
			}
		}
	}
}

// quic-go can block on a full send queue. A single pump bounds blocked
// senders and lets individual callers honor cancellation and write deadlines.
func (m *muxSession) sendPackets() {
	for {
		select {
		case <-m.conn.Context().Done():
			return
		case w := <-m.outgoing:
			if w.owner.ctx.Err() != nil {
				continue
			}
			err := m.conn.SendDatagram(w.packet)
			var large *quic.DatagramTooLargeError
			if errors.As(err, &large) {
				err = errors.New("DATAGRAM_TOO_LARGE")
			}
			w.result <- err
		}
	}
}
func (p *packetConn) Read(b []byte) (int, error) {
	for {
		if p.ctx.Err() != nil {
			return 0, net.ErrClosed
		}
		t, changed := p.read.wait()
		var deadline <-chan time.Time
		if !t.IsZero() {
			if !time.Now().Before(t) {
				return 0, os.ErrDeadlineExceeded
			}
			deadline = time.After(time.Until(t))
		}
		select {
		case <-p.ctx.Done():
			return 0, net.ErrClosed
		case <-changed:
			continue
		case <-deadline:
			return 0, os.ErrDeadlineExceeded
		case d := <-p.incoming:
			if p.ctx.Err() != nil {
				return 0, net.ErrClosed
			}
			n := copy(b, d)
			if n < len(d) {
				return n, io.ErrShortBuffer
			}
			return n, nil
		}
	}
}
func (p *packetConn) Write(b []byte) (int, error) {
	if len(b) > MaxUDPPayload {
		return 0, errors.New("DATAGRAM_TOO_LARGE")
	}
	w := packetWrite{owner: p, packet: make([]byte, len(b)+8), result: make(chan error, 1)}
	binary.BigEndian.PutUint64(w.packet, uint64(p.st.StreamID()))
	copy(w.packet[8:], b)
	queue := p.m.outgoing
	for {
		if p.ctx.Err() != nil {
			return 0, net.ErrClosed
		}
		t, changed := p.write.wait()
		var deadline <-chan time.Time
		if !t.IsZero() {
			if !time.Now().Before(t) {
				return 0, os.ErrDeadlineExceeded
			}
			deadline = time.After(time.Until(t))
		}
		select {
		case <-p.ctx.Done():
			return 0, net.ErrClosed
		case <-changed:
			continue
		case <-deadline:
			return 0, os.ErrDeadlineExceeded
		case queue <- w:
			queue = nil
		case err := <-w.result:
			if err != nil {
				return 0, err
			}
			return len(b), nil
		}
	}
}
