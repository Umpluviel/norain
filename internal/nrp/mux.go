package nrp

import (
	"context"
	"encoding/binary"
	"errors"
	"io"
	"net"
	"slices"
	"sync"
	"sync/atomic"
	"time"

	"github.com/quic-go/quic-go"
)

const muxALPN = "norain-exit/3"
const MaxUDPPayload = 1100

type ExitCapabilities struct {
	TCP, QUIC, Datagram, Multiplex, IP bool
	MaxPayload                         int
}

func (s *Service) exitFeatures() Object {
	quicEnabled := s.tcpExit != nil && s.tcpExit.quicEnabled || s.udpExit != nil || s.ipHandler != nil
	limit := 0
	if s.udpExit != nil || s.ipHandler != nil {
		limit = MaxUDPPayload
	}
	return Object{"tcp": s.tcpExit != nil, "quic": quicEnabled, "multiplex": quicEnabled, "datagram": s.udpExit != nil, "ip": s.ipHandler != nil, "max_payload": limit}
}

func parseFeatures(r Object) (ExitCapabilities, error) {
	var c ExitCapabilities
	for k, p := range map[string]*bool{"tcp": &c.TCP, "quic": &c.QUIC, "multiplex": &c.Multiplex, "datagram": &c.Datagram, "ip": &c.IP} {
		val, ok := r[k].(bool)
		if !ok {
			return c, errors.New("INCOMPATIBLE")
		}
		*p = val
	}
	limit, ok := r["max_payload"].(float64)
	if !ok || c.QUIC != c.Multiplex || (c.Datagram || c.IP) && (!c.QUIC || limit != MaxUDPPayload) {
		return c, errors.New("INCOMPATIBLE")
	}
	c.MaxPayload = int(limit)
	return c, nil
}

// Stream zero carries capabilities and completion records. A confirmation
// applies to one business stream only; it never closes the shared session.
type muxSession struct {
	conn     *quic.Conn
	control  *quic.Stream
	features ExitCapabilities
	writeMu  sync.Mutex
	mu       sync.Mutex
	streams  map[quic.StreamID]*muxStream
	packets  map[quic.StreamID]*packetConn
	outgoing chan packetWrite
}

func newMux(c *quic.Conn, control *quic.Stream) *muxSession {
	m := &muxSession{conn: c, control: control, streams: make(map[quic.StreamID]*muxStream), packets: make(map[quic.StreamID]*packetConn), outgoing: make(chan packetWrite, 64)}
	if d := c.ConnectionState().SupportsDatagrams; d.Local && d.Remote {
		go m.readPackets()
		go m.sendPackets()
	}
	return m
}
func (m *muxSession) close() { _ = m.conn.CloseWithError(0, "") }
func (s *Service) serveMux(conn *quic.Conn, peer, role string) {
	if s.healthOnly || s.isolated.Load() || slices.Contains(s.settings.Blocked, peer) {
		return
	}
	ctx, cancel := context.WithTimeout(conn.Context(), 8*time.Second)
	defer cancel()
	control, err := conn.AcceptStream(ctx)
	if err != nil || control.StreamID() != 0 {
		return
	}
	deadline, _ := ctx.Deadline()
	_ = control.SetDeadline(deadline)
	req, err := Receive(control)
	if err != nil || req["action"] != "exit_capabilities" || req["network"] != s.node.Network || req["version"] != float64(1) || len(req) != 4 {
		return
	}
	op, _ := req["operation_id"].(string)
	if !operationPattern.MatchString(op) {
		return
	}
	reply := s.exitFeatures()
	reply["operation_id"] = op
	reply["device"] = s.node.Device
	reply["version"] = 1
	if d := conn.ConnectionState().SupportsDatagrams; !d.Remote || !d.Local {
		reply["ip"] = false
		reply["datagram"] = false
		reply["max_payload"] = 0
	}
	if Send(control, reply) != nil {
		return
	}
	_ = control.SetDeadline(time.Time{})
	m := newMux(conn, control)
	s.muxActive.Add(1)
	defer s.muxActive.Add(-1)
	var wg sync.WaitGroup
	defer wg.Wait()
	defer m.close()
	// No more client messages are legal on the control stream.
	wg.Go(func() { var b [1]byte; _, _ = control.Read(b[:]); m.close() })
	for {
		st, err := conn.AcceptStream(conn.Context())
		if err != nil {
			return
		}
		wg.Go(func() {
			defer st.ReleaseStreamCredit()
			defer st.CancelRead(0)
			defer st.Close()
			_ = st.SetDeadline(time.Now().Add(8 * time.Second))
			r, err := Receive(st)
			if err != nil {
				return
			}
			cert := conn.ConnectionState().TLS.PeerCertificates[0]
			if s.node.IsRevoked(cert.Raw) || time.Now().After(cert.NotAfter) {
				m.close()
				return
			}
			switch r["action"] {
			case "udp_connect", "ip_tunnel":
				s.handlePackets(m, st, peer, r)
			default:
				c := &muxStream{Stream: st, m: m}
				s.handleTCPConnect(c, peer, role, r, "quic")
				m.notify(st.StreamID(), c.confirmed.Load())
			}
		})
	}
}
func (m *muxSession) notify(id quic.StreamID, ok bool) {
	m.writeMu.Lock()
	defer m.writeMu.Unlock()
	var b [9]byte
	binary.BigEndian.PutUint64(b[:], uint64(id))
	if ok {
		b[8] = 1
	}
	_ = m.control.SetWriteDeadline(time.Now().Add(3 * time.Second))
	if _, err := m.control.Write(b[:]); err != nil {
		m.close()
	}
}
func (m *muxSession) readNotifications() {
	defer m.close()
	for {
		var b [9]byte
		if _, err := io.ReadFull(m.control, b[:]); err != nil {
			return
		}
		id := quic.StreamID(binary.BigEndian.Uint64(b[:]))
		m.mu.Lock()
		c := m.streams[id]
		m.mu.Unlock()
		if c != nil {
			if b[8] == 0 {
				c.cancel()
			}
			select {
			case c.ack <- b[8]:
			default:
			}
		}
	}
}

type muxStream struct {
	*quic.Stream
	m                           *muxSession
	ctx                         context.Context
	cancel                      context.CancelFunc
	ack                         chan byte
	fin, eof, confirmed, closed atomic.Bool
}

func (c *muxStream) Transport() string                  { return "quic" }
func (c *muxStream) ConnectionContext() context.Context { return c.ctx }
func (c *muxStream) RemoteAddr() net.Addr               { return c.m.conn.RemoteAddr() }
func (c *muxStream) LocalAddr() net.Addr                { return c.m.conn.LocalAddr() }
func (c *muxStream) Read(p []byte) (int, error) {
	n, err := c.Stream.Read(p)
	if err == io.EOF {
		c.eof.Store(true)
	}
	return n, err
}
func (c *muxStream) CloseWrite() error {
	err := c.Stream.Close()
	if err == nil {
		c.fin.Store(true)
	}
	return err
}
func (c *muxStream) Close() error {
	if !c.closed.CompareAndSwap(false, true) {
		return nil
	}
	if c.cancel != nil {
		defer c.cancel()
		defer func() { c.m.mu.Lock(); delete(c.m.streams, c.StreamID()); c.m.mu.Unlock() }()
		if c.fin.Load() && c.eof.Load() {
			select {
			case code := <-c.ack:
				if code == 1 {
					return nil
				}
			case <-c.ctx.Done():
			case <-time.After(3 * time.Second):
			}
			c.CancelRead(1)
			c.CancelWrite(1)
			return errors.New("CHANNEL_FAILED")
		}
	}
	c.CancelRead(1)
	c.CancelWrite(1)
	return nil
}
