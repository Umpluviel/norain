package nrp

import (
	"context"
	"crypto/tls"
	"errors"
	"io"
	"net"
	"net/netip"
	"sync"
	"sync/atomic"
	"time"

	"github.com/quic-go/quic-go"
)

const quicExitALPN = "norain-tcp-connect/2"

func quicExitConfig() *quic.Config {
	return &quic.Config{
		HandshakeIdleTimeout:       5 * time.Second,
		MaxIdleTimeout:             time.Hour,
		MaxIncomingStreams:         1,
		MaxIncomingUniStreams:      -1,
		RequireStreamCreditRelease: true,
		Allow0RTT:                  false,
	}
}

// DialQUIC uses one reliable bidirectional stream on a dedicated connection.
// It never downgrades to another transport, including on handshake timeout.
func DialQUIC(ctx context.Context, n *Node, exit Address, target string) (net.Conn, error) {
	if n != nil && n.outboundInterface != "" {
		return nil, errors.New("BOUND_INTERFACE_REQUIRES_TCP")
	}
	return dialExit(ctx, n, exit, target, "quic", dialQUICStream)
}

type quicExitStream struct {
	*quic.Stream
	conn              *quic.Conn
	client            bool
	fin, eof, waiting atomic.Bool
}

func (c *quicExitStream) LocalAddr() net.Addr                { return c.conn.LocalAddr() }
func (c *quicExitStream) RemoteAddr() net.Addr               { return c.conn.RemoteAddr() }
func (c *quicExitStream) ConnectionContext() context.Context { return c.conn.Context() }
func (c *quicExitStream) Read(p []byte) (int, error) {
	n, err := c.Stream.Read(p)
	if err == io.EOF {
		c.eof.Store(true)
	}
	return n, err
}

func (c *quicExitStream) CloseWrite() error {
	err := c.Stream.Close()
	if err == nil {
		c.fin.Store(true)
	}
	return err
}

// Stream.Close only queues a FIN. After a graceful bidirectional finish,
// wait for confirmation that the exit has also forwarded the last upload
// bytes to its TCP socket. An abort or concurrent Close never waits.
func (c *quicExitStream) Close() error {
	if c.client && c.fin.Load() && c.eof.Load() && c.waiting.CompareAndSwap(false, true) {
		defer c.conn.CloseWithError(0, "")
		ctx, cancel := context.WithTimeout(c.conn.Context(), 3*time.Second)
		defer cancel()
		ack, err := c.conn.AcceptUniStream(ctx)
		if err != nil {
			return err
		}
		deadline, _ := ctx.Deadline()
		_ = ack.SetReadDeadline(deadline)
		var marker [1]byte
		if _, err := io.ReadFull(ack, marker[:]); err != nil {
			return err
		}
		if marker[0] != 1 {
			return errors.New("INCOMPATIBLE")
		}
		return nil
	}
	return c.conn.CloseWithError(0, "")
}

func (c *quicExitStream) confirm(ctx context.Context, idle time.Duration) {
	ack, err := c.conn.OpenUniStream()
	if err != nil {
		return
	}
	_ = ack.SetWriteDeadline(time.Now().Add(min(idle, 3*time.Second)))
	if _, err = ack.Write([]byte{1}); err != nil || ack.Close() != nil {
		return
	}
	// Closing the connection discards unread stream bytes, even after FIN.
	// Let the client drain its response within the configured idle budget.
	select {
	case <-ctx.Done():
	case <-c.conn.Context().Done():
	case <-time.After(idle):
	}
}

// Bind loopback peers to a loopback-only ephemeral socket. The dialer owns
// this socket and releases it on both handshake failure and session close.
func dialQUICConn(ctx context.Context, addr string, cfg *tls.Config, config *quic.Config) (*quic.Conn, error) {
	ap, err := netip.ParseAddrPort(addr)
	if err != nil || !ap.Addr().IsLoopback() {
		return quic.DialAddr(ctx, addr, cfg, config)
	}
	bind := net.IPv6loopback
	if ap.Addr().Unmap().Is4() {
		bind = net.IPv4(127, 0, 0, 1)
	}
	udp, err := net.ListenUDP("udp", &net.UDPAddr{IP: bind})
	if err != nil {
		return nil, err
	}
	conn, err := quic.Dial(ctx, udp, net.UDPAddrFromAddrPort(ap), cfg, config)
	if err != nil {
		_ = udp.Close()
		return nil, err
	}
	context.AfterFunc(conn.Context(), func() { _ = udp.Close() })
	return conn, nil
}

func dialQUICStream(ctx context.Context, addr string, cfg *tls.Config) (net.Conn, tls.ConnectionState, error) {
	cfg.NextProtos = []string{quicExitALPN}
	config := quicExitConfig()
	config.MaxIncomingStreams = -1
	config.MaxIncomingUniStreams = 1 // server's completion acknowledgment
	conn, err := dialQUICConn(ctx, addr, cfg, config)
	if err != nil {
		return nil, tls.ConnectionState{}, err
	}
	state := conn.ConnectionState()
	if state.Used0RTT || state.TLS.NegotiatedProtocol != quicExitALPN {
		_ = conn.CloseWithError(1, "")
		return nil, tls.ConnectionState{}, errors.New("INCOMPATIBLE")
	}
	stream, err := conn.OpenStreamSync(ctx)
	if err != nil {
		_ = conn.CloseWithError(1, "")
		return nil, tls.ConnectionState{}, err
	}
	return &quicExitStream{Stream: stream, conn: conn, client: true}, state.TLS, nil
}

type quicExitListener struct {
	udp       *net.UDPConn
	transport *quic.Transport
	listener  *quic.Listener
}

func listenQUICExit(n *Node, a *net.TCPAddr, datagrams bool) (*quicExitListener, error) {
	udp, err := net.ListenUDP("udp", &net.UDPAddr{IP: a.IP, Port: a.Port, Zone: a.Zone})
	if err != nil {
		return nil, errors.New("LOCAL_CONFLICT")
	}
	tr := &quic.Transport{Conn: udp}
	cfg := n.Config.Clone()
	cfg.NextProtos = []string{muxALPN, quicExitALPN}
	if n.certificateRefresh {
		// Certificate reload must preserve this listener's application
		// protocols instead of replacing them with the base TCP config.
		cfg.GetConfigForClient = func(*tls.ClientHelloInfo) (*tls.Config, error) {
			fresh, e := n.currentTLSConfig()
			if e != nil {
				return nil, e
			}
			fresh.NextProtos = []string{muxALPN, quicExitALPN}
			return fresh, nil
		}
	}
	config := quicExitConfig()
	config.EnableDatagrams = datagrams
	config.MaxIncomingStreams = 65
	l, err := tr.Listen(cfg, config)
	if err != nil {
		_ = tr.Close()
		_ = udp.Close()
		return nil, err
	}
	return &quicExitListener{udp, tr, l}, nil
}

func (l *quicExitListener) close() {
	_ = l.listener.Close()
	_ = l.transport.Close()
	_ = l.udp.Close()
}

func (s *Service) serveQUIC(l *quicExitListener, stop context.CancelFunc) error {
	// Reserve a separate bound for authenticated peers awaiting a request.
	// Both transports share the smaller exit concurrency budget.
	pending := make(chan struct{}, 32)
	var wg sync.WaitGroup
	defer wg.Wait()
	for {
		conn, err := l.listener.Accept(s.ctx)
		if err != nil {
			if s.ctx.Err() != nil {
				return nil
			}
			stop()
			return err
		}
		select {
		case pending <- struct{}{}:
			wg.Go(func() {
				defer func() { <-pending }()
				s.quicSession(conn)
			})
		default:
			_ = conn.CloseWithError(1, "BUSY")
		}
	}
}

func (s *Service) quicSession(conn *quic.Conn) {
	defer conn.CloseWithError(0, "")
	stop := context.AfterFunc(s.ctx, func() { _ = conn.CloseWithError(0, "") })
	defer stop()
	state := conn.ConnectionState()
	if state.Used0RTT || (state.TLS.NegotiatedProtocol != quicExitALPN && state.TLS.NegotiatedProtocol != muxALPN) || state.TLS.Version != tls.VersionTLS13 ||
		!state.TLS.HandshakeComplete || len(state.TLS.PeerCertificates) == 0 {
		return
	}
	cert := state.TLS.PeerCertificates[0]
	peer := cert.Subject.CommonName
	role, err := CertRole(cert)
	if err != nil || role != "client" || !ValidDeviceID(peer) || cert.VerifyHostname(peer) != nil || s.node.IsRevoked(cert.Raw) {
		return
	}
	defer s.watchMember(state.TLS, func() { _ = conn.CloseWithError(1, "POLICY_DENIED") })()
	if state.TLS.NegotiatedProtocol == muxALPN {
		s.serveMux(conn, peer, role)
		return
	}
	ctx, cancel := context.WithTimeout(s.ctx, 10*time.Second)
	defer cancel()
	stream, err := conn.AcceptStream(ctx)
	if err != nil {
		return
	}
	c := &quicExitStream{Stream: stream, conn: conn}
	deadline, _ := ctx.Deadline()
	_ = c.SetDeadline(deadline)
	req, err := Receive(c)
	if err != nil {
		return
	}
	s.handleTCPConnect(c, peer, role, req, "quic")
	if c.fin.Load() {
		return
	}
	// Allow a rejected opener to read the error before closing the connection.
	_ = c.CloseWrite()
	select {
	case <-conn.Context().Done():
	case <-s.ctx.Done():
	case <-time.After(3 * time.Second):
	}
}
