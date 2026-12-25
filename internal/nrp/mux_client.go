package nrp

import (
	"context"
	"crypto/tls"
	"errors"
	"net"
	"strconv"

	"syscall"
	"time"

	"norain.local/norain/internal/routing"
)

// ExitClient owns one reusable QUIC connection for a registered exit.
// It never replays an operation once a business stream has been opened.
type ExitClient struct {
	n            *Node
	device, mode string
	gate         chan struct{}
	life         context.Context
	stop         context.CancelFunc
	addr         Address
	mux          *muxSession
	closed       bool
}

func NewExitClient(n *Node, device, transport string) (*ExitClient, error) {
	if n == nil || n.Config == nil || !n.IsClient() || device == n.Device || !ValidDeviceID(device) {
		return nil, errors.New("INVALID_ARGUMENT")
	}
	switch transport {
	case "udp":
		transport = "quic"
	case "quic", "tcp", "auto":
	default:
		return nil, errors.New("INVALID_ARGUMENT")
	}
	life, stop := context.WithCancel(context.Background())
	return &ExitClient{n: n, device: device, mode: transport, gate: make(chan struct{}, 1), life: life, stop: stop}, nil
}
func (x *ExitClient) Close() error {
	x.stop()
	x.gate <- struct{}{}
	defer func() { <-x.gate }()
	x.closed = true
	if x.mux != nil {
		x.mux.close()
		x.mux = nil
	}
	return nil
}
func (x *ExitClient) lookup(ctx context.Context) (Address, error) {
	local, err := Local(x.n)
	if err != nil {
		return Address{}, err
	}
	r, err := x.metadata(ctx, local, Object{"action": "tcp_exit_lookup", "target": x.device})
	return exitAddress(x.device, r, err)
}

func (x *ExitClient) metadata(ctx context.Context, a Address, req Object) (Object, error) {
	if x.life.Err() != nil {
		return nil, net.ErrClosed
	}
	ctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	stop := context.AfterFunc(x.life, cancel)
	defer stop()
	cfg := x.n.Config.Clone()
	cfg.ServerName = a.Device
	if a.Host == "" {
		a.Host = Host
	}
	c, state, err := dialTLSStream(ctx, net.JoinHostPort(a.Host, strconv.Itoa(a.Port)), cfg)
	if err != nil {
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}
		var certErr *tls.CertificateVerificationError
		if errors.As(err, &certErr) {
			return nil, errors.New("IDENTITY_MISMATCH")
		}
		return nil, errors.New("TARGET_UNAVAILABLE")
	}
	defer c.Close()
	if len(state.PeerCertificates) == 0 {
		return nil, errors.New("IDENTITY_MISMATCH")
	}
	cert := state.PeerCertificates[0]
	role, err := CertRole(cert)
	if err != nil || cert.Subject.CommonName != a.Device || x.n.IsRevoked(cert.Raw) || a.Device == x.device && role != "server" {
		return nil, errors.New("IDENTITY_MISMATCH")
	}
	interrupt := context.AfterFunc(ctx, func() { abortExit(c) })
	defer interrupt()
	r, err := callOnConn(x.n, a, req, c)
	if ctx.Err() != nil {
		return nil, ctx.Err()
	}
	return r, err
}

func (x *ExitClient) Capabilities(ctx context.Context) (ExitCapabilities, error) {
	if err := ctx.Err(); err != nil {
		return ExitCapabilities{}, err
	}
	a, err := x.lookup(ctx)
	if err != nil {
		return ExitCapabilities{}, err
	}
	return x.features(ctx, a)
}

func (x *ExitClient) features(ctx context.Context, a Address) (ExitCapabilities, error) {
	r, err := x.metadata(ctx, a, Object{"action": "exit_capabilities"})
	if err != nil {
		return ExitCapabilities{}, err
	}
	if err = ctx.Err(); err != nil {
		return ExitCapabilities{}, err
	}
	return parseFeatures(r)
}

func (x *ExitClient) session(ctx context.Context, packets bool) (Address, *muxSession, error) {
	select {
	case x.gate <- struct{}{}:
		defer func() { <-x.gate }()
	case <-ctx.Done():
		return Address{}, nil, ctx.Err()
	case <-x.life.Done():
		return Address{}, nil, net.ErrClosed
	}
	ctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	stop := context.AfterFunc(x.life, cancel)
	defer stop()
	if x.closed {
		return Address{}, nil, net.ErrClosed
	}
	if err := ctx.Err(); err != nil {
		return Address{}, nil, err
	}
	a, err := x.lookup(ctx)
	if err != nil {
		return a, nil, err
	}
	if x.mode == "tcp" {
		if packets {
			return a, nil, errors.New("DATAGRAM_UNAVAILABLE")
		}
		return a, nil, nil
	}
	if x.mux != nil {
		if x.addr == a && x.mux.conn.Context().Err() == nil {
			cert := x.mux.conn.ConnectionState().TLS.PeerCertificates[0]
			if x.n.IsRevoked(cert.Raw) || time.Now().After(cert.NotAfter) {
				x.mux.close()
				x.mux = nil
				return a, nil, errors.New("IDENTITY_MISMATCH")
			}
			return a, x.mux, nil
		}
		x.mux.close()
		x.mux = nil
	}
	fallback := x.mode == "auto" && !packets
	if fallback {
		caps, err := x.features(ctx, a)
		if err != nil {
			return a, nil, err
		}
		if !caps.TCP {
			return a, nil, errors.New("POLICY_DENIED")
		}
		if !caps.QUIC {
			return a, nil, nil
		}
	}
	m, err := x.openMux(ctx, a)
	if err != nil {
		if fallback && errors.Is(err, errQUICUnavailable) && ctx.Err() == nil {
			return a, nil, nil
		}
		return a, nil, err
	}
	x.addr, x.mux = a, m
	return a, m, nil
}

var errQUICUnavailable = errors.New("TARGET_UNAVAILABLE")

func (x *ExitClient) openMux(ctx context.Context, a Address) (*muxSession, error) {
	cfg := x.n.Config.Clone()
	cfg.ServerName = a.Device
	cfg.NextProtos = []string{muxALPN}
	config := quicExitConfig()
	config.MaxIncomingStreams = -1
	config.EnableDatagrams = true
	config.HandshakeIdleTimeout = 2 * time.Second
	config.MaxIdleTimeout = 30 * time.Second
	addr := net.JoinHostPort(a.Host, strconv.Itoa(a.Port))
	q, err := dialQUICConn(ctx, addr, cfg, config)
	if err != nil {
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}
		var cert *tls.CertificateVerificationError
		if errors.As(err, &cert) {
			return nil, errors.New("IDENTITY_MISMATCH")
		}
		var ne net.Error
		if errors.As(err, &ne) && ne.Timeout() || errors.Is(err, syscall.ECONNREFUSED) || errors.Is(err, syscall.ENETUNREACH) || errors.Is(err, syscall.EHOSTUNREACH) {
			return nil, errQUICUnavailable
		}
		return nil, errors.New("TARGET_UNAVAILABLE")
	}
	success := false
	defer func() {
		if !success {
			_ = q.CloseWithError(1, "")
		}
	}()
	state := q.ConnectionState()
	if state.Used0RTT || state.TLS.NegotiatedProtocol != muxALPN || state.TLS.Version != tls.VersionTLS13 || !state.TLS.HandshakeComplete || len(state.TLS.PeerCertificates) == 0 {
		return nil, errors.New("IDENTITY_MISMATCH")
	}
	cert := state.TLS.PeerCertificates[0]
	role, err := CertRole(cert)
	if err != nil || role != "server" || cert.Subject.CommonName != a.Device || x.n.IsRevoked(cert.Raw) {
		return nil, errors.New("IDENTITY_MISMATCH")
	}
	st, err := q.OpenStreamSync(ctx)
	if err != nil {
		return nil, err
	}
	stop := context.AfterFunc(ctx, func() { _ = q.CloseWithError(1, "") })
	defer stop()
	_ = st.SetDeadline(time.Now().Add(5 * time.Second))
	op := ID()
	if Send(st, Object{"network": x.n.Network, "action": "exit_capabilities", "operation_id": op, "version": 1}) != nil {
		return nil, errors.New("CHANNEL_FAILED")
	}
	r, err := Receive(st)
	if err != nil || r["device"] != a.Device || r["operation_id"] != op || r["version"] != float64(1) {
		return nil, errors.New("INCOMPATIBLE")
	}
	features, err := parseFeatures(r)
	if err != nil || !features.Multiplex || (features.IP || features.Datagram) && (!state.SupportsDatagrams.Remote || !state.SupportsDatagrams.Local) {
		return nil, errors.New("INCOMPATIBLE")
	}
	if !stop() {
		return nil, ctx.Err()
	}
	_ = st.SetDeadline(time.Time{})
	m := newMux(q, st)
	m.features = features
	go m.readNotifications()
	success = true
	return m, nil
}

type directExit struct{ *tls.Conn }

func (c *directExit) Transport() string { return "tcp" }

func (x *ExitClient) DialTCP(ctx context.Context, target string) (net.Conn, error) {
	a, m, err := x.session(ctx, false)
	if err != nil {
		return nil, err
	}
	if m == nil {
		c, err := DialTCP(ctx, x.n, a, target)
		if err != nil {
			return nil, err
		}
		return &directExit{c.(*tls.Conn)}, nil
	}
	return dialExit(ctx, x.n, a, target, "quic", func(ctx context.Context, _ string, _ *tls.Config) (net.Conn, tls.ConnectionState, error) {
		st, err := m.conn.OpenStreamSync(ctx)
		if err != nil {
			return nil, tls.ConnectionState{}, err
		}
		sub, cancel := context.WithCancel(m.conn.Context())
		c := &muxStream{Stream: st, m: m, ctx: sub, cancel: cancel, ack: make(chan byte, 1)}
		m.mu.Lock()
		m.streams[st.StreamID()] = c
		m.mu.Unlock()
		return c, m.conn.ConnectionState().TLS, nil
	})
}

func (x *ExitClient) DialUDP(ctx context.Context, target string) (net.Conn, error) {
	name, err := routing.Normalize(target)
	if err != nil {
		return nil, errors.New("INVALID_ARGUMENT")
	}
	return x.dialPacket(ctx, "udp_connect", name)
}
func (x *ExitClient) DialIP(ctx context.Context) (net.Conn, error) {
	return x.dialPacket(ctx, "ip_tunnel", "")
}
func (x *ExitClient) dialPacket(ctx context.Context, action, target string) (net.Conn, error) {
	ctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	a, m, err := x.session(ctx, true)
	if err != nil {
		return nil, err
	}
	if action == "udp_connect" && !m.features.Datagram || action == "ip_tunnel" && !m.features.IP {
		return nil, errors.New("DATAGRAM_UNAVAILABLE")
	}
	st, err := m.conn.OpenStreamSync(ctx)
	if err != nil {
		return nil, err
	}
	p := m.attach(st)
	stop := context.AfterFunc(ctx, func() { _ = p.Close() })
	defer stop()
	success := false
	defer func() {
		if !success {
			_ = p.Close()
		}
	}()
	op := ID()
	if Send(st, Object{"version": 1, "action": action, "target": target, "network": x.n.Network, "operation_id": op}) != nil {
		return nil, errors.New("CHANNEL_FAILED")
	}
	r, err := Receive(st)
	if err != nil {
		return nil, errors.New("CHANNEL_FAILED")
	}
	if r["device"] != a.Device || r["operation_id"] != op || r["version"] != float64(1) {
		return nil, errors.New("INCOMPATIBLE")
	}
	if code, present := r["error"]; present {
		switch code {
		case "POLICY_DENIED", "GRANT_REQUIRED", "BUSY", "TARGET_UNAVAILABLE", "INCOMPATIBLE", "INVALID_ARGUMENT":
			return nil, errors.New(code.(string))
		}
		return nil, errors.New("CHANNEL_FAILED")
	}
	if r["state"] != action || r["target"] != target || r["transport"] != "quic" {
		return nil, errors.New("INCOMPATIBLE")
	}
	if !stop() {
		return nil, ctx.Err()
	}
	go p.watch()
	success = true
	return p, nil
}
