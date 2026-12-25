// Standard Hysteria 2 over QUIC. The legacy private TCP/TLS framing is not
// negotiated and is never used as a fallback.
package proto

import (
	"context"
	"crypto/sha256"
	"crypto/subtle"
	"crypto/tls"
	"errors"
	"net"
	"net/netip"
	"strings"
	"sync"
	"time"
	"unicode"

	"norain.local/norain/internal/routing"

	hc "github.com/apernet/hysteria/core/v2/client"
	he "github.com/apernet/hysteria/core/v2/errors"
	hs "github.com/apernet/hysteria/core/v2/server"
)

type hyPassword [32]byte

func (p hyPassword) Authenticate(_ net.Addr, supplied string, _ uint64) (bool, string) {
	got := sha256.Sum256([]byte(supplied))
	if subtle.ConstantTimeCompare(p[:], got[:]) != 1 {
		return false, ""
	}
	return true, "hy2"
}
func validHYPassword(p string) bool {
	return p != "" && len(p) <= 1024 && strings.TrimSpace(p) == p && strings.IndexFunc(p, unicode.IsControl) < 0
}

// Numeric targets avoid resolving the same name differently between policy
// checks and dialing. Never inherit the upstream unrestricted default outbound.
type hyAllowed map[netip.AddrPort]struct{}

func (a hyAllowed) check(s string) (netip.AddrPort, error) {
	dst, err := netip.ParseAddrPort(s)
	if _, ok := a[dst]; err != nil || !ok {
		return netip.AddrPort{}, errors.New("POLICY_DENIED")
	}
	return dst, nil
}
func (a hyAllowed) TCP(_ *hs.RequestInfo, s string) (net.Conn, error) {
	dst, err := a.check(s)
	if err != nil {
		return nil, err
	}
	return net.DialTimeout("tcp", dst.String(), 5*time.Second)
}
func (a hyAllowed) CheckUDP(_ *hs.RequestInfo, s string) error { _, err := a.check(s); return err }
func (a hyAllowed) UDP(_ *hs.RequestInfo, s string) (hs.UDPConn, error) {
	_, err := a.check(s)
	if err != nil {
		return nil, err
	}
	// One connected socket per allowed destination also filters unrelated replies.
	return a.newUDP(), nil
}

func hyPolicy(listen, pass string, allow []string, cfg *tls.Config) (hyAllowed, error) {
	bind, e := netip.ParseAddrPort(listen)
	if e != nil || bind.Addr().Unmap().IsUnspecified() || bind.Addr().Unmap().IsMulticast() || !validHYPassword(pass) || cfg == nil || len(cfg.Certificates) == 0 || len(allow) == 0 || len(allow) > 128 {
		return nil, errors.New("INVALID_ARGUMENT")
	}
	a := hyAllowed{}
	for _, s := range allow {
		normalized, e := hyTarget(s)
		if e != nil {
			return nil, e
		}
		dst, e := netip.ParseAddrPort(normalized)
		if e != nil || dst.Port() == 0 || dst.Addr().IsUnspecified() || dst.Addr().IsMulticast() || dst.Addr().Zone() != "" {
			return nil, errors.New("INVALID_ARGUMENT")
		}
		a[dst] = struct{}{}
	}
	return a, nil
}

func ServeHysteria2Tunnel(ctx context.Context, listen, authPassword string, allow []string, tlsCfg *tls.Config, ready func(string)) error {
	a, err := hyPolicy(listen, authPassword, allow, tlsCfg)
	if err != nil {
		return err
	}
	c, err := net.ListenPacket("udp", listen)
	if err != nil {
		return errors.New("LOCAL_CONFLICT")
	}
	defer c.Close()
	srv, err := hs.NewServer(&hs.Config{Conn: c, Authenticator: hyPassword(sha256.Sum256([]byte(authPassword))), Outbound: a, TLSConfig: hs.TLSConfig{Certificates: tlsCfg.Certificates}, UDPIdleTimeout: 30 * time.Second})
	if err != nil {
		return errors.New("INVALID_TLS_CONFIG")
	}
	closeServer := sync.OnceFunc(func() { _ = srv.Close() })
	defer closeServer()
	stop := context.AfterFunc(ctx, closeServer)
	defer stop()
	if ready != nil {
		ready(c.LocalAddr().String())
	}
	if err = srv.Serve(); err != nil && ctx.Err() == nil {
		return errors.New("CHANNEL_FAILED")
	}
	return nil
}

func hyTarget(target string) (string, error) {
	canonical, err := routing.Normalize(target)
	if err != nil {
		return "", errors.New("INVALID_ARGUMENT")
	}
	return canonical, nil
}

type hySocket struct{ conn net.PacketConn }

func (s hySocket) New(net.Addr) (net.PacketConn, error) { return s.conn, nil }

func hyConnect(ctx context.Context, endpoint, pass string, cfg *tls.Config) (hc.Client, error) {
	if !validHYPassword(pass) {
		return nil, errors.New("INVALID_ARGUMENT")
	}
	if cfg == nil || cfg.InsecureSkipVerify || cfg.ServerName == "" || cfg.VerifyConnection != nil {
		return nil, errors.New("INVALID_TLS_CONFIG")
	}
	endpoint, err := hyTarget(endpoint)
	if err != nil {
		return nil, err
	}
	host, port, err := net.SplitHostPort(endpoint)
	if err != nil || host == "" {
		return nil, errors.New("INVALID_ARGUMENT")
	}
	ips, err := net.DefaultResolver.LookupNetIP(ctx, "ip", host)
	if err != nil || len(ips) == 0 {
		return nil, errors.New("TARGET_UNAVAILABLE")
	}
	addr, err := netip.ParseAddrPort(net.JoinHostPort(ips[0].Unmap().String(), port))
	if err != nil || addr.Port() == 0 || addr.Addr().IsUnspecified() || addr.Addr().IsMulticast() {
		return nil, errors.New("INVALID_ARGUMENT")
	}
	local := &net.UDPAddr{}
	network := "udp4"
	if addr.Addr().Is6() {
		network = "udp6"
	}
	if addr.Addr().IsLoopback() {
		local.IP = net.IPv4(127, 0, 0, 1)
		if addr.Addr().Is6() {
			local.IP = net.IPv6loopback
		}
	}
	socket, err := net.ListenUDP(network, local)
	if err != nil {
		return nil, errors.New("LOCAL_CONFLICT")
	}
	stop := context.AfterFunc(ctx, func() { _ = socket.Close() })
	c, _, err := hc.NewClient(&hc.Config{ConnFactory: hySocket{socket}, ServerAddr: net.UDPAddrFromAddrPort(addr), Auth: pass,
		TLSConfig: hc.TLSConfig{ServerName: cfg.ServerName, RootCAs: cfg.RootCAs, VerifyPeerCertificate: cfg.VerifyPeerCertificate, GetClientCertificate: cfg.GetClientCertificate}})
	stop()
	if err != nil {
		_ = socket.Close()
		var auth he.AuthError
		// The upstream transport wraps some TLS verification failures as flat errors.
		var cert *tls.CertificateVerificationError

		if errors.As(err, &auth) {
			return nil, errors.New("AUTH_FAILED")
		}
		if errors.As(err, &cert) || strings.Contains(err.Error(), "tls: failed to verify certificate:") {
			return nil, errors.New("INVALID_TLS_CONFIG")
		}
		return nil, errors.New("TARGET_UNAVAILABLE")
	}
	if ctx.Err() != nil {
		_ = c.Close()
		return nil, ctx.Err()
	}
	return c, nil
}

type hyStream struct {
	net.Conn
	release func()
}

func (s *hyStream) Close() error { s.release(); return nil }

func DialHysteria2Tunnel(ctx context.Context, endpoint, target, authPassword string, tlsCfg *tls.Config) (net.Conn, error) {
	target, err := hyTarget(target)
	if err != nil {
		return nil, err
	}
	ctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	c, err := hyConnect(ctx, endpoint, authPassword, tlsCfg)
	if err != nil {
		return nil, err
	}
	closeClient := sync.OnceFunc(func() { _ = c.Close() })
	stop := context.AfterFunc(ctx, closeClient)
	stream, err := c.TCP(target)
	if !stop() || err != nil {
		closeClient()
		var reject he.DialError
		if errors.As(err, &reject) {
			return nil, errors.New("POLICY_DENIED")
		}
		return nil, errors.New("CHANNEL_FAILED")
	}
	return &hyStream{stream, sync.OnceFunc(func() { _ = stream.Close(); closeClient() })}, nil
}
