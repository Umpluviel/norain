package nrp

import (
	"context"
	"crypto/tls"
	"errors"
	"net"
	"os"
	"path/filepath"
	"strconv"
	"time"

	"norain.local/norain/internal/routing"
)

// LockForward allows only one forward-runtime writer per node home.
func LockForward(home string) (*os.File, error) {
	return lockNode(filepath.Join(home, "forward.lock"))
}

// ResolveTCPExit accepts a registered locator or an explicitly configured
// static peer. Static peers do not require an inbound registration callback.
// Each actual dial independently checks the remote certificate and role.
func ResolveTCPExit(n *Node, device string) (Address, error) {
	if n == nil || !n.IsClient() || !ValidDeviceID(device) || device == n.Device {
		return Address{}, errors.New("INVALID_ARGUMENT")
	}
	local, err := Local(n)
	if err != nil {
		return Address{}, err
	}
	result, err := Call(n, local, Object{"action": "tcp_exit_lookup", "target": device})
	return exitAddress(device, result, err)
}

func exitAddress(device string, result Object, err error) (Address, error) {
	if err != nil {
		return Address{}, err
	}
	host, _ := result["host"].(string)
	port, _ := result["port"].(float64)
	if result["target"] != device || !isValidPeerHost(host) || port < 1 || port > 65535 || port != float64(int(port)) {
		return Address{}, errors.New("INCOMPATIBLE")
	}
	return Address{Device: device, Host: host, Port: int(port)}, nil
}

// DialTCP opens a dedicated authenticated stream. ctx bounds setup only.
// On success the caller owns the stream and must close it.
func DialTCP(ctx context.Context, n *Node, exit Address, target string) (net.Conn, error) {
	return dialExit(ctx, n, exit, target, "tcp", n.dialTLSStream)
}

type dialExitStream func(context.Context, string, *tls.Config) (net.Conn, tls.ConnectionState, error)

func (n *Node) dialTLSStream(ctx context.Context, addr string, cfg *tls.Config) (net.Conn, tls.ConnectionState, error) {
	host, _, err := net.SplitHostPort(addr)
	if err != nil {
		return nil, tls.ConnectionState{}, err
	}
	dialer, err := n.tcpDialer(host, 0)
	if err != nil {
		return nil, tls.ConnectionState{}, err
	}
	d := tls.Dialer{Config: cfg, NetDialer: dialer}
	c, err := d.DialContext(ctx, "tcp", addr)
	if err != nil {
		return nil, tls.ConnectionState{}, err
	}
	return c, c.(*tls.Conn).ConnectionState(), nil
}

func abortExit(c net.Conn) {
	if tlsConn, ok := c.(*tls.Conn); ok {
		c = tlsConn.NetConn()
	}
	// A normal FIN permits more upload bytes. Revocation and cancellation
	// must instead interrupt both halves, including a waiting local proxy.
	if tcp, ok := c.(*net.TCPConn); ok {
		_ = tcp.SetLinger(0)
	}
	_ = c.Close()
}

func dialExit(ctx context.Context, n *Node, exit Address, target, transport string, dial dialExitStream) (net.Conn, error) {
	if n == nil || n.Config == nil || !n.IsClient() || !ValidDeviceID(exit.Device) ||
		exit.Device == n.Device || exit.Port < 1 || exit.Port > 65535 {
		return nil, errors.New("INVALID_ARGUMENT")
	}
	if exit.Host == "" {
		exit.Host = Host
	}
	target, err := routing.Normalize(target)
	if err != nil || !isValidPeerHost(exit.Host) {
		return nil, errors.New("INVALID_ARGUMENT")
	}
	ctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	cfg, err := n.currentTLSConfig()
	if err != nil {
		return nil, err
	}
	cfg.ServerName = exit.Device
	c, state, err := dial(ctx, net.JoinHostPort(exit.Host, strconv.Itoa(exit.Port)), cfg)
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
	accepted := false
	defer func() {
		if !accepted {
			abortExit(c)
		}
	}()
	interrupt := context.AfterFunc(ctx, func() { abortExit(c) })
	defer interrupt()
	if len(state.PeerCertificates) == 0 || state.Version != tls.VersionTLS13 || !state.HandshakeComplete {
		return nil, errors.New("IDENTITY_MISMATCH")
	}
	cert := state.PeerCertificates[0]
	role, err := CertRole(cert)
	if err != nil || role != "server" || cert.Subject.CommonName != exit.Device || n.IsRevoked(cert.Raw) {
		return nil, errors.New("IDENTITY_MISMATCH")
	}
	op := ID()
	req := Object{"action": "tcp_connect", "network": n.Network, "version": 1, "operation_id": op, "target": target}
	if err := Send(c, req); err != nil {
		return nil, errors.New("CHANNEL_FAILED")
	}
	response, err := Receive(c)
	if ctx.Err() != nil {
		return nil, ctx.Err()
	}
	if err != nil {
		return nil, errors.New("CHANNEL_FAILED")
	}
	if response["operation_id"] != op || response["device"] != exit.Device || response["version"] != float64(1) {
		return nil, errors.New("INCOMPATIBLE")
	}
	if code, exists := response["error"]; exists {
		switch code {
		case "POLICY_DENIED", "GRANT_REQUIRED", "BUSY", "TARGET_UNAVAILABLE", "INCOMPATIBLE", "INVALID_ARGUMENT":
			return nil, errors.New(code.(string))
		default:
			return nil, errors.New("CHANNEL_FAILED")
		}
	}
	if response["state"] != "tcp_connected" || response["target"] != target || response["transport"] != transport {
		return nil, errors.New("INCOMPATIBLE")
	}
	if !interrupt() {
		return nil, ctx.Err()
	}
	accepted = true
	return c, nil
}
