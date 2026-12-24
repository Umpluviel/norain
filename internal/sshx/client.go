package sshx

import (
	"bytes"
	"context"
	"crypto/tls"
	"errors"
	"net"
	"strings"
	"time"

	"golang.org/x/crypto/ssh"
	"norain.local/norain/internal/nlan"
	"norain.local/norain/internal/nrp"
	"norain.local/norain/internal/proto"
)

type DialOptions struct {
	Endpoint      string // host:port (or TargetDevice when Carrier == "nrp")
	Carrier       string // "tcp", "tls", "nlan", "nrp", "http", "https", "socks5"
	CarrierPSK    string // for "nlan"
	ProxyEndpoint string // for proxy carriers ("http", "https", "socks5")
	CAFile        string // for "tls" / "https"
	NRPNode       *nrp.Node
	NRPRelay      *nrp.Address
	Username      string
	Password      string
	HostKeyFP     string // pinned SHA256:... fingerprint (mandatory unless empty in explicit dry-run)
	Timeout       time.Duration
}

// Dial connects an RFC 4253 SSH-2.0 client over any supported encrypted carrier
// (TCP, TLS 1.3, NLAN/1 intranet protocol, NRP mTLS/E2E relay, or standard proxies).
func Dial(ctx context.Context, opt DialOptions) (*ssh.Client, error) {
	if opt.Timeout <= 0 {
		opt.Timeout = 10 * time.Second
	}
	carrier := strings.ToLower(strings.TrimSpace(opt.Carrier))
	if carrier == "" {
		carrier = "tcp"
	}
	if opt.HostKeyFP == "" {
		return nil, errors.New("HOST_KEY_REQUIRED")
	}

	var raw net.Conn
	var err error
	dialer := &net.Dialer{Timeout: opt.Timeout}

	switch carrier {
	case "tcp":
		raw, err = dialer.DialContext(ctx, "tcp", opt.Endpoint)
	case "tls":
		host, _, _ := net.SplitHostPort(opt.Endpoint)
		tlsCfg, tErr := proto.LoadClientTLS(opt.CAFile, host)
		if tErr != nil {
			return nil, tErr
		}
		raw, err = (&tls.Dialer{NetDialer: dialer, Config: tlsCfg}).DialContext(ctx, "tcp", opt.Endpoint)
	case "nlan":
		tcpConn, dErr := dialer.DialContext(ctx, "tcp", opt.Endpoint)
		if dErr != nil {
			return nil, errors.New("TARGET_UNAVAILABLE")
		}
		sess, hErr := nlan.HandshakeClient(tcpConn, opt.CarrierPSK)
		if hErr != nil {
			tcpConn.Close()
			return nil, hErr
		}
		raw = sess.OpenStreamConn(nlan.OpSSHCarrier, 1)
	case "nrp":
		if opt.NRPNode == nil || opt.NRPRelay == nil {
			return nil, errors.New("INVALID_ARGUMENT")
		}
		raw, err = nrp.DialViaRelay(opt.NRPNode, *opt.NRPRelay, opt.Endpoint)
	case "http", "https", "socks5":
		raw, err = proto.Dial(ctx, proto.DialOptions{
			Protocol: carrier,
			Endpoint: opt.ProxyEndpoint,
			Target:   opt.Endpoint,
			CAFile:   opt.CAFile,
			Timeout:  opt.Timeout,
		})
	default:
		return nil, errors.New("UNSUPPORTED")
	}
	if err != nil {
		return nil, errors.New("TARGET_UNAVAILABLE")
	}

	cfg := &ssh.ClientConfig{
		User: opt.Username,
		Auth: []ssh.AuthMethod{ssh.Password(opt.Password)},
		HostKeyCallback: func(hostname string, remote net.Addr, key ssh.PublicKey) error {
			got := ssh.FingerprintSHA256(key)
			if got != opt.HostKeyFP {
				return errors.New("IDENTITY_MISMATCH")
			}
			return nil
		},
		Timeout: opt.Timeout,
	}
	c, chans, reqs, err := ssh.NewClientConn(raw, opt.Endpoint, cfg)
	if err != nil {
		raw.Close()
		return nil, err
	}
	return ssh.NewClient(c, chans, reqs), nil
}

// Exec runs a single command over an SSH-2.0 client connection and returns stdout/stderr.
func Exec(ctx context.Context, opt DialOptions, command string) (stdout, stderr string, err error) {
	client, err := Dial(ctx, opt)
	if err != nil {
		return "", "", err
	}
	defer client.Close()
	sess, err := client.NewSession()
	if err != nil {
		return "", "", err
	}
	defer sess.Close()
	var outBuf, errBuf bytes.Buffer
	sess.Stdout = &outBuf
	sess.Stderr = &errBuf
	err = sess.Run(command)
	return outBuf.String(), errBuf.String(), err
}
