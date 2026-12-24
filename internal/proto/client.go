package proto

import (
	"bufio"
	"bytes"
	"context"
	"crypto/tls"
	"encoding/base64"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"strconv"
	"strings"
	"time"
)

type DialOptions struct {
	Protocol   string
	Endpoint   string
	Target     string
	Username   string
	Password   string
	CAFile     string
	ServerName string
	TLSConfig  *tls.Config
	Timeout    time.Duration
}

type ProbeResult struct {
	Protocol     string  `json:"protocol"`
	Endpoint     string  `json:"endpoint"`
	Target       string  `json:"target"`
	Transport    string  `json:"transport"`
	TLS          string  `json:"tls"`
	BytesSent    int     `json:"bytes_sent"`
	BytesRecv    int     `json:"bytes_received"`
	Match        bool    `json:"match"`
	HandshakeMS  float64 `json:"handshake_ms"`
	RoundTripMS  float64 `json:"roundtrip_ms"`
}

type bufferedConn struct {
	net.Conn
	r *bufio.Reader
}

func (b *bufferedConn) Read(p []byte) (int, error) { return b.r.Read(p) }

func Dial(ctx context.Context, opt DialOptions) (net.Conn, error) {
	opt.Protocol = strings.ToLower(strings.TrimSpace(opt.Protocol))
	if opt.Timeout <= 0 {
		opt.Timeout = 5 * time.Second
	}
	if _, err := NormalizeHostPort(opt.Endpoint); err != nil {
		return nil, errors.New("INVALID_ARGUMENT")
	}
	if opt.Protocol != ProtocolTCP {
		if _, err := NormalizeHostPort(opt.Target); err != nil {
			return nil, errors.New("INVALID_ARGUMENT")
		}
	}
	dialer := &net.Dialer{Timeout: opt.Timeout}
	switch opt.Protocol {
	case ProtocolTCP:
		conn, err := dialer.DialContext(ctx, "tcp", opt.Endpoint)
		if err != nil {
			return nil, errors.New("TARGET_UNAVAILABLE")
		}
		return conn, nil
	case ProtocolHTTP:
		raw, err := dialer.DialContext(ctx, "tcp", opt.Endpoint)
		if err != nil {
			return nil, errors.New("TARGET_UNAVAILABLE")
		}
		return handshakeHTTPConnect(raw, opt)
	case ProtocolHTTPS:
		cfg := opt.TLSConfig
		if cfg == nil {
			host, _, _ := net.SplitHostPort(opt.Endpoint)
			if opt.ServerName != "" {
				host = opt.ServerName
			}
			var err error
			cfg, err = LoadClientTLS(opt.CAFile, host)
			if err != nil {
				return nil, err
			}
		} else {
			cfg = cfg.Clone()
			cfg.MinVersion = tls.VersionTLS13
			cfg.MaxVersion = tls.VersionTLS13
		}
		tlsDialer := &tls.Dialer{NetDialer: dialer, Config: cfg}
		raw, err := tlsDialer.DialContext(ctx, "tcp", opt.Endpoint)
		if err != nil {
			var certErr *tls.CertificateVerificationError
			if errors.As(err, &certErr) {
				return nil, errors.New("IDENTITY_MISMATCH")
			}
			return nil, errors.New("TARGET_UNAVAILABLE")
		}
		return handshakeHTTPConnect(raw, opt)
	case ProtocolSOCKS5:
		raw, err := dialer.DialContext(ctx, "tcp", opt.Endpoint)
		if err != nil {
			return nil, errors.New("TARGET_UNAVAILABLE")
		}
		return handshakeSOCKS5(raw, opt, 0x01)
	default:
		return nil, errors.New("UNSUPPORTED")
	}
}

func handshakeHTTPConnect(conn net.Conn, opt DialOptions) (net.Conn, error) {
	_ = conn.SetDeadline(time.Now().Add(opt.Timeout))
	var req strings.Builder
	fmt.Fprintf(&req, "CONNECT %s HTTP/1.1\r\nHost: %s\r\n", opt.Target, opt.Target)
	if opt.Username != "" {
		token := base64.StdEncoding.EncodeToString([]byte(opt.Username + ":" + opt.Password))
		fmt.Fprintf(&req, "Proxy-Authorization: Basic %s\r\n", token)
	}
	req.WriteString("\r\n")
	if _, err := io.WriteString(conn, req.String()); err != nil {
		conn.Close()
		return nil, errors.New("CHANNEL_FAILED")
	}
	br := bufio.NewReader(conn)
	resp, err := http.ReadResponse(br, &http.Request{Method: http.MethodConnect})
	if err != nil {
		conn.Close()
		return nil, errors.New("CHANNEL_FAILED")
	}
	resp.Body.Close()
	switch resp.StatusCode {
	case http.StatusOK:
		_ = conn.SetDeadline(time.Time{})
		if br.Buffered() > 0 {
			return &bufferedConn{Conn: conn, r: br}, nil
		}
		return conn, nil
	case http.StatusProxyAuthRequired, http.StatusForbidden:
		conn.Close()
		return nil, errors.New("POLICY_DENIED")
	default:
		conn.Close()
		return nil, errors.New("TARGET_UNAVAILABLE")
	}
}

func handshakeSOCKS5(conn net.Conn, opt DialOptions, cmd byte) (net.Conn, error) {
	_ = conn.SetDeadline(time.Now().Add(opt.Timeout))
	if err := socks5NegotiateAuth(conn, opt.Username, opt.Password); err != nil {
		conn.Close()
		return nil, err
	}
	target := opt.Target
	if cmd == 0x03 && target == "" {
		target = "0.0.0.0:0"
	}
	if err := writeSOCKS5Request(conn, cmd, target); err != nil {
		conn.Close()
		return nil, err
	}
	_, _, err := readSOCKS5Reply(conn)
	if err != nil {
		conn.Close()
		return nil, err
	}
	_ = conn.SetDeadline(time.Time{})
	return conn, nil
}

func socks5NegotiateAuth(conn net.Conn, user, pass string) error {
	method := byte(0x00)
	if user != "" {
		method = 0x02
	}
	if _, err := conn.Write([]byte{5, 1, method}); err != nil {
		return errors.New("CHANNEL_FAILED")
	}
	var resp [2]byte
	if _, err := io.ReadFull(conn, resp[:]); err != nil || resp[0] != 5 {
		return errors.New("INCOMPATIBLE")
	}
	if resp[1] != method {
		return errors.New("POLICY_DENIED")
	}
	if method == 0x02 {
		if len(user) > 255 || len(pass) > 255 {
			return errors.New("INVALID_ARGUMENT")
		}
		buf := make([]byte, 0, 3+len(user)+len(pass))
		buf = append(buf, 1, byte(len(user)))
		buf = append(buf, user...)
		buf = append(buf, byte(len(pass)))
		buf = append(buf, pass...)
		if _, err := conn.Write(buf); err != nil {
			return errors.New("CHANNEL_FAILED")
		}
		var aResp [2]byte
		if _, err := io.ReadFull(conn, aResp[:]); err != nil || aResp[0] != 1 {
			return errors.New("INCOMPATIBLE")
		}
		if aResp[1] != 0 {
			return errors.New("POLICY_DENIED")
		}
	}
	return nil
}

func writeSOCKS5Request(w io.Writer, cmd byte, target string) error {
	host, portStr, err := net.SplitHostPort(target)
	if err != nil {
		return errors.New("INVALID_ARGUMENT")
	}
	port, err := strconv.Atoi(portStr)
	if err != nil || port < 0 || port > 65535 {
		return errors.New("INVALID_ARGUMENT")
	}
	buf := []byte{5, cmd, 0}
	if ip := net.ParseIP(host); ip != nil {
		if ip4 := ip.To4(); ip4 != nil {
			buf = append(buf, 0x01)
			buf = append(buf, ip4...)
		} else {
			buf = append(buf, 0x04)
			buf = append(buf, ip.To16()...)
		}
	} else {
		if len(host) == 0 || len(host) > 255 {
			return errors.New("INVALID_ARGUMENT")
		}
		buf = append(buf, 0x03, byte(len(host)))
		buf = append(buf, host...)
	}
	buf = append(buf, byte(port>>8), byte(port))
	_, err = w.Write(buf)
	if err != nil {
		return errors.New("CHANNEL_FAILED")
	}
	return nil
}

func readSOCKS5Reply(r io.Reader) (string, int, error) {
	var hdr [4]byte
	if _, err := io.ReadFull(r, hdr[:]); err != nil || hdr[0] != 5 {
		return "", 0, errors.New("INCOMPATIBLE")
	}
	host, port, err := readSOCKS5Addr(r, hdr[3])
	if err != nil {
		return "", 0, errors.New("INCOMPATIBLE")
	}
	switch hdr[1] {
	case 0x00:
		return host, port, nil
	case 0x02:
		return "", 0, errors.New("POLICY_DENIED")
	case 0x07:
		return "", 0, errors.New("UNSUPPORTED")
	default:
		return "", 0, errors.New("TARGET_UNAVAILABLE")
	}
}

type SOCKS5UDPConn struct {
	ctrl net.Conn
	udp  *net.UDPConn
}

func DialSOCKS5UDP(ctx context.Context, opt DialOptions) (*SOCKS5UDPConn, error) {
	if opt.Timeout <= 0 {
		opt.Timeout = 5 * time.Second
	}
	dialer := &net.Dialer{Timeout: opt.Timeout}
	ctrl, err := dialer.DialContext(ctx, "tcp", opt.Endpoint)
	if err != nil {
		return nil, errors.New("TARGET_UNAVAILABLE")
	}
	_ = ctrl.SetDeadline(time.Now().Add(opt.Timeout))
	if err := socks5NegotiateAuth(ctrl, opt.Username, opt.Password); err != nil {
		ctrl.Close()
		return nil, err
	}
	if err := writeSOCKS5Request(ctrl, 0x03, "0.0.0.0:0"); err != nil {
		ctrl.Close()
		return nil, err
	}
	relayHost, relayPort, err := readSOCKS5Reply(ctrl)
	if err != nil {
		ctrl.Close()
		return nil, err
	}
	_ = ctrl.SetDeadline(time.Time{})
	if relayHost == "0.0.0.0" || relayHost == "::" {
		relayHost, _, _ = net.SplitHostPort(opt.Endpoint)
	}
	raddr, err := net.ResolveUDPAddr("udp4", net.JoinHostPort(relayHost, strconv.Itoa(relayPort)))
	if err != nil {
		ctrl.Close()
		return nil, errors.New("TARGET_UNAVAILABLE")
	}
	uconn, err := net.DialUDP("udp4", nil, raddr)
	if err != nil {
		ctrl.Close()
		return nil, errors.New("TARGET_UNAVAILABLE")
	}
	return &SOCKS5UDPConn{ctrl: ctrl, udp: uconn}, nil
}

func (c *SOCKS5UDPConn) SendTo(target string, payload []byte) error {
	pkt, err := buildSOCKS5UDP(target, payload)
	if err != nil {
		return err
	}
	_, err = c.udp.Write(pkt)
	return err
}

func (c *SOCKS5UDPConn) RecvFrom(timeout time.Duration) (string, []byte, error) {
	if timeout > 0 {
		_ = c.udp.SetReadDeadline(time.Now().Add(timeout))
	}
	buf := make([]byte, 65535)
	n, err := c.udp.Read(buf)
	if err != nil {
		return "", nil, err
	}
	return parseSOCKS5UDP(buf[:n])
}

func (c *SOCKS5UDPConn) Close() error {
	e1 := c.udp.Close()
	e2 := c.ctrl.Close()
	if e1 != nil {
		return e1
	}
	return e2
}

// Probe establishes a standard protocol tunnel, exchanges payload with an echo target, and reports metrics.
func Probe(ctx context.Context, opt DialOptions, payload []byte, udp bool) (ProbeResult, error) {
	if len(payload) == 0 {
		payload = []byte("norain-phase2-probe")
	}
	if opt.Timeout <= 0 {
		opt.Timeout = 5 * time.Second
	}
	tlsMode := "none"
	if strings.EqualFold(opt.Protocol, ProtocolHTTPS) {
		tlsMode = "TLS1.3"
	}
	t0 := time.Now()
	if udp {
		if !strings.EqualFold(opt.Protocol, ProtocolSOCKS5) {
			return ProbeResult{}, errors.New("UNSUPPORTED")
		}
		uc, err := DialSOCKS5UDP(ctx, opt)
		if err != nil {
			return ProbeResult{}, err
		}
		defer uc.Close()
		hs := time.Since(t0)
		t1 := time.Now()
		if err := uc.SendTo(opt.Target, payload); err != nil {
			return ProbeResult{}, errors.New("CHANNEL_FAILED")
		}
		_, resp, err := uc.RecvFrom(opt.Timeout)
		if err != nil {
			return ProbeResult{}, errors.New("CHANNEL_FAILED")
		}
		rtt := time.Since(t1)
		return ProbeResult{
			Protocol:    ProtocolSOCKS5,
			Endpoint:    opt.Endpoint,
			Target:      opt.Target,
			Transport:   "UDP",
			TLS:         "none",
			BytesSent:   len(payload),
			BytesRecv:   len(resp),
			Match:       bytes.Equal(payload, resp),
			HandshakeMS: float64(hs.Microseconds()) / 1000.0,
			RoundTripMS: float64(rtt.Microseconds()) / 1000.0,
		}, nil
	}

	conn, err := Dial(ctx, opt)
	if err != nil {
		return ProbeResult{}, err
	}
	defer conn.Close()
	hs := time.Since(t0)
	_ = conn.SetDeadline(time.Now().Add(opt.Timeout))
	t1 := time.Now()
	if _, err := conn.Write(payload); err != nil {
		return ProbeResult{}, errors.New("CHANNEL_FAILED")
	}
	reply := make([]byte, len(payload))
	n, err := io.ReadFull(conn, reply)
	if err != nil && !errors.Is(err, io.EOF) && !errors.Is(err, io.ErrUnexpectedEOF) {
		return ProbeResult{}, errors.New("CHANNEL_FAILED")
	}
	rtt := time.Since(t1)
	return ProbeResult{
		Protocol:    strings.ToLower(opt.Protocol),
		Endpoint:    opt.Endpoint,
		Target:      opt.Target,
		Transport:   "TCP",
		TLS:         tlsMode,
		BytesSent:   len(payload),
		BytesRecv:   n,
		Match:       bytes.Equal(payload, reply[:n]),
		HandshakeMS: float64(hs.Microseconds()) / 1000.0,
		RoundTripMS: float64(rtt.Microseconds()) / 1000.0,
	}, nil
}

// Keep binary import used cleanly in readSOCKS5Addr/client if needed.
var _ = binary.BigEndian
