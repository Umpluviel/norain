package proto

import (
	"bufio"
	"context"
	"crypto/subtle"
	"crypto/tls"
	"encoding/base64"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

const (
	ProtocolHTTP   = "http"
	ProtocolHTTPS  = "https"
	ProtocolSOCKS5 = "socks5"
	ProtocolTCP    = "tcp"
)

var SupportedProtocols = []string{ProtocolHTTP, ProtocolHTTPS, ProtocolSOCKS5, ProtocolTCP}

type Options struct {
	Protocol       string
	Listen         string
	Allow          []string
	Username       string
	Password       string
	TLSConfig      *tls.Config
	MaxConnections int
	IdleTimeout    time.Duration
	EnableUDP      bool
	OnFlow         func(protocol, src, dst, tlsMode, action string, tx, rx uint64, dur time.Duration)
}

type Stats struct {
	Protocol     string   `json:"protocol"`
	Listen       string   `json:"listen"`
	Allow        []string `json:"allow"`
	AuthRequired bool     `json:"auth_required"`
	TLS          string   `json:"tls"`
	UDPEnabled   bool     `json:"udp_enabled"`
	Active       int64    `json:"active_connections"`
	Total        uint64   `json:"total_connections"`
	Rejected     uint64   `json:"rejected_connections"`
	BytesTX      uint64   `json:"bytes_tx"`
	BytesRX      uint64   `json:"bytes_rx"`
}

type Server struct {
	opt      Options
	allowSet map[string]bool
	listen   atomic.Value
	active   atomic.Int64
	total    atomic.Uint64
	rejected atomic.Uint64
	tx       atomic.Uint64
	rx       atomic.Uint64
}

func isLoopbackHost(host string) bool {
	if host == "localhost" {
		return true
	}
	ip := net.ParseIP(host)
	return ip != nil && ip.IsLoopback()
}

func NormalizeHostPort(addr string) (string, error) {
	host, portStr, err := net.SplitHostPort(strings.TrimSpace(addr))
	if err != nil || host == "" {
		return "", errors.New("INVALID_ARGUMENT")
	}
	port, err := strconv.Atoi(portStr)
	if err != nil || port < 1 || port > 65535 {
		return "", errors.New("INVALID_ARGUMENT")
	}
	return net.JoinHostPort(strings.ToLower(host), strconv.Itoa(port)), nil
}

func NewServer(opt Options) (*Server, error) {
	opt.Protocol = strings.ToLower(strings.TrimSpace(opt.Protocol))
	if !slices.Contains(SupportedProtocols, opt.Protocol) {
		return nil, errors.New("UNSUPPORTED")
	}
	if opt.Listen == "" {
		opt.Listen = "127.0.0.1:0"
	}
	host, portStr, err := net.SplitHostPort(opt.Listen)
	if err != nil {
		return nil, errors.New("INVALID_ARGUMENT")
	}
	// Non-loopback (public/LAN) proxy listeners require authentication or TLS 1.3 to prevent open relays.
	if !isLoopbackHost(host) && opt.Username == "" && opt.Protocol != ProtocolHTTPS {
		return nil, errors.New("POLICY_DENIED")
	}
	port, err := strconv.Atoi(portStr)
	if err != nil || port < 0 || port > 65535 {
		return nil, errors.New("INVALID_ARGUMENT")
	}
	if len(opt.Allow) == 0 {
		return nil, errors.New("INVALID_ARGUMENT")
	}
	if opt.Protocol == ProtocolTCP && len(opt.Allow) != 1 {
		return nil, errors.New("INVALID_ARGUMENT")
	}
	if (opt.Username == "") != (opt.Password == "") {
		return nil, errors.New("INVALID_ARGUMENT")
	}
	if opt.Protocol == ProtocolHTTPS && opt.TLSConfig == nil {
		return nil, errors.New("INVALID_TLS_CONFIG")
	}
	allowSet := map[string]bool{}
	normalized := make([]string, 0, len(opt.Allow))
	for _, a := range opt.Allow {
		if strings.TrimSpace(a) == "*" {
			if opt.Protocol == ProtocolTCP {
				return nil, errors.New("INVALID_ARGUMENT")
			}
			allowSet["*"] = true
			normalized = append(normalized, "*")
			continue
		}
		n, err := NormalizeHostPort(a)
		if err != nil {
			return nil, err
		}
		if !allowSet[n] {
			allowSet[n] = true
			normalized = append(normalized, n)
		}
	}
	slices.Sort(normalized)
	opt.Allow = normalized
	if opt.MaxConnections <= 0 {
		opt.MaxConnections = 32
	}
	if opt.IdleTimeout <= 0 {
		opt.IdleTimeout = 30 * time.Second
	}
	s := &Server{opt: opt, allowSet: allowSet}
	s.listen.Store(opt.Listen)
	return s, nil
}

func (s *Server) Stats() Stats {
	tlsMode := "none"
	if s.opt.Protocol == ProtocolHTTPS {
		tlsMode = "TLS1.3"
	}
	addr, _ := s.listen.Load().(string)
	return Stats{
		Protocol:     s.opt.Protocol,
		Listen:       addr,
		Allow:        slices.Clone(s.opt.Allow),
		AuthRequired: s.opt.Username != "",
		TLS:          tlsMode,
		UDPEnabled:   s.opt.Protocol == ProtocolSOCKS5 && s.opt.EnableUDP,
		Active:       s.active.Load(),
		Total:        s.total.Load(),
		Rejected:     s.rejected.Load(),
		BytesTX:      s.tx.Load(),
		BytesRX:      s.rx.Load(),
	}
}

func (s *Server) Serve(parent context.Context, ready func(string)) error {
	ln, err := net.Listen("tcp4", s.opt.Listen)
	if err != nil {
		return errors.New("LOCAL_CONFLICT")
	}
	if s.opt.Protocol == ProtocolHTTPS {
		cfg := s.opt.TLSConfig.Clone()
		cfg.MinVersion = tls.VersionTLS13
		cfg.MaxVersion = tls.VersionTLS13
		ln = tls.NewListener(ln, cfg)
	}
	defer ln.Close()
	addr := ln.Addr().String()
	s.listen.Store(addr)
	if ready != nil {
		ready(addr)
	}
	ctx, cancel := context.WithCancel(parent)
	defer cancel()
	var wg sync.WaitGroup
	wg.Go(func() {
		<-ctx.Done()
		ln.Close()
	})
	slots := make(chan struct{}, s.opt.MaxConnections)
	var serveErr error
	for {
		conn, err := ln.Accept()
		if err != nil {
			if ctx.Err() == nil {
				serveErr = err
			}
			break
		}
		select {
		case slots <- struct{}{}:
			s.total.Add(1)
			s.active.Add(1)
			wg.Go(func() {
				defer func() {
					s.active.Add(-1)
					<-slots
				}()
				stop := context.AfterFunc(ctx, func() { conn.Close() })
				defer stop()
				s.handleConn(ctx, conn)
			})
		default:
			s.rejected.Add(1)
			conn.Close()
		}
	}
	cancel()
	wg.Wait()
	return serveErr
}

func (s *Server) handleConn(ctx context.Context, conn net.Conn) {
	defer conn.Close()
	switch s.opt.Protocol {
	case ProtocolTCP:
		s.handleTCP(ctx, conn)
	case ProtocolHTTP, ProtocolHTTPS:
		s.handleHTTPConnect(ctx, conn)
	case ProtocolSOCKS5:
		s.handleSOCKS5(ctx, conn)
	}
}

func (s *Server) checkAuth(user, pass string) bool {
	if s.opt.Username == "" {
		return true
	}
	uOK := subtle.ConstantTimeCompare([]byte(user), []byte(s.opt.Username)) == 1
	pOK := subtle.ConstantTimeCompare([]byte(pass), []byte(s.opt.Password)) == 1
	return uOK && pOK
}

func (s *Server) allowed(target string) bool {
	if s.allowSet["*"] {
		_, err := NormalizeHostPort(target)
		return err == nil
	}
	norm, err := NormalizeHostPort(target)
	if err != nil {
		return false
	}
	return s.allowSet[norm]
}

func (s *Server) dialUpstream(ctx context.Context, target string) (net.Conn, error) {
	d := &net.Dialer{Timeout: 5 * time.Second}
	return d.DialContext(ctx, "tcp", target)
}

type countingWriter struct {
	w       io.Writer
	counter *atomic.Uint64
}

func (c countingWriter) Write(p []byte) (int, error) {
	n, err := c.w.Write(p)
	if n > 0 {
		c.counter.Add(uint64(n))
	}
	return n, err
}

func (s *Server) relay(client net.Conn, clientReader io.Reader, upstream net.Conn) {
	t0 := time.Now()
	var flowTX, flowRX atomic.Uint64
	_ = client.SetDeadline(time.Time{})
	_ = upstream.SetDeadline(time.Time{})
	var wg sync.WaitGroup
	wg.Go(func() {
		_, _ = io.Copy(countingWriter{countingWriter{upstream, &s.tx}, &flowTX}, clientReader)
		if cw, ok := upstream.(interface{ CloseWrite() error }); ok {
			_ = cw.CloseWrite()
		}
	})
	_, _ = io.Copy(countingWriter{countingWriter{client, &s.rx}, &flowRX}, upstream)
	if cw, ok := client.(interface{ CloseWrite() error }); ok {
		_ = cw.CloseWrite()
	}
	wg.Wait()
	if s.opt.OnFlow != nil {
		tlsMode := "none"
		if s.opt.Protocol == ProtocolHTTPS {
			tlsMode = "TLS1.3"
		}
		src, dst := "", ""
		if client.RemoteAddr() != nil {
			src = client.RemoteAddr().String()
		}
		if upstream.RemoteAddr() != nil {
			dst = upstream.RemoteAddr().String()
		}
		s.opt.OnFlow(s.opt.Protocol, src, dst, tlsMode, "allowed", flowTX.Load(), flowRX.Load(), time.Since(t0))
	}
}

func (s *Server) handleTCP(ctx context.Context, client net.Conn) {
	upstream, err := s.dialUpstream(ctx, s.opt.Allow[0])
	if err != nil {
		s.rejected.Add(1)
		return
	}
	defer upstream.Close()
	s.relay(client, client, upstream)
}

func (s *Server) handleHTTPConnect(ctx context.Context, client net.Conn) {
	_ = client.SetDeadline(time.Now().Add(10 * time.Second))
	if tc, ok := client.(*tls.Conn); ok {
		if err := tc.HandshakeContext(ctx); err != nil {
			s.rejected.Add(1)
			return
		}
	}
	headers := &io.LimitedReader{R: client, N: 8192}
	br := bufio.NewReader(headers)
	req, err := http.ReadRequest(br)
	if err != nil {
		s.rejected.Add(1)
		_, _ = io.WriteString(client, "HTTP/1.1 400 Bad Request\r\nContent-Length: 0\r\n\r\n")
		return
	}
	if s.opt.Username != "" {
		auth := req.Header.Get("Proxy-Authorization")
		if !s.verifyBasicAuth(auth) {
			s.rejected.Add(1)
			_, _ = io.WriteString(client, "HTTP/1.1 407 Proxy Authentication Required\r\nConnection: close\r\nProxy-Authenticate: Basic realm=\"norain\"\r\nContent-Length: 0\r\n\r\n")
			return
		}
	}
	if req.Method != http.MethodConnect {
		// Keep the 8 KiB limit on headers only. ReadRequest may have
		// buffered the first part of a body in the same packet.
		headers.N = 1<<63 - 1
		s.forwardAbsoluteHTTP(ctx, client, req)
		return
	}
	target := req.Host
	if !s.allowed(target) {
		s.rejected.Add(1)
		_, _ = io.WriteString(client, "HTTP/1.1 403 Forbidden\r\nContent-Length: 0\r\n\r\n")
		return
	}
	upstream, err := s.dialUpstream(ctx, target)
	if err != nil {
		s.rejected.Add(1)
		_, _ = io.WriteString(client, "HTTP/1.1 502 Bad Gateway\r\nContent-Length: 0\r\n\r\n")
		return
	}
	defer upstream.Close()
	if _, err := io.WriteString(client, "HTTP/1.1 200 Connection Established\r\n\r\n"); err != nil {
		return
	}
	// Drain any buffered bytes read ahead by bufio.Reader, then read directly from client.
	var reader io.Reader = client
	if br.Buffered() > 0 {
		buf := make([]byte, br.Buffered())
		_, _ = io.ReadFull(br, buf)
		reader = io.MultiReader(strings.NewReader(string(buf)), client)
	}
	s.relay(client, reader, upstream)
}

func (s *Server) verifyBasicAuth(header string) bool {
	if !strings.HasPrefix(header, "Basic ") {
		return false
	}
	raw, err := base64.StdEncoding.DecodeString(strings.TrimSpace(header[6:]))
	if err != nil {
		return false
	}
	user, pass, ok := strings.Cut(string(raw), ":")
	if !ok {
		return false
	}
	return s.checkAuth(user, pass)
}

func writeSOCKS5Reply(w io.Writer, rep byte, addr net.IP, port int) error {
	ip4 := addr.To4()
	if ip4 == nil {
		ip4 = net.IPv4zero.To4()
	}
	buf := [10]byte{5, rep, 0, 1, ip4[0], ip4[1], ip4[2], ip4[3], byte(port >> 8), byte(port)}
	_, err := w.Write(buf[:])
	return err
}

func (s *Server) handleSOCKS5(ctx context.Context, client net.Conn) {
	_ = client.SetDeadline(time.Now().Add(10 * time.Second))
	var head [2]byte
	if _, err := io.ReadFull(client, head[:]); err != nil || head[0] != 5 || head[1] == 0 {
		s.rejected.Add(1)
		return
	}
	methods := make([]byte, head[1])
	if _, err := io.ReadFull(client, methods); err != nil {
		s.rejected.Add(1)
		return
	}
	wantMethod := byte(0x00)
	if s.opt.Username != "" {
		wantMethod = 0x02
	}
	if !slices.Contains(methods, wantMethod) {
		s.rejected.Add(1)
		_, _ = client.Write([]byte{5, 0xFF})
		return
	}
	if _, err := client.Write([]byte{5, wantMethod}); err != nil {
		return
	}
	if wantMethod == 0x02 {
		if !s.handleSOCKS5Auth(client) {
			s.rejected.Add(1)
			return
		}
	}
	var req [4]byte
	if _, err := io.ReadFull(client, req[:]); err != nil || req[0] != 5 || req[2] != 0 {
		s.rejected.Add(1)
		return
	}
	host, port, err := readSOCKS5Addr(client, req[3])
	if err != nil {
		s.rejected.Add(1)
		_ = writeSOCKS5Reply(client, 0x08, nil, 0)
		return
	}
	switch req[1] {
	case 0x01: // CONNECT
		target := net.JoinHostPort(host, strconv.Itoa(port))
		if !s.allowed(target) {
			s.rejected.Add(1)
			_ = writeSOCKS5Reply(client, 0x02, nil, 0)
			return
		}
		upstream, err := s.dialUpstream(ctx, target)
		if err != nil {
			s.rejected.Add(1)
			_ = writeSOCKS5Reply(client, 0x05, nil, 0)
			return
		}
		defer upstream.Close()
		var bindIP net.IP
		var bindPort int
		if ta, ok := upstream.LocalAddr().(*net.TCPAddr); ok {
			bindIP, bindPort = ta.IP, ta.Port
		}
		if err := writeSOCKS5Reply(client, 0x00, bindIP, bindPort); err != nil {
			return
		}
		s.relay(client, client, upstream)
	case 0x03: // UDP ASSOCIATE
		if !s.opt.EnableUDP {
			s.rejected.Add(1)
			_ = writeSOCKS5Reply(client, 0x07, nil, 0)
			return
		}
		s.handleSOCKS5UDP(ctx, client)
	default:
		s.rejected.Add(1)
		_ = writeSOCKS5Reply(client, 0x07, nil, 0)
	}
}

func (s *Server) handleSOCKS5Auth(client net.Conn) bool {
	var hdr [2]byte
	if _, err := io.ReadFull(client, hdr[:]); err != nil || hdr[0] != 1 {
		return false
	}
	uBuf := make([]byte, hdr[1])
	if _, err := io.ReadFull(client, uBuf); err != nil {
		return false
	}
	var pLen [1]byte
	if _, err := io.ReadFull(client, pLen[:]); err != nil {
		return false
	}
	pBuf := make([]byte, pLen[0])
	if _, err := io.ReadFull(client, pBuf); err != nil {
		return false
	}
	if !s.checkAuth(string(uBuf), string(pBuf)) {
		_, _ = client.Write([]byte{1, 1})
		return false
	}
	_, err := client.Write([]byte{1, 0})
	return err == nil
}

func readSOCKS5Addr(r io.Reader, atyp byte) (string, int, error) {
	var host string
	switch atyp {
	case 0x01:
		var ip [4]byte
		if _, err := io.ReadFull(r, ip[:]); err != nil {
			return "", 0, err
		}
		host = net.IP(ip[:]).String()
	case 0x03:
		var l [1]byte
		if _, err := io.ReadFull(r, l[:]); err != nil || l[0] == 0 {
			return "", 0, errors.New("invalid domain")
		}
		d := make([]byte, l[0])
		if _, err := io.ReadFull(r, d); err != nil {
			return "", 0, err
		}
		host = string(d)
	case 0x04:
		var ip [16]byte
		if _, err := io.ReadFull(r, ip[:]); err != nil {
			return "", 0, err
		}
		host = net.IP(ip[:]).String()
	default:
		return "", 0, fmt.Errorf("unsupported atyp %d", atyp)
	}
	var p [2]byte
	if _, err := io.ReadFull(r, p[:]); err != nil {
		return "", 0, err
	}
	return host, int(binary.BigEndian.Uint16(p[:])), nil
}

func (s *Server) handleSOCKS5UDP(ctx context.Context, ctrl net.Conn) {
	udpConn, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.ParseIP("127.0.0.1"), Port: 0})
	if err != nil {
		s.rejected.Add(1)
		_ = writeSOCKS5Reply(ctrl, 0x01, nil, 0)
		return
	}
	defer udpConn.Close()
	local := udpConn.LocalAddr().(*net.UDPAddr)
	if err := writeSOCKS5Reply(ctrl, 0x00, local.IP, local.Port); err != nil {
		return
	}
	_ = ctrl.SetDeadline(time.Time{})

	relayCtx, cancel := context.WithCancel(ctx)
	defer cancel()

	var clientAddr *net.UDPAddr
	var mu sync.Mutex
	upstreams := map[string]*net.UDPConn{}

	// Close UDP relay and all upstream sockets when TCP control connection closes or context cancels.
	var wg sync.WaitGroup
	wg.Go(func() {
		defer cancel()
		var buf [64]byte
		for {
			if _, err := ctrl.Read(buf[:]); err != nil {
				return
			}
		}
	})
	wg.Go(func() {
		<-relayCtx.Done()
		udpConn.Close()
		mu.Lock()
		for _, u := range upstreams {
			u.Close()
		}
		mu.Unlock()
	})

	buf := make([]byte, 65535)
	for {
		n, src, err := udpConn.ReadFromUDP(buf)
		if err != nil {
			break
		}
		if !src.IP.IsLoopback() {
			continue
		}
		mu.Lock()
		if clientAddr == nil {
			clientAddr = src
		}
		cAddr := clientAddr
		mu.Unlock()
		if src.Port != cAddr.Port || !src.IP.Equal(cAddr.IP) {
			continue
		}
		target, payload, err := parseSOCKS5UDP(buf[:n])
		if err != nil || !s.allowed(target) {
			s.rejected.Add(1)
			continue
		}
		mu.Lock()
		up, ok := upstreams[target]
		if !ok {
			raddr, err := net.ResolveUDPAddr("udp4", target)
			if err == nil {
				up, err = net.DialUDP("udp4", nil, raddr)
			}
			if err != nil {
				mu.Unlock()
				continue
			}
			upstreams[target] = up
			tCopy := target
			uCopy := up
			wg.Go(func() {
				rbuf := make([]byte, 65535)
				for {
					rn, err := uCopy.Read(rbuf)
					if err != nil {
						return
					}
					pkt, err := buildSOCKS5UDP(tCopy, rbuf[:rn])
					if err != nil {
						continue
					}
					if wn, err := udpConn.WriteToUDP(pkt, cAddr); err == nil {
						s.rx.Add(uint64(wn))
					}
				}
			})
		}
		mu.Unlock()
		if wn, err := up.Write(payload); err == nil {
			s.tx.Add(uint64(wn))
		}
	}
	cancel()
	wg.Wait()
}

func parseSOCKS5UDP(pkt []byte) (string, []byte, error) {
	if len(pkt) < 7 || pkt[0] != 0 || pkt[1] != 0 || pkt[2] != 0 {
		return "", nil, errors.New("invalid socks5 udp header")
	}
	atyp := pkt[3]
	pos := 4
	var host string
	switch atyp {
	case 0x01:
		if len(pkt) < pos+6 {
			return "", nil, errors.New("short ipv4")
		}
		host = net.IP(pkt[pos : pos+4]).String()
		pos += 4
	case 0x03:
		if len(pkt) < pos+1 {
			return "", nil, errors.New("short domain")
		}
		l := int(pkt[pos])
		pos++
		if l == 0 || len(pkt) < pos+l+2 {
			return "", nil, errors.New("short domain payload")
		}
		host = string(pkt[pos : pos+l])
		pos += l
	case 0x04:
		if len(pkt) < pos+18 {
			return "", nil, errors.New("short ipv6")
		}
		host = net.IP(pkt[pos : pos+16]).String()
		pos += 16
	default:
		return "", nil, errors.New("unsupported atyp")
	}
	port := int(binary.BigEndian.Uint16(pkt[pos : pos+2]))
	pos += 2
	return net.JoinHostPort(host, strconv.Itoa(port)), pkt[pos:], nil
}

func buildSOCKS5UDP(target string, payload []byte) ([]byte, error) {
	host, portStr, err := net.SplitHostPort(target)
	if err != nil {
		return nil, err
	}
	port, err := strconv.Atoi(portStr)
	if err != nil || port < 1 || port > 65535 {
		return nil, errors.New("invalid port")
	}
	var out []byte
	out = append(out, 0, 0, 0)
	if ip := net.ParseIP(host); ip != nil {
		if ip4 := ip.To4(); ip4 != nil {
			out = append(out, 0x01)
			out = append(out, ip4...)
		} else {
			out = append(out, 0x04)
			out = append(out, ip.To16()...)
		}
	} else {
		if len(host) == 0 || len(host) > 255 {
			return nil, errors.New("invalid domain")
		}
		out = append(out, 0x03, byte(len(host)))
		out = append(out, host...)
	}
	out = append(out, byte(port>>8), byte(port))
	out = append(out, payload...)
	return out, nil
}
