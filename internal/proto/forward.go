package proto

import (
	"bufio"
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"io"
	"net"
	"net/http"
	"net/netip"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"norain.local/norain/internal/routing"
)

// ForwardOptions configures a local SOCKS5/HTTP auto-detecting proxy listener that
// forwards authorized connections to one upstream or a policy-aware NRP dialer.
type ForwardOptions struct {
	VerifyClient              func(net.Conn) bool                     // Optional local owner check before reading client data.
	PolicyForClient           func(net.Conn) (*routing.Policy, error) // Verified local process, before reading any handshake.
	DialRoute                 func(context.Context, string, *routing.Policy) (net.Conn, error)
	DirectDNS                 string // Diagnostic only: client-system or client-configured.
	Transport                 string // requested NRP stream transport (tcp, auto, quic or udp)
	Listen                    string // local bind e.g. 127.0.0.1:1080
	FallbackEndpoint          string
	SteamDirect, ServerDirect bool
	RemoteProtocol            string // direct, auto, nrp, http, https, socks5, trojan, ss, vless, hy2
	RemoteEndpoint            string // NRP device ID or upstream host:port
	Username                  string
	Password                  string // or UUID for VLESS, password for Trojan/SS/Hy2
	CAFile                    string
	ProfileRoots              *x509.CertPool // Immutable certificate set pinned by desktop preview.
	ServerName                string
	Allow                     []string
	BackupExit                string
	DialPair                  func(context.Context, string) (net.Conn, string, error)
	DialTarget                func(context.Context, string) (net.Conn, error)
	DialUDP                   func(context.Context, string) (net.Conn, error)
	UDPMaxPayload             func(context.Context) (int, error)
	UDPIdle                   time.Duration
	Stats                     *ForwardStats
	NativeRules               *routing.NativeRules
	Routes                    *routing.Policy // Optional immutable NRP routing rules
}

// forwardShutdownTimeout bounds how long ServeForward waits for active
// connection goroutines to exit after closing the listener and all active conns.
var forwardShutdownTimeout = 5 * time.Second

// ServeForward accepts SOCKS5, HTTP CONNECT and HTTP absolute-form requests.
func ServeForward(ctx context.Context, opt ForwardOptions, ready func(string)) error {
	listen, err := ForwardListen(opt.Listen)
	if err != nil {
		return err
	}
	stats := opt.Stats
	if stats == nil {
		stats = new(ForwardStats)
	}
	allowed := make(map[string]bool)
	for _, addr := range opt.Allow {
		if strings.EqualFold(opt.RemoteProtocol, "nrp") && len(opt.Allow) == 1 && addr == routing.Public {
			allowed[addr] = true
			continue
		}
		target, err := routing.Normalize(addr)
		if err != nil || allowed[target] {
			return errors.New("INVALID_ARGUMENT")
		}
		allowed[target] = true
	}
	rProto := strings.ToLower(strings.TrimSpace(opt.RemoteProtocol))
	if rProto == "" {
		rProto = ProtocolHTTPS
	}
	if opt.NativeRules != nil && !slices.Contains([]string{"auto", "trojan", "hy2"}, rProto) {
		return errors.New("INVALID_ARGUMENT")
	}
	if (opt.FallbackEndpoint != "" && rProto != "auto") || ((opt.SteamDirect || opt.ServerDirect) && (rProto == "nrp" || rProto == "direct")) {
		return errors.New("INVALID_ARGUMENT")
	}
	if opt.DialUDP != nil || opt.UDPMaxPayload != nil {
		if rProto != "nrp" || opt.DialUDP == nil || opt.UDPMaxPayload == nil || opt.Transport == "tcp" || opt.Transport == "" {
			return errors.New("INVALID_ARGUMENT")
		}
		stats.udp.enabled.Store(true)
	}
	if rProto == "nrp" {
		if opt.Transport == "" {
			opt.Transport = "tcp"
		}
		if (opt.DialTarget == nil) == (opt.DialPair == nil) || len(allowed) == 0 || !slices.Contains([]string{"tcp", "quic", "udp", "auto"}, opt.Transport) {
			return errors.New("INVALID_ARGUMENT")
		}
		if opt.PolicyForClient != nil && (opt.DialRoute == nil || opt.Routes == nil || opt.DialUDP != nil || opt.DialPair != nil) {
			return errors.New("INVALID_ARGUMENT")
		}
	} else if opt.PolicyForClient != nil || opt.DialRoute != nil {
		return errors.New("INVALID_ARGUMENT")
	}
	if rProto == "direct" {
		if opt.RemoteEndpoint != "" || opt.Username != "" || opt.Password != "" || opt.CAFile != "" || opt.ServerName != "" {
			return errors.New("INVALID_ARGUMENT")
		}
	} else if rProto != "nrp" {
		if !slices.Contains([]string{"auto", ProtocolHTTP, ProtocolHTTPS, ProtocolSOCKS5, "trojan", "ss", "vless", "hy2"}, rProto) {
			return errors.New("UNSUPPORTED")
		}
		if _, err := NormalizeHostPort(opt.RemoteEndpoint); err != nil {
			return err
		}
	}
	var exits map[string]*forwardPath
	if opt.DialPair != nil || opt.BackupExit != "" {
		if rProto != "nrp" || opt.DialPair == nil || opt.RemoteEndpoint == "" || opt.BackupExit == "" || opt.RemoteEndpoint == opt.BackupExit || strings.Contains(opt.RemoteEndpoint+opt.BackupExit, ",") || opt.Routes != nil || opt.Transport != "tcp" || opt.DialUDP != nil {
			return errors.New("INVALID_ARGUMENT")
		}
		exits = map[string]*forwardPath{opt.RemoteEndpoint: {}, opt.BackupExit: {}}
		stats.exits.Store(&exits)
	} else if rProto == "nrp" && strings.Contains(opt.RemoteEndpoint, ",") {
		if opt.Routes == nil || opt.DialUDP != nil {
			return errors.New("INVALID_ARGUMENT")
		}
		exits = map[string]*forwardPath{}
		for _, id := range strings.Split(opt.RemoteEndpoint, ",") {
			if id == "" || len(exits) >= 16 || exits[id] != nil {
				return errors.New("INVALID_ARGUMENT")
			}
			exits[id] = new(forwardPath)
		}
		stats.exits.Store(&exits)
	}
	var automatic *autoUpstream
	var tlsCfg *tls.Config
	if rProto == "auto" || rProto == ProtocolHTTPS || rProto == "trojan" || rProto == "vless" || rProto == "hy2" {
		host, _, _ := net.SplitHostPort(opt.RemoteEndpoint)
		if opt.ServerName != "" {
			host = opt.ServerName
		}
		var err error
		tlsCfg, err = LoadClientTLS(opt.CAFile, host)
		if err != nil {
			return err
		}
		if opt.ProfileRoots != nil {
			if opt.NativeRules == nil || opt.CAFile != "" {
				return errors.New("INVALID_ARGUMENT")
			}
			tlsCfg.RootCAs = opt.ProfileRoots
		}
	}

	if rProto == "auto" {
		if !validHYPassword(opt.Password) {
			return errors.New("INVALID_ARGUMENT")
		}
		if opt.FallbackEndpoint == "" {
			opt.FallbackEndpoint = opt.RemoteEndpoint
		}
		primary, _ := routing.Normalize(opt.RemoteEndpoint)
		fallback, err := routing.Normalize(opt.FallbackEndpoint)
		primaryHost, _, _ := net.SplitHostPort(primary)
		fallbackHost, _, _ := net.SplitHostPort(fallback)
		if err != nil || primaryHost == "" || primaryHost != fallbackHost {
			return errors.New("INVALID_ARGUMENT")
		}
		automatic = newAutoUpstream(opt, tlsCfg, stats)
	}
	local, err := localRules(ctx, opt, rProto)
	if err != nil {
		return err
	}
	ln, err := net.Listen("tcp", listen)
	if err != nil {
		return errors.New("LOCAL_CONFLICT")
	}
	defer ln.Close()
	if ready != nil {
		ready(ln.Addr().String())
	}

	dialRemote := func(c context.Context, target string, routes *routing.Policy) (net.Conn, error) {
		switch rProto {
		case "auto":
			return automatic.dial(c, target)
		case "nrp":
			if opt.DialRoute != nil {
				return opt.DialRoute(c, target, routes)
			}
			return opt.DialTarget(c, target)
		case ProtocolHTTP, ProtocolHTTPS, ProtocolSOCKS5:
			return Dial(c, DialOptions{
				Protocol:  rProto,
				Endpoint:  opt.RemoteEndpoint,
				Target:    target,
				Username:  opt.Username,
				Password:  opt.Password,
				TLSConfig: tlsCfg,
				Timeout:   8 * time.Second,
			})
		case "trojan":
			return DialTrojan(c, opt.RemoteEndpoint, target, opt.Password, tlsCfg)
		case "ss":
			return DialShadowsocks(c, opt.RemoteEndpoint, target, "aes-256-gcm", opt.Password)
		case "vless":
			return DialVLESS(c, opt.RemoteEndpoint, target, opt.Password, tlsCfg)
		case "hy2":
			return DialHysteria2Tunnel(c, opt.RemoteEndpoint, target, opt.Password, tlsCfg)
		default:
			return nil, errors.New("UNSUPPORTED")
		}
	}

	var (
		connMu     sync.Mutex
		closed     bool
		activeConn = map[net.Conn]struct{}{}
	)
	trackConn := func(c net.Conn) bool {
		connMu.Lock()
		defer connMu.Unlock()
		if closed {
			return false
		}
		activeConn[c] = struct{}{}
		return true
	}
	untrackConn := func(c net.Conn) {
		connMu.Lock()
		delete(activeConn, c)
		connMu.Unlock()
	}
	closeAllConns := func() {
		connMu.Lock()
		closed = true
		conns := make([]net.Conn, 0, len(activeConn))
		for c := range activeConn {
			conns = append(conns, c)
		}
		clear(activeConn)
		connMu.Unlock()
		now := time.Now()
		for _, c := range conns {
			_ = c.SetDeadline(now)
			_ = c.Close()
		}
	}

	stopCtx, stopCancel := context.WithCancel(ctx)
	defer stopCancel()

	slots := make(chan struct{}, 128)
	var wg sync.WaitGroup
	wg.Go(func() {
		<-stopCtx.Done()
		_ = ln.Close()
		closeAllConns()
	})
	for {
		raw, err := ln.Accept()
		if err != nil {
			break
		}
		stats.accepted.Add(1)
		if !trackConn(raw) {
			_ = raw.Close()
			break
		}
		select {
		case slots <- struct{}{}:
		default:
			stats.fail("BUSY")
			untrackConn(raw)
			_ = raw.Close()
			continue
		}
		wg.Go(func() {
			defer func() {
				<-slots
				untrackConn(raw)
				_ = raw.Close()
			}()
			_ = raw.SetDeadline(time.Now().Add(10 * time.Second))
			if opt.VerifyClient != nil && !opt.VerifyClient(raw) {
				stats.denied.Add(1)
				return
			}
			routes := opt.Routes
			if opt.PolicyForClient != nil {
				var e error
				routes, e = opt.PolicyForClient(raw)
				if e != nil || routes == nil {
					stats.denied.Add(1)
					return
				}
			}
			limited := &io.LimitedReader{R: raw, N: 32 << 10}
			br := bufio.NewReader(limited)
			first, err := br.Peek(1)
			if err != nil {
				return
			}
			var target string
			var replyOK []byte
			var absolute *http.Request
			socks := first[0] == 0x05
			if socks {
				// Local SOCKS5 handshake
				var hdr [2]byte
				if _, err := io.ReadFull(br, hdr[:]); err != nil {
					return
				}
				methods := make([]byte, hdr[1])
				if _, err := io.ReadFull(br, methods); err != nil {
					return
				}
				if !slices.Contains(methods, byte(0)) {
					_, _ = raw.Write([]byte{5, 255})
					stats.denied.Add(1)
					return
				}
				if _, err := raw.Write([]byte{5, 0}); err != nil {
					return
				}
				var req [4]byte
				if _, err := io.ReadFull(br, req[:]); err != nil || req[0] != 5 || req[2] != 0 {
					return
				}
				if req[1] != 1 && (req[1] != 3 || opt.DialUDP == nil) {
					_ = writeSOCKS5Reply(raw, 7, nil, 0)
					return
				}
				h, p, err := readSOCKS5Addr(br, req[3])
				if err != nil {
					_ = writeSOCKS5Reply(raw, 8, nil, 0)
					return
				}
				if req[1] == 3 {
					if br.Buffered() != 0 {
						return
					}
					serveForwardUDP(stopCtx, raw, h, p, opt, allowed, &stats.udp)
					return
				}
				target = net.JoinHostPort(h, strconv.Itoa(p))
				replyOK = []byte{5, 0, 0, 1, 0, 0, 0, 0, 0, 0}
			} else {
				// Local HTTP CONNECT handshake
				req, err := http.ReadRequest(br)
				if err == nil && req.Method != http.MethodConnect {
					target, err = absoluteTarget(req)
					if err != nil {
						stats.denied.Add(1)
						_, _ = io.WriteString(raw, "HTTP/1.1 400 Bad Request\r\nContent-Length: 0\r\n\r\n")
						return
					}
					absolute = req
				} else if err != nil || req.Method != http.MethodConnect || req.RequestURI != req.Host || req.ContentLength != 0 || len(req.TransferEncoding) != 0 {
					_, _ = io.WriteString(raw, "HTTP/1.1 405 Method Not Allowed\r\nContent-Length: 0\r\n\r\n")
					return
				}
				if absolute == nil {
					target = req.Host
					replyOK = []byte("HTTP/1.1 200 Connection Established\r\n\r\n")
				}
			}

			limited.N = 1<<63 - 1
			deny := func() {
				stats.denied.Add(1)
				if socks {
					_ = writeSOCKS5Reply(raw, 2, nil, 0)
				} else {
					_, _ = io.WriteString(raw, "HTTP/1.1 403 Forbidden\r\nContent-Length: 0\r\n\r\n")
				}
			}
			target, err = routing.Normalize(target)
			if err != nil || len(allowed) > 0 && !forwardPermitted(allowed, target) {
				deny()
				return
			}
			path := &stats.upstream
			var routeInfo *ForwardRouteSnapshot
			if rProto == "nrp" {
				path = &stats.nrp
				if routes != nil {
					decision, match, e := routes.Explain(target)
					routeInfo = &ForwardRouteSnapshot{Match: match, Action: decision.Action, RequestedExit: decision.Exit, State: "blocked", DNS: "none"}
					if e != nil || decision.Action == "block" || decision.Action == "proxy" && decision.Exit != opt.RemoteEndpoint && exits[decision.Exit] == nil {
						stats.route.Store(routeInfo)
						deny()
						return
					}
					if decision.Action == "direct" {
						path = &stats.direct
						routeInfo.DNS = opt.DirectDNS
						if routeInfo.DNS == "" {
							routeInfo.DNS = "client-system"
						}
					} else {
						routeInfo.DNS = "exit"
					}
					if _, e := netip.ParseAddrPort(target); e == nil {
						routeInfo.DNS = "none"
					}
					if decision.Action == "proxy" && exits != nil {
						path = exits[decision.Exit]
						if path == nil {
							deny()
							return
						}
					}
				}
			}
			dialCtx, cancel := context.WithTimeout(stopCtx, 8*time.Second)
			var up net.Conn
			if opt.DialPair != nil {
				var id string
				up, id, err = opt.DialPair(dialCtx, target)
				if exits[id] == nil {
					if up != nil {
						_ = up.Close()
					}
					cancel()
					deny()
					return
				}
				path = exits[id]
			} else if local(target) {
				path = &stats.direct
				up, err = dialDirect(dialCtx, target, ln.Addr().String())
			} else {
				up, err = dialRemote(dialCtx, target, routes)
			}
			cancel()
			if err != nil {
				code := forwardError(err)
				if routeInfo != nil {
					info := *routeInfo
					info.State = "failed"
					stats.route.Store(&info)
				}
				path.lastError.Store(&code)
				if code == "POLICY_DENIED" {
					deny()
					return
				}
				path.disconnected.Store(true)
				stats.fail(code)
				if !socks {
					_, _ = io.WriteString(raw, "HTTP/1.1 502 Bad Gateway\r\nContent-Length: 0\r\n\r\n")
				} else {
					_, _ = raw.Write([]byte{5, 5, 0, 1, 0, 0, 0, 0, 0, 0})
				}
				return
			}
			if !trackConn(up) {
				_ = up.Close()
				return
			}
			if routeInfo != nil {
				info := *routeInfo
				info.State = "connected"
				if info.Action == "direct" {
					info.ActualExit = "direct"
				} else {
					info.ActualExit = info.RequestedExit
				}
				stats.route.Store(&info)
			}
			defer untrackConn(up)
			if len(replyOK) > 0 {
				if _, err := raw.Write(replyOK); err != nil {
					up.Close()
					return
				}
			}
			_ = raw.SetDeadline(time.Time{})
			if rProto == "nrp" && path != &stats.direct {
				actual := opt.Transport
				if reporter, ok := up.(interface{ Transport() string }); ok {
					actual = reporter.Transport()
				}
				if actual == "udp" {
					actual = "quic"
				}
				if actual == "quic" || actual == "tcp" {
					path.transport.Store(&actual)
					if opt.Transport == "auto" && actual == "tcp" {
						stats.fallbacks.Add(1)
					}
				}
			}
			path.connected.Add(1)
			path.active.Add(1)
			defer path.active.Add(-1)
			if path.disconnected.Swap(false) {
				path.reconnects.Add(1)
			}
			if absolute != nil {
				relayAbsolute(stopCtx, raw, up, absolute, stats, path)
				return
			}
			copyForward(stopCtx, raw, br, up, stats, path)
		})
	}
	stopCancel()
	closeAllConns()
	done := make(chan struct{})
	go func() {
		wg.Wait()
		close(done)
	}()
	timer := time.NewTimer(forwardShutdownTimeout)
	defer timer.Stop()
	select {
	case <-done:
	case <-timer.C:
		return errors.New("SHUTDOWN_TIMEOUT")
	}
	return nil
}

// A remote FIN ends only the download. The local application can still upload
// a final message after reading EOF. A stalled half-open upload expires after
// one idle minute, while cancellation closes both sockets immediately.
func copyForward(ctx context.Context, raw net.Conn, br *bufio.Reader, up net.Conn, stats *ForwardStats, path *forwardPath) {
	// QUIC revocation also interrupts blocked local writes and idle uploads.
	if stream, ok := up.(interface{ ConnectionContext() context.Context }); ok {
		stop := context.AfterFunc(stream.ConnectionContext(), func() { _ = raw.Close() })
		defer stop()
	}
	var downloadDone atomic.Bool
	refresh := func() {
		if downloadDone.Load() {
			deadline := time.Now().Add(time.Minute)
			_ = raw.SetReadDeadline(deadline)
		}
	}
	uploadDone := make(chan error, 1)
	go func() {
		_, err := io.Copy(payloadWriter{dst: up, count: &path.tx, afterWrite: refresh}, br)
		half, ok := up.(interface{ CloseWrite() error })
		if ok && err == nil {
			err = half.CloseWrite()
		}
		if !ok || err != nil {
			_ = up.Close()
		}
		uploadDone <- err
	}()
	_, downErr := io.Copy(payloadWriter{dst: raw, count: &path.rx}, up)
	if downErr == nil {
		if half, ok := raw.(interface{ CloseWrite() error }); ok {
			downErr = half.CloseWrite()
			downloadDone.Store(true)
			refresh()
		} else {
			_ = raw.Close()
		}
	}
	if downErr != nil {
		_ = raw.Close()
		_ = up.Close()
	}
	upErr := <-uploadDone
	closeErr := up.Close()
	failed := func(err error) bool { return err != nil && !errors.Is(err, net.ErrClosed) }
	if ctx.Err() == nil && (failed(upErr) || failed(downErr) || failed(closeErr)) {
		code := "CHANNEL_FAILED"
		path.lastError.Store(&code)
		path.disconnected.Store(true)
		stats.fail(code)
	}
}

func forwardPermitted(allowed map[string]bool, target string) bool {
	if allowed[routing.Public] {
		return routing.PublicTarget(target)
	}
	return allowed[target]
}
