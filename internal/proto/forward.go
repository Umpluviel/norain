package proto

import (
	"bufio"
	"context"
	"crypto/tls"
	"errors"
	"io"
	"net"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"time"
)

// ForwardOptions configures a local SOCKS5/HTTP auto-detecting proxy listener that
// forwards all client connections through an encrypted remote Norain/standard server.
type ForwardOptions struct {
	Listen         string // local bind e.g. 127.0.0.1:1080
	RemoteProtocol string // http, https, socks5, trojan, ss, vless, hy2
	RemoteEndpoint string // remote server host:port
	Username       string
	Password       string // or UUID for VLESS, password for Trojan/SS/Hy2
	CAFile         string
	ServerName     string
}

// forwardShutdownTimeout bounds how long ServeForward waits for active
// connection goroutines to exit after closing the listener and all active conns.
var forwardShutdownTimeout = 5 * time.Second

// ServeForward runs a local dual-protocol (SOCKS5 + HTTP CONNECT) forwarder to RemoteEndpoint.
func ServeForward(ctx context.Context, opt ForwardOptions, ready func(string)) error {
	if opt.Listen == "" {
		opt.Listen = "127.0.0.1:1080"
	}
	if _, err := NormalizeHostPort(opt.RemoteEndpoint); err != nil {
		return err
	}
	rProto := strings.ToLower(strings.TrimSpace(opt.RemoteProtocol))
	if rProto == "" {
		rProto = ProtocolHTTPS
	}
	var tlsCfg *tls.Config
	if rProto == ProtocolHTTPS || rProto == "trojan" || rProto == "vless" || rProto == "hy2" {
		host, _, _ := net.SplitHostPort(opt.RemoteEndpoint)
		if opt.ServerName != "" {
			host = opt.ServerName
		}
		var err error
		tlsCfg, err = LoadClientTLS(opt.CAFile, host)
		if err != nil {
			return err
		}
	}

	ln, err := net.Listen("tcp4", opt.Listen)
	if err != nil {
		return errors.New("LOCAL_CONFLICT")
	}
	defer ln.Close()
	if ready != nil {
		ready(ln.Addr().String())
	}

	dialRemote := func(c context.Context, target string) (net.Conn, error) {
		switch rProto {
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
		if !trackConn(raw) {
			_ = raw.Close()
			break
		}
		wg.Go(func() {
			defer func() {
				untrackConn(raw)
				_ = raw.Close()
			}()
			_ = raw.SetDeadline(time.Now().Add(10 * time.Second))
			br := bufio.NewReader(raw)
			first, err := br.Peek(1)
			if err != nil {
				return
			}
			var target string
			var replyOK []byte
			if first[0] == 0x05 {
				// Local SOCKS5 handshake
				var hdr [2]byte
				if _, err := io.ReadFull(br, hdr[:]); err != nil {
					return
				}
				methods := make([]byte, hdr[1])
				if _, err := io.ReadFull(br, methods); err != nil {
					return
				}
				if _, err := raw.Write([]byte{5, 0}); err != nil {
					return
				}
				var req [4]byte
				if _, err := io.ReadFull(br, req[:]); err != nil || req[0] != 5 || req[1] != 1 {
					return
				}
				h, p, err := readSOCKS5Addr(br, req[3])
				if err != nil {
					return
				}
				target = net.JoinHostPort(h, strconv.Itoa(p))
				replyOK = []byte{5, 0, 0, 1, 0, 0, 0, 0, 0, 0}
			} else {
				// Local HTTP CONNECT handshake
				req, err := http.ReadRequest(br)
				if err != nil || req.Method != http.MethodConnect {
					_, _ = io.WriteString(raw, "HTTP/1.1 405 Method Not Allowed\r\nContent-Length: 0\r\n\r\n")
					return
				}
				target = req.Host
				replyOK = []byte("HTTP/1.1 200 Connection Established\r\n\r\n")
			}

			up, err := dialRemote(stopCtx, target)
			if err != nil {
				if first[0] != 0x05 {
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
			defer func() {
				untrackConn(up)
				_ = up.Close()
			}()
			if _, err := raw.Write(replyOK); err != nil {
				return
			}
			_ = raw.SetDeadline(time.Time{})
			var rwg sync.WaitGroup
			rwg.Go(func() { _, _ = io.Copy(up, br) })
			_, _ = io.Copy(raw, up)
			rwg.Wait()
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
	}
	return nil
}
