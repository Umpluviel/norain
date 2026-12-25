package proto

import (
	"context"
	"fmt"
	"net"
	"net/http"
	"norain.local/norain/internal/routing"
	"strings"
	"sync/atomic"
	"time"
)

// Absolute-form forwarding is restricted to one HTTP request. An HTTPS
// proxy protects this hop with TLS. HTTPS origins still require CONNECT.
func (s *Server) forwardAbsoluteHTTP(ctx context.Context, c net.Conn, req *http.Request) {
	reject := func(code int) {
		s.rejected.Add(1)
		_, _ = fmt.Fprintf(c, "HTTP/1.1 %d %s\r\nConnection: close\r\nContent-Length: 0\r\n\r\n", code, http.StatusText(code))
	}
	u := req.URL
	if u.Scheme != "http" || u.Host == "" || u.User != nil || u.Opaque != "" || u.Fragment != "" || req.Header.Get("Upgrade") != "" || strings.HasSuffix(u.Host, ":") {
		reject(http.StatusMethodNotAllowed)
		return
	}
	port := u.Port()
	if port == "" {
		port = "80"
	}
	target, err := routing.Normalize(net.JoinHostPort(u.Hostname(), port))
	if err != nil || !s.allowSet[target] {
		reject(http.StatusForbidden)
		return
	}
	if expect := req.Header.Get("Expect"); expect != "" {
		if !strings.EqualFold(expect, "100-continue") {
			reject(http.StatusExpectationFailed)
			return
		}
		if _, err := c.Write([]byte("HTTP/1.1 100 Continue\r\n\r\n")); err != nil {
			return
		}
		req.Header.Del("Expect")
	}
	removeProxyHeaders(req.Header)
	req.RequestURI = ""
	req.Trailer = nil
	req.Close = true
	req = req.WithContext(ctx)
	t0 := time.Now()
	_ = c.SetDeadline(t0.Add(s.opt.IdleTimeout))
	var tx, rx atomic.Uint64
	var peer string
	// RoundTrip follows no redirects. Its only dial is pinned to the exact
	// approved authority, independent of environment proxy settings.
	tr := http.Transport{DisableCompression: true, DisableKeepAlives: true, ResponseHeaderTimeout: s.opt.IdleTimeout,
		DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
			up, e := s.dialUpstream(ctx, target)
			if e != nil {
				return nil, e
			}
			_ = up.SetDeadline(time.Now().Add(s.opt.IdleTimeout))
			peer = up.RemoteAddr().String()
			return &absoluteConn{Conn: up, writer: countingWriter{countingWriter{up, &s.tx}, &tx}}, nil
		}}
	defer tr.CloseIdleConnections()
	resp, err := tr.RoundTrip(req)
	if err != nil {
		reject(http.StatusBadGateway)
		return
	}
	defer resp.Body.Close()
	if resp.StatusCode == http.StatusSwitchingProtocols {
		reject(http.StatusBadGateway)
		return
	}
	removeProxyHeaders(resp.Header)
	resp.Trailer = nil
	resp.Close = true
	_ = resp.Write(countingWriter{countingWriter{c, &s.rx}, &rx})
	if s.opt.OnFlow != nil {
		mode := "none"
		if s.opt.Protocol == ProtocolHTTPS {
			mode = "TLS1.3"
		}
		s.opt.OnFlow(s.opt.Protocol, c.RemoteAddr().String(), peer, mode, "allowed", tx.Load(), rx.Load(), time.Since(t0))
	}
}

type absoluteConn struct {
	net.Conn
	writer countingWriter
}

func (c *absoluteConn) Write(p []byte) (int, error) { return c.writer.Write(p) }

func removeProxyHeaders(h http.Header) {
	for _, v := range h.Values("Connection") {
		for _, name := range strings.Split(v, ",") {
			h.Del(strings.TrimSpace(name))
		}
	}
	for _, name := range []string{"Connection", "Proxy-Connection", "Keep-Alive", "Proxy-Authenticate", "Proxy-Authorization", "TE", "Trailer", "Transfer-Encoding", "Upgrade"} {
		h.Del(name)
	}
}
