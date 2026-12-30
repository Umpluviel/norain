package proxy

import (
	"bufio"
	"context"
	"crypto/subtle"
	"io"
	"net"
	"net/http"
	"net/netip"
	"slices"
	"strconv"
	"time"

	s "github.com/things-go/go-socks5/statute"
	"norain.local/norain/internal/identity"
)

// ServeAppConn serves one authenticated loopback client. Only the selected
// profile's exit may resolve or connect to a requested destination.
func ServeAppConn(ctx context.Context, c net.Conn, auth Grant, dial func(context.Context, string) (net.Conn, error)) {
	defer c.Close()
	stop := context.AfterFunc(ctx, func() { c.Close() })
	defer stop()
	if ctx.Err() != nil || dial == nil || auth.User == "" || auth.Password == "" {
		return
	}
	for _, endpoint := range []net.Addr{c.LocalAddr(), c.RemoteAddr()} {
		if tcp, ok := endpoint.(*net.TCPAddr); !ok || !tcp.IP.IsLoopback() {
			return
		}
	}
	deadline := time.Now().Add(15 * time.Second)
	if c.SetDeadline(deadline) != nil {
		return
	}
	// Bound header parsing only. The data phase resumes on c after draining r.
	r := bufio.NewReader(io.LimitReader(c, 16<<10))
	first, err := r.Peek(1)
	if err != nil {
		return
	}
	isSOCKS := first[0] == 5
	var target string
	if isSOCKS {
		target = appSOCKSHandshake(r, c, auth)
	} else {
		target = appConnectHandshake(r, c, auth)
	}
	if target == "" || ctx.Err() != nil || !time.Now().Before(deadline) {
		return
	}
	// A host-side mesh alias has no meaning on the exit device. Never
	// disclose it to a different network even before exit-side filtering.
	if addr, err := netip.ParseAddrPort(target); err == nil && identity.SharedSubnet.Contains(addr.Addr().Unmap()) {
		if isSOCKS {
			reply(c, s.RepRuleFailure, "0.0.0.0:0")
		} else {
			io.WriteString(c, "HTTP/1.1 403 Forbidden\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
		}
		return
	}
	dctx, cancel := context.WithDeadline(ctx, deadline)
	remote, err := dial(dctx, target)
	cancel()
	if err != nil || remote == nil {
		if isSOCKS {
			reply(c, s.RepRuleFailure, "0.0.0.0:0")
		} else {
			io.WriteString(c, "HTTP/1.1 502 Bad Gateway\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
		}
		return
	}
	defer remote.Close()
	if ctx.Err() != nil {
		return
	}
	if isSOCKS {
		err = reply(c, 0, "0.0.0.0:0")
	} else {
		_, err = io.WriteString(c, "HTTP/1.1 200 Connection Established\r\n\r\n")
	}
	if err != nil {
		return
	}
	// Forward bytes already read with the handshake, including a pipelined
	// TLS ClientHello. The normal bridge retains TCP half-close semantics.
	if n := r.Buffered(); n > 0 {
		interrupt := context.AfterFunc(ctx, func() { remote.Close() })
		remote.SetWriteDeadline(time.Now().Add(15 * time.Second))
		_, err = io.CopyN(remote, r, int64(n))
		interrupt()
		if err != nil {
			return
		}
		remote.SetWriteDeadline(time.Time{})
	}
	c.SetDeadline(time.Time{})
	bridge(ctx, c, remote)
}

func appConnectHandshake(r *bufio.Reader, c net.Conn, auth Grant) string {
	req, err := http.ReadRequest(r)
	if err != nil || req.ProtoMajor != 1 || req.ProtoMinor > 1 || req.ContentLength != 0 || len(req.TransferEncoding) != 0 {
		io.WriteString(c, "HTTP/1.1 400 Bad Request\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
		return ""
	}
	if req.Method != http.MethodConnect {
		io.WriteString(c, "HTTP/1.1 405 Method Not Allowed\r\nAllow: CONNECT\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
		return ""
	}
	// Only Proxy-Authorization is proof of access. Never forward these
	// headers or confuse an origin's Authorization header with proxy auth.
	req.Header["Authorization"] = req.Header.Values("Proxy-Authorization")
	u, p, ok := req.BasicAuth()
	if len(req.Header["Authorization"]) != 1 || !ok || u != auth.User || subtle.ConstantTimeCompare([]byte(p), []byte(auth.Password)) != 1 {
		io.WriteString(c, "HTTP/1.1 407 Proxy Authentication Required\r\nProxy-Authenticate: Basic realm=\"Norain\"\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
		return ""
	}
	host, port, err := net.SplitHostPort(req.RequestURI)
	number, portErr := strconv.ParseUint(port, 10, 16)
	if err != nil || portErr != nil || number == 0 || host == "" || len(host) > 255 || req.RequestURI != req.URL.Host {
		io.WriteString(c, "HTTP/1.1 400 Bad Request\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
		return ""
	}
	return req.RequestURI
}

func appSOCKSHandshake(r io.Reader, c net.Conn, auth Grant) string {
	method, err := s.ParseMethodRequest(r)
	if err != nil || method.Ver != 5 || !slices.Contains(method.Methods, byte(2)) {
		c.Write([]byte{5, 255})
		return ""
	}
	if _, err = c.Write([]byte{5, 2}); err != nil {
		return ""
	}
	credentials, err := s.ParseUserPassRequest(r)
	if err != nil || credentials.Ver != 1 || string(credentials.User) != auth.User || subtle.ConstantTimeCompare(credentials.Pass, []byte(auth.Password)) != 1 {
		c.Write([]byte{1, 1})
		return ""
	}
	if _, err = c.Write([]byte{1, 0}); err != nil {
		return ""
	}
	req, err := s.ParseRequest(r)
	if err != nil || req.Reserved != 0 || req.DstAddr.Port == 0 || (req.DstAddr.FQDN == "" && req.DstAddr.IP == nil) {
		reply(c, s.RepRuleFailure, "0.0.0.0:0")
		return ""
	}
	if req.Command != s.CommandConnect {
		reply(c, s.RepCommandNotSupported, "0.0.0.0:0")
		return ""
	}
	return req.DstAddr.String()
}
