// Package dnsroute resolves names at the node selected by routing.Policy.
// Upstreams have numeric addresses. Queries never bootstrap through host DNS.
package dnsroute

import (
	"bytes"
	"context"
	"crypto/tls"
	"errors"
	"io"
	"mime"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"strings"
	"time"

	"github.com/quic-go/quic-go"
	dns "golang.org/x/net/dns/dnsmessage"
	"norain.local/norain/internal/routing"
)

type upstream struct {
	u      *url.URL
	server string
}
type Resolver struct {
	groups    map[string][]upstream
	tlsConfig *tls.Config
	timeout   time.Duration
}

var errConfig = errors.New("INVALID_DNS_POLICY")
var ErrUnavailable = errors.New("DNS_UPSTREAM_UNAVAILABLE")

func canonical(s string) (string, error) {
	target, err := routing.Normalize(net.JoinHostPort(s, "1"))
	if err != nil {
		return "", errConfig
	}
	h, _, _ := net.SplitHostPort(target)
	if _, err := netip.ParseAddr(h); err == nil {
		return "", errConfig
	}
	return h, nil
}

// Parse accepts "suffix scheme://numeric-address:port[/dns-query] [TLS-name]".
// The root suffix "." is used only when a more specific group doesn't match.
func Parse(lines []string) (*Resolver, error) {
	r := &Resolver{groups: map[string][]upstream{}, tlsConfig: &tls.Config{MinVersion: tls.VersionTLS13}, timeout: 3 * time.Second}
	if len(lines) > 64 {
		return nil, errConfig
	}
	for _, line := range lines {
		f := strings.Fields(line)
		if len(f) < 2 || len(f) > 3 || strings.ContainsAny(line, "\r\n") {
			return nil, errConfig
		}
		key := f[0]
		if key != "." {
			var err error
			key, err = canonical(key)
			if err != nil {
				return nil, err
			}
		}
		u, err := url.Parse(f[1])
		if err != nil || u.User != nil || u.RawQuery != "" || u.ForceQuery || u.Fragment != "" || u.Opaque != "" || u.RawPath != "" || len(r.groups[key]) >= 4 {
			return nil, errConfig
		}
		if _, err := netip.ParseAddrPort(u.Host); err != nil {
			return nil, errConfig
		}
		if _, err := routing.Normalize(u.Host); err != nil {
			return nil, errConfig
		}
		if u.Scheme != "https" && u.Path != "" {
			return nil, errConfig
		}
		switch u.Scheme {
		case "udp", "tcp":
			if len(f) > 2 {
				return nil, errConfig
			}
		case "tls", "quic":
		case "https":
			if u.Path == "" {
				u.Path = "/dns-query"
			}
		default:
			return nil, errConfig
		}
		server := u.Hostname()
		if len(f) == 3 {
			server, err = canonical(f[2])
			if err != nil {
				return nil, errConfig
			}
		}
		r.groups[key] = append(r.groups[key], upstream{u, server})
	}
	return r, nil
}
func (r *Resolver) LookupNetIP(ctx context.Context, network, host string) ([]netip.Addr, error) {
	name, err := canonical(host)
	if err != nil {
		return nil, err
	}
	types := []dns.Type{dns.TypeA, dns.TypeAAAA}
	switch network {
	case "ip4":
		types = types[:1]
	case "ip6":
		types = types[1:]
	case "ip":
	default:
		return nil, errConfig
	}
	group := r.groups["."]
	for key := name; key != ""; {
		if g := r.groups[key]; len(g) > 0 {
			group = g
			break
		}
		_, key, _ = strings.Cut(key, ".")
	}
	if len(group) == 0 {
		return nil, errors.New("DNS_NO_MATCH")
	}
	for _, s := range group {
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}
		attempt, cancel := context.WithTimeout(ctx, r.timeout)
		ips, err := r.resolve(attempt, s, name, types)
		cancel()
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}
		if err == nil {
			return ips, nil
		}
		if !errors.Is(err, ErrUnavailable) {
			return nil, err
		}
	}
	return nil, ErrUnavailable
}

func (r *Resolver) resolve(ctx context.Context, s upstream, name string, types []dns.Type) ([]netip.Addr, error) {
	var all []netip.Addr
	for _, typ := range types {
		q, id, b, err := question(name, typ, s.u.Scheme == "quic")
		if err != nil {
			return nil, err
		}
		resp, err := r.exchange(ctx, s, b)
		if err != nil {
			var ne net.Error
			if errors.Is(err, context.DeadlineExceeded) || (errors.As(err, &ne) && ne.Timeout()) {
				return nil, ErrUnavailable
			}
			return nil, err
		}
		ips, err := answers(resp, q, id)
		if err != nil {
			return nil, err
		}
		all = append(all, ips...)
	}
	if len(all) == 0 {
		return nil, errors.New("DNS_NO_ADDRESS")
	}
	return all, nil
}

func (r *Resolver) exchange(ctx context.Context, s upstream, b []byte) ([]byte, error) {
	cfg := r.tlsConfig.Clone()
	cfg.ServerName = s.server
	deadline, _ := ctx.Deadline()
	switch s.u.Scheme {
	case "https":
		tr := &http.Transport{TLSClientConfig: cfg, DisableKeepAlives: true, DisableCompression: true, ForceAttemptHTTP2: true}
		defer tr.CloseIdleConnections()
		req, err := http.NewRequestWithContext(ctx, "POST", s.u.String(), bytes.NewReader(b))
		if err != nil {
			return nil, err
		}
		req.Header.Set("Content-Type", "application/dns-message")
		req.Header.Set("Accept", "application/dns-message")
		if s.server != s.u.Hostname() {
			req.Host = net.JoinHostPort(s.server, s.u.Port())
		}
		resp, err := tr.RoundTrip(req)
		if err != nil {
			return nil, err
		}
		defer resp.Body.Close()
		kind, _, err := mime.ParseMediaType(resp.Header.Get("Content-Type"))
		if err != nil || kind != "application/dns-message" || resp.StatusCode != 200 {
			return nil, errReply
		}
		data, err := io.ReadAll(io.LimitReader(resp.Body, 65536))
		if len(data) > 65535 {
			return nil, errReply
		}
		return data, err
	case "quic":
		cfg.NextProtos = []string{"doq"}
		ap := netip.MustParseAddrPort(s.u.Host)
		var bind *net.UDPAddr
		if ap.Addr().IsLoopback() {
			bind = &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)}
			if ap.Addr().Is6() {
				bind.IP = net.IPv6loopback
			}
		}
		pc, err := net.ListenUDP("udp", bind)
		if err != nil {
			return nil, err
		}
		defer pc.Close()
		conn, err := quic.Dial(ctx, pc, net.UDPAddrFromAddrPort(ap), cfg, &quic.Config{MaxIncomingStreams: -1, MaxIncomingUniStreams: -1})
		if err != nil {
			return nil, err
		}
		defer conn.CloseWithError(0, "")
		st, err := conn.OpenStreamSync(ctx)
		if err != nil {
			return nil, err
		}
		st.SetDeadline(deadline)
		stop := context.AfterFunc(ctx, func() { st.SetDeadline(time.Now()) })
		defer stop()
		if _, err = st.Write(frame(b)); err != nil {
			return nil, err
		}
		if err = st.Close(); err != nil {
			return nil, err
		}
		return readFrame(st, true)
	}
	network := "tcp"
	if s.u.Scheme == "udp" {
		network = "udp"
	}
	c, err := (&net.Dialer{}).DialContext(ctx, network, s.u.Host)
	if err != nil {
		return nil, ErrUnavailable
	}
	defer c.Close()
	// Cancellation must wake the reader without racing the socket deadline
	// with Close. Only the owning goroutine closes the socket, after the read.
	c.SetDeadline(deadline)
	stop := context.AfterFunc(ctx, func() { c.SetDeadline(time.Now()) })
	defer stop()
	if network == "udp" {
		if _, err = c.Write(b); err != nil {
			return nil, err
		}
		buf := make([]byte, 65535)
		n, err := c.Read(buf)
		return buf[:n], err
	}
	var stream io.ReadWriter = c
	if s.u.Scheme == "tls" {
		tc := tls.Client(c, cfg)
		if err := tc.HandshakeContext(ctx); err != nil {
			return nil, err
		}
		stream = tc
	}
	if _, err = stream.Write(frame(b)); err != nil {
		return nil, err
	}
	return readFrame(stream, false)
}
