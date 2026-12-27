package proto

import (
	"context"
	"crypto/tls"
	"errors"
	"net"
	"net/netip"
	"sync"
	"time"

	"norain.local/norain/internal/routing"
)

type upstreamDial func(context.Context, string) (net.Conn, error)

// autoUpstream selects a protocol before returning a stream. It never retries
// user bytes, downgrades TLS errors, or opens a direct path on failure.
type autoUpstream struct {
	hy2, trojan upstreamDial
	stats       *ForwardStats
	mu          sync.Mutex
	retry       time.Time
	probing     bool
	now         func() time.Time
}

func newAutoUpstream(o ForwardOptions, cfg *tls.Config, s *ForwardStats) *autoUpstream {
	return &autoUpstream{stats: s, now: time.Now,
		hy2: func(ctx context.Context, target string) (net.Conn, error) {
			return DialHysteria2Tunnel(ctx, o.RemoteEndpoint, target, o.Password, cfg)
		},
		trojan: func(ctx context.Context, target string) (net.Conn, error) {
			return DialTrojan(ctx, o.FallbackEndpoint, target, o.Password, cfg)
		},
	}
}

func (a *autoUpstream) dial(ctx context.Context, target string) (net.Conn, error) {
	a.mu.Lock()
	trial := !a.retry.IsZero() && !a.now().Before(a.retry) && !a.probing
	preferHY := a.retry.IsZero() || trial
	if trial {
		a.probing = true
	}
	a.mu.Unlock()
	if trial {
		defer func() { a.mu.Lock(); a.probing = false; a.mu.Unlock() }()
	}
	mark := func(protocol string) { a.stats.upstream.transport.Store(&protocol) }
	if preferHY {
		attempt, cancel := context.WithTimeout(ctx, 2500*time.Millisecond)
		conn, err := a.hy2(attempt, target)
		expired := errors.Is(attempt.Err(), context.DeadlineExceeded)
		cancel()
		if err == nil {
			a.mu.Lock()
			a.retry = time.Time{}
			a.mu.Unlock()
			mark("hy2")
			return conn, nil
		}
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}
		if err.Error() != "TARGET_UNAVAILABLE" && !(expired && (err.Error() == "CHANNEL_FAILED" || errors.Is(err, context.DeadlineExceeded))) {
			return nil, err
		}
	}
	if ctx.Err() != nil {
		return nil, ctx.Err()
	}
	conn, err := a.trojan(ctx, target)
	if err == nil {
		if preferHY {
			a.mu.Lock()
			a.retry = a.now().Add(30 * time.Second)
			a.mu.Unlock()
		}
		a.stats.fallbacks.Add(1)
		mark("trojan")
	} else if !preferHY && ctx.Err() == nil && err.Error() == "TARGET_UNAVAILABLE" {
		a.mu.Lock()
		a.retry = time.Time{}
		a.mu.Unlock()
		// TCP is down too. Retry QUIC once on this new, unused stream.
		conn, err = a.hy2(ctx, target)
		if err == nil {
			mark("hy2")
		}
	}
	return conn, err
}

func localRules(ctx context.Context, o ForwardOptions, protocol string) (func(string) bool, error) {
	hosts := map[string]bool{}
	if o.ServerDirect {
		for _, endpoint := range []string{o.RemoteEndpoint, o.FallbackEndpoint} {
			if endpoint == "" {
				continue
			}
			canonical, e := routing.Normalize(endpoint)
			if e != nil {
				return nil, e
			}
			host, _, _ := net.SplitHostPort(canonical)
			if hosts[host] {
				continue
			}
			hosts[host] = true
			lookup, cancel := context.WithTimeout(ctx, 4*time.Second)
			ips, err := net.DefaultResolver.LookupNetIP(lookup, "ip", host)
			cancel()
			if err != nil || len(ips) == 0 {
				return nil, errors.New("TARGET_UNAVAILABLE")
			}
			for _, ip := range ips {
				hosts[ip.Unmap().String()] = true
			}
		}
	}
	return func(target string) bool {
		if protocol == "direct" {
			return true
		}
		if !o.SteamDirect && !o.ServerDirect && o.NativeRules == nil {
			return false
		}
		host, _, _ := net.SplitHostPort(target)
		if hosts[host] {
			return true
		}
		if o.NativeRules != nil {
			return o.NativeRules.Action(host) == "direct"
		}
		return o.SteamDirect && routing.SteamAction(host) == "direct"
	}, nil
}

func dialDirect(ctx context.Context, target, listener string) (net.Conn, error) {
	host, port, _ := net.SplitHostPort(target)
	ips, err := net.DefaultResolver.LookupNetIP(ctx, "ip", host)
	if err != nil {
		return nil, errors.New("TARGET_UNAVAILABLE")
	}
	self, _ := netip.ParseAddrPort(listener)
	for _, ip := range ips {
		addr := net.JoinHostPort(ip.Unmap().String(), port)
		dst, e := netip.ParseAddrPort(addr)
		if e != nil || dst == self || ip.IsUnspecified() || ip.IsMulticast() {
			return nil, routing.ErrBlocked
		}
	}
	for _, ip := range ips {
		var d net.Dialer
		conn, err := d.DialContext(ctx, "tcp", net.JoinHostPort(ip.Unmap().String(), port))
		if err == nil {
			return conn, nil
		}
	}
	return nil, errors.New("TARGET_UNAVAILABLE")
}
