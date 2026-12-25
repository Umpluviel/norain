package proto

import (
	"context"
	"crypto/tls"
	"errors"
	"io"
	"net"
	"net/netip"
	"net/url"
	"strings"
	"sync"
	"time"
)

func ValidateHysteria2Server(listen, auth string, allow []string, cfg *tls.Config) error {
	_, err := hyPolicy(listen, auth, allow, cfg)
	return err
}

// Only accept fields that can be honored. Never silently drop obfuscation,
// certificate pinning or an explicit request to skip certificate checks.
func ParseHysteria2URI(raw string) (endpoint, auth, sni string, err error) {
	bad := errors.New("INVALID_ARGUMENT")
	u, e := url.Parse(raw)
	if e != nil || (u.Scheme != "hy2" && u.Scheme != "hysteria2") || u.User == nil || u.Hostname() == "" || u.Path != "" && u.Path != "/" {
		return "", "", "", bad
	}
	auth = u.User.Username()
	if p, ok := u.User.Password(); ok {
		auth += ":" + p
	}
	if !validHYPassword(auth) {
		return "", "", "", bad
	}
	q, e := url.ParseQuery(u.RawQuery)
	if e != nil {
		return "", "", "", bad
	}
	for k, v := range q {
		if (k != "sni" && k != "insecure") || len(v) != 1 {
			return "", "", "", bad
		}
	}
	if q.Has("insecure") && q.Get("insecure") != "0" && q.Get("insecure") != "false" {
		return "", "", "", bad
	}
	port := u.Port()
	if port == "" {
		port = "443"
	}
	endpoint, e = hyTarget(net.JoinHostPort(u.Hostname(), port))
	if e != nil {
		return "", "", "", bad
	}
	sni = q.Get("sni")
	if sni == "" {
		sni = u.Hostname()
	}
	return endpoint, auth, sni, nil
}

type HY2ForwardOptions struct {
	Listen, Endpoint, Target, Network, Auth string
	TLS                                     *tls.Config
}

func (o HY2ForwardOptions) Validate() error {
	addr, e := netip.ParseAddrPort(o.Listen)
	if e != nil || !addr.Addr().IsLoopback() || o.Network != "tcp" && o.Network != "udp" || !validHYPassword(o.Auth) || o.TLS == nil || o.TLS.InsecureSkipVerify || strings.TrimSpace(o.TLS.ServerName) == "" {
		return errors.New("INVALID_ARGUMENT")
	}
	if _, err := hyTarget(o.Endpoint); err != nil {
		return err
	}
	if o.Network == "udp" {
		if _, e := netip.ParseAddrPort(o.Target); e != nil {
			return errors.New("INVALID_ARGUMENT")
		}
	}
	_, err := hyTarget(o.Target)
	return err
}
func (o HY2ForwardOptions) Serve(ctx context.Context, ready func(string)) error {
	if err := o.Validate(); err != nil {
		return err
	}
	o.Target, _ = hyTarget(o.Target)
	ctx, cancel := context.WithCancel(ctx)
	var wg sync.WaitGroup
	defer wg.Wait()
	defer cancel()
	if o.Network == "udp" {
		return o.serveUDP(ctx, &wg, ready)
	}
	l, err := net.Listen("tcp", o.Listen)
	if err != nil {
		return errors.New("LOCAL_CONFLICT")
	}
	defer l.Close()
	stop := context.AfterFunc(ctx, func() { _ = l.Close() })
	defer stop()
	if ready != nil {
		ready(l.Addr().String())
	}
	slots := make(chan struct{}, 64)
	for {
		raw, err := l.Accept()
		if err != nil {
			if ctx.Err() != nil {
				return nil
			}
			return errors.New("CHANNEL_FAILED")
		}
		select {
		case slots <- struct{}{}:
		default:
			_ = raw.Close()
			continue
		}
		wg.Go(func() {
			defer func() { <-slots }()
			defer raw.Close()
			upstream, err := DialHysteria2Tunnel(ctx, o.Endpoint, o.Target, o.Auth, o.TLS)
			if err != nil {
				return
			}
			defer upstream.Close()
			done := make(chan struct{}, 2)
			go func() { _, _ = io.Copy(raw, upstream); done <- struct{}{} }()
			go func() { _, _ = io.Copy(upstream, raw); done <- struct{}{} }()
			select {
			case <-ctx.Done():
				_ = raw.Close()
				_ = upstream.Close()
				<-done
			case <-done:
			}
			_ = raw.Close()
			_ = upstream.Close()
			<-done
		})
	}
}

func (o HY2ForwardOptions) serveUDP(ctx context.Context, wg *sync.WaitGroup, ready func(string)) error {
	addr, _ := net.ResolveUDPAddr("udp", o.Listen)
	l, err := net.ListenUDP("udp", addr)
	if err != nil {
		return errors.New("LOCAL_CONFLICT")
	}
	defer l.Close()
	stop := context.AfterFunc(ctx, func() { _ = l.Close() })
	defer stop()
	if ready != nil {
		ready(l.LocalAddr().String())
	}
	var mu sync.Mutex
	peers := make(map[netip.AddrPort]chan []byte)
	buf := make([]byte, 65535)
	for {
		n, src, err := l.ReadFromUDPAddrPort(buf)
		if err != nil {
			if ctx.Err() != nil {
				return nil
			}
			return errors.New("CHANNEL_FAILED")
		}
		if n > maxHY2Payload {
			continue
		}
		mu.Lock()
		q := peers[src]
		if q == nil && len(peers) < 64 {
			q = make(chan []byte, 8)
			peers[src] = q
			wg.Go(func() {
				defer func() { mu.Lock(); delete(peers, src); mu.Unlock() }()
				c, err := DialHysteria2UDP(ctx, o.Endpoint, o.Auth, o.TLS)
				if err != nil {
					return
				}
				done := make(chan struct{})
				go func() {
					defer close(done)
					for {
						b, from, e := c.Receive()
						if e != nil {
							return
						}
						if from == o.Target {
							_, _ = l.WriteToUDPAddrPort(b, src)
						}
					}
				}()
				defer func() { _ = c.Close(); <-done }()
				idle := time.NewTimer(30 * time.Second)
				defer idle.Stop()
				for {
					select {
					case <-ctx.Done():
						return
					case <-done:
						return
					case <-idle.C:
						return
					case payload := <-q:
						if err := c.Send(payload, o.Target); err != nil {
							return
						}
						idle.Reset(30 * time.Second)
					}
				}
			})
		}
		select {
		case q <- append([]byte(nil), buf[:n]...):
		default:
		}
		mu.Unlock()
	}
}
