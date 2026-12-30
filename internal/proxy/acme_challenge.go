package proxy

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"net/netip"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/mholt/acmez/v3"
	"github.com/mholt/acmez/v3/acme"

	localcmd "norain.local/norain/internal/command"
)

// Each order is for one host. Only open a validation socket for the lifetime
// of the selected challenge, never for an account or the entire provider.
type challengePool struct {
	listen    func(context.Context, string, string) (net.Listener, error)
	lookupTXT func(context.Context, string) ([]string, error)
}

type challengeSolver struct {
	opt  TLSOptions
	pool *challengePool

	mu      sync.Mutex
	token   string
	cleanup func(context.Context) error
}

func newChallengeSolver(opt TLSOptions, pool *challengePool) acmez.Solver {
	if pool == nil {
		pool = new(challengePool)
	}
	return &challengeSolver{opt: opt, pool: pool}
}

func challengeHost(host string) string {
	if h, _, err := net.SplitHostPort(host); err == nil {
		host = h
	} else if strings.HasPrefix(host, "[") && strings.HasSuffix(host, "]") {
		host = host[1 : len(host)-1]
	}
	host = strings.TrimSuffix(host, ".")
	if ip, err := netip.ParseAddr(host); err == nil {
		return ip.String()
	}
	return strings.ToLower(host)
}

// RFC 8738 requires the reverse mapping name as SNI for IP identifiers.
// The validation certificate itself always contains the original IP SAN.
func validationSNI(host string) string {
	ip, err := netip.ParseAddr(host)
	if err != nil {
		return host
	}
	if ip.Is4() {
		b := ip.As4()
		return fmt.Sprintf("%d.%d.%d.%d.in-addr.arpa", b[3], b[2], b[1], b[0])
	}
	b := ip.As16()
	var name strings.Builder
	for i := len(b) - 1; i >= 0; i-- {
		fmt.Fprintf(&name, "%x.%x.", b[i]&15, b[i]>>4)
	}
	return name.String() + "ip6.arpa"
}

func (s *challengeSolver) Present(ctx context.Context, c acme.Challenge) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	expected := "dns"
	if _, err := netip.ParseAddr(s.opt.Host); err == nil {
		expected = "ip"
	}
	if c.Type != s.opt.Challenge || expected != c.Identifier.Type ||
		!strings.EqualFold(c.Identifier.Value, s.opt.Host) || c.Token == "" ||
		!strings.HasPrefix(c.KeyAuthorization, c.Token+".") {
		return errors.New("ACME 验证对象或类型与所选配置不一致")
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.cleanup != nil {
		return errors.New("已有 ACME 验证任务")
	}
	if c.Type == acme.ChallengeTypeDNS01 {
		if expected != "dns" {
			return errors.New("DNS-01 验证只支持域名")
		}
		if err := verifyDNSHook(s.opt); err != nil {
			return err
		}
		s.token = c.Token
		// A failing hook might already have created its TXT record. Leave
		// cleanup registered so the ACME client can remove that value too.
		s.cleanup = func(ctx context.Context) error {
			return s.runHook(context.WithoutCancel(ctx), "cleanup", c)
		}
		return s.runHook(ctx, "present", c)
	}
	server := &http.Server{
		ReadHeaderTimeout: 5 * time.Second, WriteTimeout: 5 * time.Second, IdleTimeout: 5 * time.Second,
		MaxHeaderBytes: 8192,
		ErrorLog:       log.New(io.Discard, "", 0),
	}
	server.SetKeepAlivesEnabled(false)
	port := "80"
	switch c.Type {
	case acme.ChallengeTypeHTTP01:
		server.Handler = http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.Method != http.MethodGet || r.RequestURI != c.HTTP01ResourcePath() ||
				challengeHost(r.Host) != challengeHost(s.opt.Host) {
				http.NotFound(w, r)
				return
			}
			w.Header().Set("Content-Type", "application/octet-stream")
			w.Header().Set("Cache-Control", "no-store")
			_, _ = io.WriteString(w, c.KeyAuthorization)
		})
	case acme.ChallengeTypeTLSALPN01:
		port = "443"
		cert, err := acmez.TLSALPN01ChallengeCert(c)
		if err != nil {
			return err
		}
		sni := validationSNI(s.opt.Host)
		server.TLSConfig = &tls.Config{
			MinVersion: tls.VersionTLS12, NextProtos: []string{acmez.ACMETLS1Protocol},
			SessionTicketsDisabled: true,
			GetCertificate: func(hello *tls.ClientHelloInfo) (*tls.Certificate, error) {
				if !strings.EqualFold(strings.TrimSuffix(hello.ServerName, "."), sni) ||
					len(hello.SupportedProtos) != 1 || hello.SupportedProtos[0] != acmez.ACMETLS1Protocol {
					return nil, errors.New("只接受指定主机的 ACME TLS-ALPN 验证")
				}
				return cert, nil
			},
		}
		server.TLSNextProto = map[string]func(*http.Server, *tls.Conn, http.Handler){
			acmez.ACMETLS1Protocol: func(_ *http.Server, conn *tls.Conn, _ http.Handler) { _ = conn.Close() },
		}
	default:
		return errors.New("不支持的 ACME 验证类型")
	}
	listen := s.pool.listen
	if listen == nil {
		listen = (&net.ListenConfig{}).Listen
	}
	ln, err := listen(ctx, "tcp", net.JoinHostPort(s.opt.Bind, port))
	if err != nil {
		return fmt.Errorf("ACME 验证端口 %s 无法监听: %w", port, err)
	}
	if server.TLSConfig != nil {
		ln = tls.NewListener(ln, server.TLSConfig)
	}
	go server.Serve(ln)
	// Close handles even if cancellation races with the first call to Serve.
	closeAll := sync.OnceFunc(func() { _ = server.Close(); _ = ln.Close() })
	stop := context.AfterFunc(ctx, closeAll)
	s.cleanup = func(context.Context) error { stop(); closeAll(); return nil }
	s.token = c.Token
	return nil
}

func (s *challengeSolver) CleanUp(ctx context.Context, c acme.Challenge) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.cleanup == nil || s.token != c.Token {
		return nil
	}
	cleanup := s.cleanup
	s.cleanup = nil
	s.token = ""
	return cleanup(ctx)
}

func (s *challengeSolver) runHook(ctx context.Context, action string, c acme.Challenge) error {
	ctx, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	if err := verifyDNSHook(s.opt); err != nil {
		return err
	}
	// The user-selected executable receives only the action, TXT record name
	// and this challenge's TXT value. Never interpret arguments in a shell or
	// copy potentially sensitive provider diagnostics into the TLS status.
	cmd := localcmd.Quiet(exec.CommandContext(ctx, s.opt.DNSHook, action, c.DNS01TXTRecordName(), c.DNS01KeyAuthorization()))
	cmd.Dir = filepath.Dir(s.opt.DNSHook)
	if err := cmd.Run(); err != nil {
		if ctx.Err() != nil {
			return ctx.Err()
		}
		return fmt.Errorf("DNS 验证程序执行 %s 失败，请检查权限及配置", action)
	}
	return nil
}

func (s *challengeSolver) Wait(ctx context.Context, c acme.Challenge) error {
	if c.Type != acme.ChallengeTypeDNS01 {
		return ctx.Err()
	}
	s.mu.Lock()
	ready := s.token == c.Token && s.cleanup != nil && s.opt.Challenge == c.Type && strings.EqualFold(s.opt.Host, c.Identifier.Value)
	s.mu.Unlock()
	if !ready {
		return errors.New("尚未提交该域名的 DNS 验证")
	}
	lookup := s.pool.lookupTXT
	if lookup == nil {
		lookup = net.DefaultResolver.LookupTXT
	}
	ctx, cancel := context.WithTimeout(ctx, 3*time.Minute)
	defer cancel()
	query := c.DNS01TXTRecordName() + "."
	expected := c.DNS01KeyAuthorization()
	for ctx.Err() == nil {
		values, err := lookup(ctx, query)
		if err == nil && slices.Contains(values, expected) {
			return nil
		}
		select {
		case <-ctx.Done():
		case <-time.After(3 * time.Second):
		}
	}
	return fmt.Errorf("未能确认 DNS TXT 记录 %s: %w", query, ctx.Err())
}
