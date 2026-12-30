package network

import (
	"bytes"
	"context"
	"crypto/tls"
	"errors"
	"io"
	"net"
	"net/http"
	"net/netip"
	"time"

	"norain.local/norain/internal/identity"
)

const ServicePort = 40663

type MemberHandler func(identity.Member, http.ResponseWriter, *http.Request)

type memberService struct {
	server *http.Server
	done   chan struct{}
}

func (s *memberService) Close() error {
	// Close can run before Serve has registered its listener. Serve still
	// owns that socket and closes it on return, even on early shutdown.
	err := s.server.Close()
	<-s.done
	return err
}

func (n *Node) ServeMembers(handle MemberHandler) (io.Closer, error) {
	l, e := n.Tunnel.ListenTCP(ServicePort)
	if e != nil {
		return nil, e
	}
	s := &http.Server{MaxHeaderBytes: 16384, ReadHeaderTimeout: 10 * time.Second, ReadTimeout: 90 * time.Second, WriteTimeout: 90 * time.Second, IdleTimeout: 30 * time.Second}
	s.Handler = http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		ep, e := netip.ParseAddrPort(r.RemoteAddr)
		m, ok := n.roster.ByIP(ep.Addr().Unmap())
		if e != nil || !ok || m.IP == n.me.IP || r.TLS == nil || len(r.TLS.PeerCertificates) == 0 ||
			!bytes.Equal(r.TLS.PeerCertificates[0].Raw, m.Cert) || time.Now().After(n.expiry[m.IP]) {
			http.Error(w, "member identity mismatch", http.StatusForbidden)
			return
		}
		handle(m, w, r)
	})
	service := &memberService{server: s, done: make(chan struct{})}
	go func() {
		defer close(service.done)
		if err := s.Serve(tls.NewListener(l, n.tlsConfig(nil))); err != nil && !errors.Is(err, http.ErrServerClosed) && n.ctx.Err() == nil {
			n.fail(err)
		}
	}()
	return service, nil
}
func (n *Node) MemberClient(peer identity.Member) *http.Client {
	dst := netip.AddrPortFrom(peer.IP, ServicePort)
	tr := &http.Transport{TLSClientConfig: n.tlsConfig(&peer), TLSHandshakeTimeout: 8 * time.Second, IdleConnTimeout: 30 * time.Second, MaxConnsPerHost: 4,
		DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) { return n.Tunnel.Dial(ctx, "tcp", dst) }}
	return &http.Client{Transport: tr, Timeout: 75 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
}
