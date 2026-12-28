package network

import (
	"bytes"
	"context"
	"crypto/tls"
	"errors"
	"net"
	"net/http"
	"net/netip"
	"time"

	"norain.local/norain/internal/identity"
)

const ServicePort = 40663

type MemberHandler func(identity.Member, http.ResponseWriter, *http.Request)

func (n *Node) ServeMembers(handle MemberHandler) (*http.Server, error) {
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
	go func() {
		if err := s.Serve(tls.NewListener(l, n.tlsConfig(nil))); err != nil && !errors.Is(err, http.ErrServerClosed) && n.ctx.Err() == nil {
			n.fail(err)
		}
	}()
	return s, nil
}
func (n *Node) MemberClient(peer identity.Member) *http.Client {
	dst := netip.AddrPortFrom(peer.IP, ServicePort)
	tr := &http.Transport{TLSClientConfig: n.tlsConfig(&peer), TLSHandshakeTimeout: 8 * time.Second, IdleConnTimeout: 30 * time.Second, MaxConnsPerHost: 4,
		DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) { return n.Tunnel.Dial(ctx, "tcp", dst) }}
	return &http.Client{Transport: tr, Timeout: 75 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
}
