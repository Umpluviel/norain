package nrp

import (
	"context"
	"crypto/tls"
	"net"
	"time"

	"github.com/quic-go/quic-go"
)

// Only dedicated IP clients use bound QUIC. Standard application proxy modes
// keep their existing TCP-only interface selection contract.
func (n *Node) dialMuxQUIC(ctx context.Context, address string, cfg *tls.Config, options *quic.Config) (*quic.Conn, error) {
	if n.outboundInterface == "" {
		return dialQUICConn(ctx, address, cfg, options)
	}
	host, _, err := net.SplitHostPort(address)
	if err != nil {
		return nil, err
	}
	d, err := n.tcpDialer(host, 5*time.Second)
	if err != nil {
		return nil, err
	}
	if d.LocalAddr == nil {
		return dialQUICConn(ctx, address, cfg, options)
	}
	source := d.LocalAddr.(*net.TCPAddr)
	network := "udp4"
	if source.IP.To4() == nil {
		network = "udp6"
	}
	lc := net.ListenConfig{Control: d.Control}
	pc, err := lc.ListenPacket(ctx, network, net.JoinHostPort(source.IP.String(), "0"))
	if err != nil {
		return nil, err
	}
	remote, err := net.ResolveUDPAddr(network, address)
	if err != nil {
		pc.Close()
		return nil, err
	}
	transport := &quic.Transport{Conn: pc}
	q, err := transport.Dial(ctx, remote, cfg, options)
	if err != nil {
		transport.Close()
		pc.Close()
		return nil, err
	}
	go func() { <-q.Context().Done(); _ = transport.Close(); _ = pc.Close() }()
	return q, nil
}
