package network

import (
	"crypto/rand"
	"crypto/x509"
	"errors"
	"net"
	"net/netip"
	"sync"
	"time"

	"github.com/pion/stun/v4"
	"github.com/pion/turn/v5"

	"norain.local/norain/internal/identity"
)

// Binding queries never allocate relay resources.
func serveSTUN(pc net.PacketConn) {
	buf := make([]byte, 1024)
	window, count := time.Now(), 0
	for {
		n, from, e := pc.ReadFrom(buf)
		if e != nil {
			return
		}
		if time.Since(window) >= time.Second {
			window, count = time.Now(), 0
		}
		if count >= 100 || n < 20 || !stun.IsMessage(buf[:n]) {
			continue
		}
		m := &stun.Message{Raw: buf[:n]}
		if m.Decode() != nil || m.Type != stun.BindingRequest {
			continue
		}
		a, ok := from.(*net.UDPAddr)
		if !ok {
			continue
		}
		reply, e := stun.Build(stun.NewTransactionIDSetter(m.TransactionID), stun.BindingSuccess, &stun.XORMappedAddress{IP: a.IP, Port: a.Port})
		if e == nil {
			count++
			_, _ = pc.WriteTo(reply.Raw, from)
		}
	}
}

// Both ends allocate on this server. Even an enrolled TURN client can only
// send to another active allocation, never to an arbitrary host or local port.
type allocations struct {
	turn.RelayAddressGeneratorStatic
	ports sync.Map
}

type restrictedConn struct {
	net.PacketConn
	pool *allocations
}

func (p *allocations) AllocatePacketConn(cfg turn.AllocateListenerConfig) (net.PacketConn, net.Addr, error) {
	c, addr, e := p.RelayAddressGeneratorStatic.AllocatePacketConn(cfg)
	if e != nil {
		return nil, nil, e
	}
	p.ports.Store(addr.String(), true)
	return &restrictedConn{c, p}, addr, nil
}

func (c *restrictedConn) WriteTo(b []byte, a net.Addr) (int, error) {
	if _, ok := c.pool.ports.Load(a.String()); !ok {
		return 0, errors.New("outside active relay allocations")
	}
	return c.PacketConn.WriteTo(b, a)
}

func (c *restrictedConn) Close() error {
	c.pool.ports.Delete(c.LocalAddr().String())
	return c.PacketConn.Close()
}

type grant struct{ Address, User, Password string }

func (opt Options) startRelay(address string, r identity.Roster, me identity.Member) (*turn.Server, map[netip.Addr]grant, error) {
	if !identity.ValidAddress(address) {
		return nil, nil, errors.New("relay needs a local unicast IP:port")
	}
	ep := netip.MustParseAddrPort(address)
	pc, e := opt.listenUDP(address)
	if e != nil {
		return nil, nil, e
	}
	grants := make(map[netip.Addr]grant)
	keys := make(map[string][]byte)
	expires := make(map[string]time.Time)
	const realm = "norain.invalid"
	for _, m := range r.Members {
		if m.IP != me.IP {
			g := grant{address, rand.Text(), rand.Text()}
			grants[m.IP] = g
			keys[g.User] = turn.GenerateAuthKey(g.User, realm, g.Password)
			cert, _ := x509.ParseCertificate(m.Cert)
			expires[g.User] = cert.NotAfter
		}
	}
	ip := net.IP(ep.Addr().AsSlice())
	pool := &allocations{RelayAddressGeneratorStatic: turn.RelayAddressGeneratorStatic{RelayAddress: ip, Address: ip.String()}}
	var server *turn.Server
	server, e = turn.NewServer(turn.ServerConfig{
		Realm: realm, AllocationLifetime: 2 * time.Minute,
		AuthHandler: func(a *turn.RequestAttributes) (string, []byte, bool) {
			k, ok := keys[a.Username]
			return a.Username, k, ok && a.Realm == realm && time.Now().Before(expires[a.Username])
		},
		PacketConnConfigs: []turn.PacketConnConfig{{PacketConn: pc, RelayAddressGenerator: pool, PermissionHandler: func(_ net.Addr, peer net.IP) bool { return peer.Equal(ip) }}},
	})
	if e != nil {
		pc.Close()
		return nil, nil, e
	}
	return server, grants, nil
}
