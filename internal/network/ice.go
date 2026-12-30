package network

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/json"
	"errors"
	"net"
	"net/netip"
	"strings"
	"time"

	"github.com/pion/ice/v4"
	"github.com/pion/stun/v4"

	"norain.local/norain/internal/network/physical"
)

type path struct{ peer, relay netip.Addr }

type session struct {
	path            path
	id              string
	agent           *ice.Agent
	conn            *ice.Conn
	up              bool
	since, deadline time.Time
	pending         []ice.Candidate
}

type signal struct {
	From, To, Relay                netip.Addr
	ID, Ufrag, Password, Candidate string
	Time                           int64
	Signature                      []byte
	RosterSignature                []byte `json:",omitempty"`
}

func (s signal) body() []byte { s.Signature = nil; b, _ := json.Marshal(s); return b }

func (n *Node) send(s *session, msg signal) {
	l := n.via(s.path.peer)
	if l == nil {
		return
	}
	msg.From = n.me.IP
	msg.To = s.path.peer
	msg.Relay = s.path.relay
	msg.ID = s.id
	msg.Time = time.Now().Unix()
	if n.roster.Authority != nil {
		msg.RosterSignature = n.roster.Signature
	}
	msg.Signature = ed25519.Sign(n.keys.Signer(), msg.body())
	l.send(message{Signal: &msg})
}

func (n *Node) handleSignal(l *link, msg signal) {
	// A relay may connect peers without a direct control channel. Bind the
	// signed ICE exchange to the same authority branch on both ends.
	if n.roster.Authority != nil && !bytes.Equal(n.roster.Signature, msg.RosterSignature) {
		return
	}
	if p := n.control[msg.From]; p != nil && p.incompatible {
		return
	}
	from, ok := n.roster.ByIP(msg.From)
	if !ok || msg.From == n.me.IP || msg.From == msg.To || len(msg.ID) > 64 || len(msg.Candidate) > 1024 || len(msg.Ufrag) > 256 || len(msg.Password) > 256 {
		return
	}
	if dt := time.Since(time.Unix(msg.Time, 0)); dt > 30*time.Second || dt < -30*time.Second {
		return
	}
	if !ed25519.Verify(from.Public(), msg.body(), msg.Signature) {
		return
	}
	if msg.To != n.me.IP {
		if msg.From == l.peer && n.readyLink(n.links[msg.To]) {
			n.links[msg.To].send(message{Signal: &msg})
		}
		return
	}
	p := path{msg.From, msg.Relay}
	if time.Now().After(n.expiry[p.peer]) {
		return
	}
	s := n.sessions[p]
	if msg.Candidate != "" {
		if s == nil || s.id != msg.ID {
			return
		}
		c, e := ice.UnmarshalCandidate(msg.Candidate)
		if e != nil {
			return
		}
		ip, e := netip.ParseAddr(c.Address())
		if e != nil || !n.allowed(ip) || !c.NetworkType().IsUDP() {
			return
		}
		if p.relay.IsValid() != (c.Type() == ice.CandidateTypeRelay) {
			return
		}
		if s.conn == nil {
			if len(s.pending) < 128 {
				s.pending = append(s.pending, c)
			}
		} else {
			_ = s.agent.AddRemoteCandidate(c)
		}
		return
	}
	if msg.Ufrag == "" || msg.Password == "" {
		return
	}
	if msg.From.Less(n.me.IP) {
		if s != nil {
			if s.id == msg.ID || time.Since(s.since) < time.Second {
				return
			}
			n.drop(p, s)
		}
		if e := n.begin(p, &msg); e != nil {
			n.diagnostics[p.peer] = e.Error()
		}
	} else if s != nil && s.id == msg.ID && s.conn == nil {
		if e := n.connect(s, msg, true); e != nil {
			n.diagnostics[p.peer] = e.Error()
			n.drop(p, s)
		}
	}
}

func (n *Node) allowed(ip netip.Addr) bool {
	if n.opt.Loopback {
		return !ip.Is4In6() && ip.IsLoopback()
	}
	return physical.Underlay(ip)
}

func (n *Node) agent(p path) (*ice.Agent, error) {
	filter := func(ip net.IP) bool { a, _ := netip.AddrFromSlice(ip); return n.allowed(a.Unmap()) }
	nets := []ice.NetworkType{ice.NetworkTypeUDP4, ice.NetworkTypeUDP6}
	if n.opt.Family == "4" {
		nets = nets[:1]
	} else if n.opt.Family == "6" {
		nets = nets[1:]
	}
	opts := []ice.AgentOption{ice.WithNetworkTypes(nets), ice.WithMulticastDNSMode(ice.MulticastDNSModeDisabled), ice.WithDisconnectedTimeout(3 * time.Second), ice.WithFailedTimeout(4 * time.Second), ice.WithKeepaliveInterval(time.Second), ice.WithSTUNGatherTimeout(2 * time.Second), ice.WithRemoteIPFilter(filter)}
	if !n.opt.Loopback {
		real, err := physical.New(n.Tunnel.Name)
		if err != nil {
			return nil, err
		}
		// Pion otherwise allocates TURN sockets on a wildcard address. The
		// filter makes host, STUN and UDP TURN use explicit interface IPs.
		opts = append(opts, ice.WithNet(real), ice.WithInterfaceFilter(func(name string) bool {
			return !strings.EqualFold(name, n.Tunnel.Name) && !physical.IsSharedInterface(name)
		}))
	}
	opts = append(opts, ice.WithIPFilter(filter))
	if n.opt.Loopback {
		opts = append(opts, ice.WithIncludeLoopback())
	}
	if p.relay.IsValid() {
		l := n.links[p.relay]
		if l == nil || l.hello.TURN.Address == "" {
			return nil, errors.New("relay grant unavailable")
		}
		g := l.hello.TURN
		a := netip.MustParseAddrPort(g.Address).Addr()
		if !n.allowed(a) || (n.opt.Family == "4" && a.Is6()) || (n.opt.Family == "6" && a.Is4()) {
			return nil, errors.New("relay outside allowed network")
		}
		u, e := stun.ParseURI("turn:" + g.Address + "?transport=udp")
		if e != nil {
			return nil, e
		}
		u.Username = g.User
		u.Password = g.Password
		transport := ice.NetworkTypeUDP4
		if a.Is6() {
			transport = ice.NetworkTypeUDP6
		}
		opts = append(opts, ice.WithTURNTransportProtocols([]ice.NetworkType{transport}), ice.WithNetworkTypes([]ice.NetworkType{transport}), ice.WithCandidateTypes([]ice.CandidateType{ice.CandidateTypeRelay}), ice.WithUrls([]*stun.URI{u}), ice.WithRelayAcceptanceMinWait(0))
	} else {
		if n.opt.PublicIP != "" {
			local := netip.MustParseAddrPort(n.opt.Listen).Addr()
			opts = append(opts, ice.WithAddressRewriteRules(ice.AddressRewriteRule{
				Local: local.String(), External: []string{n.opt.PublicIP}, AsCandidateType: ice.CandidateTypeHost, Mode: ice.AddressRewriteReplace,
			}))
		}
		if n.opt.mux != nil {
			opts = append(opts, ice.WithUDPMux(n.opt.mux))
		}
		var urls []*stun.URI
		for _, l := range n.links {
			for _, addr := range l.stunAddresses(true) {
				if u, e := stun.ParseURI("stun:" + addr); e == nil && n.allowed(netip.MustParseAddrPort(addr).Addr()) {
					urls = append(urls, u)
				}
			}
		}
		types := []ice.CandidateType{ice.CandidateTypeHost}
		if len(urls) > 0 {
			types = append(types, ice.CandidateTypeServerReflexive)
		}
		opts = append(opts, ice.WithUrls(urls), ice.WithCandidateTypes(types), ice.WithContinualGatheringPolicy(ice.GatherContinually), ice.WithRenomination(ice.DefaultNominationValueGenerator()), ice.WithAutomaticRenomination(3*time.Second))
	}
	return ice.NewAgentWithOptions(opts...)
}

func (n *Node) begin(p path, offer *signal) (err error) {
	a, e := n.agent(p)
	if e != nil {
		return e
	}
	now := time.Now()
	s := &session{path: p, id: rand.Text(), agent: a, since: now, deadline: now.Add(10 * time.Second)}
	if offer != nil {
		s.id = offer.ID
	}
	n.sessions[p] = s
	defer func() {
		if err != nil {
			n.drop(p, s)
		}
	}()
	if e = a.OnCandidate(func(c ice.Candidate) {
		if c == nil {
			return
		}
		v := c.Marshal()
		n.post(func() {
			if n.sessions[p] == s {
				n.send(s, signal{Candidate: v})
			}
		})
	}); e != nil {
		return e
	}
	if e = a.OnConnectionStateChange(func(state ice.ConnectionState) {
		n.post(func() {
			if n.sessions[p] != s {
				return
			}
			switch state {
			case ice.ConnectionStateConnected, ice.ConnectionStateCompleted:
				if !s.up {
					s.since = time.Now()
				}
				s.up = true
				delete(n.diagnostics, p.peer)
			case ice.ConnectionStateDisconnected:
				s.up = false
				s.deadline = time.Now().Add(4 * time.Second)
				n.diagnostics[p.peer] = "ICE disconnected"
			case ice.ConnectionStateFailed, ice.ConnectionStateClosed:
				n.diagnostics[p.peer] = "ICE failed"
				n.drop(p, s)
			}
			n.choose(p.peer, time.Now())
		})
	}); e != nil {
		return e
	}
	u, pwd, e := a.GetLocalUserCredentials()
	if e != nil {
		return e
	}
	n.send(s, signal{Ufrag: u, Password: pwd})
	if e = a.GatherCandidates(); e != nil {
		return e
	}
	if offer != nil {
		return n.connect(s, *offer, false)
	}
	return nil
}

func (n *Node) connect(s *session, msg signal, controlling bool) error {
	var e error
	if controlling {
		s.conn, e = s.agent.StartDial(msg.Ufrag, msg.Password)
	} else {
		s.conn, e = s.agent.StartAccept(msg.Ufrag, msg.Password)
	}
	if e != nil {
		return e
	}
	for _, c := range s.pending {
		_ = s.agent.AddRemoteCandidate(c)
	}
	s.pending = nil
	go n.Tunnel.Bind.Receive(s.path.peer, s.conn, s.path.relay.IsValid())
	return nil
}

func (n *Node) drop(p path, s *session) {
	if n.sessions[p] != s {
		return
	}
	delete(n.sessions, p)
	n.retry[p] = time.Now().Add(time.Second)
	if n.selected[p.peer] == p {
		delete(n.selected, p.peer)
		n.Tunnel.Bind.Route(p.peer, nil, false)
	}
	s.agent.Close()
}
