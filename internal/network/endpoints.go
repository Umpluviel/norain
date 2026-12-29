package network

import (
	"crypto/ed25519"
	"encoding/json"
	"net/netip"
	"slices"
	"time"

	"norain.local/norain/internal/identity"
)

// A temporary assertion by the listening member, bound to one signed roster.
// It is not an invitation, a route, a signed roster change or a permanent seed.
type endpointHint struct {
	From      netip.Addr
	Address   netip.AddrPort
	Issued    int64
	Signature []byte
}

func (h endpointHint) body(r identity.Roster) []byte {
	h.Signature = nil
	b, _ := json.Marshal(struct {
		Feature         string
		RosterSignature []byte
		Endpoint        endpointHint
	}{endpointFeature, r.Signature, h})
	return b
}

func (h *endpointHint) fresh(now time.Time) bool {
	return h != nil && h.Issued > now.Unix()-30 && h.Issued <= now.Unix()+3
}

func (n *Node) validHintAddress(a netip.AddrPort) bool {
	// Do not turn an unsolicited hint into a dial to local services or a
	// privileged port. Loopback is confined to the explicit lab network.
	return a.IsValid() && a.Port() >= 1024 && a.Addr().Zone() == "" && n.allowed(a.Addr())
}

func (n *Node) selfEndpoint(now time.Time) *endpointHint {
	ap, err := netip.ParseAddrPort(n.opt.Listen)
	if err != nil {
		return nil
	}
	if n.opt.PublicIP != "" {
		ip, err := netip.ParseAddr(n.opt.PublicIP)
		if err != nil {
			return nil
		}
		ap = netip.AddrPortFrom(ip, ap.Port())
	}
	if !n.validHintAddress(ap) || ap.String() == n.me.Address {
		return nil
	}
	if h := n.selfHint; h != nil && h.Address == ap && h.fresh(now) && h.Issued > now.Unix()-10 {
		return h
	}
	h := &endpointHint{From: n.me.IP, Address: ap, Issued: now.Unix()}
	h.Signature = ed25519.Sign(n.keys.Signer(), h.body(n.roster))
	n.selfHint = h
	return h
}

// Relays distribute only the directly authenticated peer's own assertion.
// Never forward a third-party hint or report a disconnected peer as a seed.
func (n *Node) endpointSnapshot(to netip.Addr, now time.Time) json.RawMessage {
	var hints []*endpointHint
	if self := n.endpointFor(to, now); self != nil {
		hints = append(hints, self)
	}
	for peer, l := range n.links {
		if peer != to && l.agreed.endpoints() && l.advertised.fresh(now) && now.Before(n.expiry[peer]) {
			hints = append(hints, l.advertised)
		}
	}
	if len(hints) == 0 {
		return nil
	}
	raw, _ := json.Marshal(hints)
	return raw
}

func (n *Node) acceptHints(l *link, h *hello, now time.Time) {
	if !l.agreed.endpoints() || !now.Before(n.expiry[l.peer]) || len(h.Endpoints) > 64<<10 ||
		now.Before(l.nextAccept) {
		return
	}
	l.nextAccept = now.Add(time.Second)
	var hints []endpointHint
	if json.Unmarshal(h.Endpoints, &hints) != nil || len(hints) > len(n.roster.Members)-1 {
		return
	}
	seen := make(map[netip.Addr]bool)
	for i := range hints {
		v := &hints[i]
		if seen[v.From] || v.From == n.me.IP || !v.fresh(now) || !n.validHintAddress(v.Address) ||
			!now.Before(n.expiry[v.From]) {
			continue
		}
		seen[v.From] = true
		direct := v.From == l.peer
		if direct {
			if v.Address.Addr() != l.remote {
				continue
			}
		} else if n.links[v.From] != nil || !slices.Contains(h.Peers, v.From) {
			continue
		}
		p := n.control[v.From]
		if p == nil || p.hint != nil && (v.Issued < p.hint.Issued || v.Issued == p.hint.Issued && !direct) {
			continue
		}
		m, ok := n.roster.ByIP(v.From)
		if !ok || v.Address.String() == m.Address || !ed25519.Verify(m.Public(), v.body(n.roster), v.Signature) {
			continue
		}
		if direct {
			l.advertised = v
		}
		if !p.hint.fresh(now) || p.hint.Address != v.Address {
			p.newHint = true
			if direct {
				for _, other := range n.links {
					other.nextHints = time.Time{}
				}
			}
		}
		p.hint = v
	}
}

// A bridge cannot choose a dial target. The physical address must also be
// the peer of a working, non-relayed ICE path. TLS still pins the certificate.
func (n *Node) confirmedHint(ip netip.Addr, now time.Time) bool {
	h := n.control[ip].hint
	if !h.fresh(now) || !now.Before(n.expiry[ip]) {
		return false
	}
	s := n.sessions[path{peer: ip}]
	if s == nil || !s.up {
		return false
	}
	pair, err := s.agent.GetSelectedCandidatePair()
	if err != nil || pair == nil {
		return false
	}
	a, err := netip.ParseAddr(pair.Remote.Address())
	return err == nil && a == h.Address.Addr()
}

func (n *Node) controlTarget(m identity.Member, now time.Time, automatic, manual bool) (target string, changed bool) {
	p := n.control[m.IP]
	if !automatic && !manual || p.dialing || !n.confirmedHint(m.IP, now) {
		return p.cachedTarget(m.Address, now), false
	}
	// Keep the roster address as first choice. If it failed, try the fresh
	// endpoint next. Alternate on repeated failures so expiry is not required
	// to recover the registered path.
	if m.Address != "" && (!p.attempted || p.lastTarget == p.hint.Address.String() && p.lastFailed) {
		return m.Address, false
	}
	changed, p.newHint = p.newHint, false
	return p.hint.Address.String(), changed
}

// Return the signed observation only to the authenticated observer. The
// recipient checks the socket and others still require matching direct ICE.
func (n *Node) observePublic(l *link, raw string, now time.Time) {
	listen, err := netip.ParseAddrPort(n.opt.Listen)
	if err != nil || n.opt.PublicIP != "" {
		return
	}
	ip, err := netip.ParseAddr(raw)
	if err != nil || ip.Is4() != listen.Addr().Is4() || ip.IsPrivate() || ip.IsLoopback() {
		return
	}
	a := netip.AddrPortFrom(ip, listen.Port())
	if !n.validHintAddress(a) || a.String() == n.me.Address || a == listen {
		return
	}
	if old := l.observation; old != nil && old.Address == a && old.Issued > now.Unix()-10 {
		return
	}
	h := &endpointHint{From: n.me.IP, Address: a, Issued: now.Unix()}
	h.Signature = ed25519.Sign(n.keys.Signer(), h.body(n.roster))
	l.observation = h
	l.nextHints = time.Time{}
}
func (n *Node) endpointFor(to netip.Addr, now time.Time) *endpointHint {
	if l := n.links[to]; l != nil && l.observation.fresh(now) {
		return l.observation
	}
	return n.selfEndpoint(now)
}
