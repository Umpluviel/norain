package network

import (
	"crypto/ed25519"
	"encoding/json"
	"net/netip"
	"norain.local/norain/internal/identity"
	"os"
	"path/filepath"
	"time"
)

// Only persist actual outbound control connections after TLS and negotiation.
// A relayed hint, ICE candidate or incoming source port is never a durable seed.
type cachedAddress struct {
	Owner, Device, Peer string
	Joined, LocalJoined uint64
	Target              string
	At                  int64
	Signature           []byte
}

func (c cachedAddress) body() []byte {
	c.Signature = nil
	b, _ := json.Marshal(c)
	return append([]byte("norain/control-cache/1:"), b...)
}
func (c cachedAddress) fresh(now time.Time) bool {
	return c.At > now.Add(-24*time.Hour).Unix() && c.At <= now.Unix()+3
}
func (n *Node) cachePath() string { return filepath.Join(n.opt.CacheDir, "control-cache.json") }
func (n *Node) loadCache() {
	if n.opt.CacheDir == "" {
		return
	}
	info, err := os.Lstat(n.cachePath())
	if err != nil || !info.Mode().IsRegular() || info.Size() > 1<<20 {
		return
	}
	data, err := identity.Read[[]cachedAddress](n.cachePath())
	if err != nil || len(data) > 3*254 {
		return
	}
	now := time.Now()
	for _, c := range data {
		m, found := n.roster.Find(c.Peer)
		if !found || m.IP == n.me.IP || m.Joined != c.Joined || c.LocalJoined != n.me.Joined || c.Owner != n.roster.Owner() || c.Device != n.me.ID() || !c.fresh(now) {
			continue
		}
		ep, e := netip.ParseAddrPort(c.Target)
		if e != nil || !n.validHintAddress(ep) || !ed25519.Verify(n.me.Public(), c.body(), c.Signature) {
			continue
		}
		p := n.control[m.IP]
		if len(p.cache) < 3 {
			p.cache = append(p.cache, c)
		}
	}
	n.cacheDirty = true
}
func (n *Node) remember(l *link, now time.Time) {
	if n.opt.CacheDir == "" || l.cacheSaved || l.ws == nil || !l.ws.IsClientConn() {
		return
	}
	p := n.control[l.peer]
	ep, e := netip.ParseAddrPort(p.lastTarget)
	if e != nil || ep.Addr() != l.remote || !n.validHintAddress(ep) {
		return
	}
	m, ok := n.roster.ByIP(l.peer)
	if !ok {
		return
	}
	c := cachedAddress{Owner: n.roster.Owner(), Device: n.me.ID(), Peer: m.ID(), Joined: m.Joined, LocalJoined: n.me.Joined, Target: ep.String(), At: now.Unix()}
	c.Signature = ed25519.Sign(n.keys.Signer(), c.body())
	next := []cachedAddress{c}
	for _, prev := range p.cache {
		if prev.Target != c.Target && prev.fresh(now) && len(next) < 3 {
			next = append(next, prev)
		}
	}
	p.cache = next
	l.cacheSaved = true
	n.cacheDirty = true
}
func (n *Node) flushCache() {
	if !n.cacheDirty {
		return
	}
	var all []cachedAddress
	for _, p := range n.control {
		all = append(all, p.cache...)
	}
	if err := identity.Write(n.cachePath(), all); err == nil {
		n.cacheDirty = false
	}
}
func (p *controlPlan) cachedTarget(registered string, now time.Time) string {
	// Rotate verified addresses and retain a turn for the signed address.
	var addresses []string
	for _, c := range p.cache {
		if c.fresh(now) && c.Target != registered {
			addresses = append(addresses, c.Target)
		}
	}
	if registered != "" {
		addresses = append(addresses, registered)
	}
	if len(addresses) == 0 {
		return ""
	}
	for i, addr := range addresses {
		if addr == p.lastTarget && p.lastFailed {
			return addresses[(i+1)%len(addresses)]
		}
	}
	return addresses[0]
}
