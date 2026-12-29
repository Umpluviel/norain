package proxy

import (
	"log"
	"net/netip"
	"strconv"
	"strings"

	"norain.local/norain/internal/identity"
)

// Only addresses from the verified roster may reach the mesh service.
// The exit listener has its own, narrower grant list.
type meshAccess struct {
	iface         string
	owner         string
	local         netip.Addr
	peers, guests []string
	port          uint16
}

func accessFor(iface string, local netip.Addr, roster identity.Roster, c Config) meshAccess {
	m := meshAccess{iface: iface, local: local, port: c.Port}
	if me, ok := roster.ByIP(local); ok {
		m.owner = me.ID()
	}
	for _, member := range roster.Members {
		if member.IP == local || !identity.Subnet.Contains(member.IP) {
			continue
		}
		m.peers = append(m.peers, member.IP.String())
		if _, ok := c.Members[member.ID()]; ok && c.Port != 0 {
			m.guests = append(m.guests, member.IP.String())
		}
	}
	return m
}

func (m meshAccess) portText() string { return strconv.Itoa(int(m.port)) }
func (p *Provider) syncFirewall(closing bool) {
	if p.t.Net != nil || p.t.Name == "" {
		return
	}
	access := accessFor(p.t.Name, p.me.IP, p.roster, p.cfg)
	if closing {
		access.peers = nil
		access.guests = nil
	}
	err := p.firewall.update(access)
	p.firewallError = ""
	if err != nil {
		p.firewallError = strings.SplitN(err.Error(), "\n", 2)[0]
		log.Printf("Norain mesh firewall: %v", err)
	}
}
func (p *Provider) FirewallError() string {
	p.mu.RLock()
	defer p.mu.RUnlock()
	return p.firewallError
}
