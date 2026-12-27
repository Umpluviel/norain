package routing

import (
	"net/netip"
	"strings"
)

// Match contains no destination name or resolved address. Rule is the
// one-based line in the original rule array, before sorting or filtering.
type Match struct {
	Application string `json:"application,omitempty"`
	Source      string `json:"source"`
	Rule        int    `json:"rule,omitempty"`
}

// WithPreset is only used on client forwarders. Exit access policies
// always retain their original, fail-closed allowlists.
func (p Policy) WithPreset(mode, exit string) (Policy, error) {
	switch mode {
	case "auto", "split", "global", "direct":
	default:
		return Policy{}, ErrTarget
	}
	if !device.MatchString(exit) {
		return Policy{}, ErrTarget
	}
	p.preset, p.defaultExit = mode, exit
	return p, nil
}

func (p Policy) presetAction(host string, ip netip.Addr) (string, string) {
	if p.preset == "direct" {
		return "direct", "direct"
	}
	if p.preset == "global" {
		return "proxy", "global"
	}
	if p.preset == "auto" {
		if action := SteamAction(host); action != "" {
			if action == "proxy" {
				return action, "steam-community"
			}
			return action, "steam-download"
		}
	}
	if p.domesticNames.match(host, ip) {
		return "direct", "geosite:cn"
	}
	if p.domesticIPs.match(host, ip) {
		return "direct", "geoip:cn"
	}
	if !ip.IsValid() && strings.HasSuffix(host, ".cn") {
		return "direct", "suffix:cn"
	}
	return "proxy", p.preset
}
