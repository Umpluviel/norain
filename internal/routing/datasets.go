package routing

import (
	"net/netip"
	"strings"
)

// Dataset entries are local, explicitly supplied CIDRs or DNS suffixes.
// Their provenance is determined by the operator, never inferred from a name.
type dataset struct {
	domains, exact map[string]bool
	prefixes       map[netip.Prefix]bool
}

func (d *dataset) match(host string, ip netip.Addr) bool {
	if d == nil {
		return false
	}
	if ip.IsValid() {
		for i := ip.BitLen(); i >= 0; i-- {
			if d.prefixes[netip.PrefixFrom(ip, i).Masked()] {
				return true
			}
		}
		return false
	}
	if d.exact[host] {
		return true
	}
	for host != "" {
		if d.domains[host] {
			return true
		}
		_, host, _ = strings.Cut(host, ".")
	}
	return false
}
func compileDatasets(lines []string) (map[string]*dataset, error) {
	if len(lines) > 1<<19 {
		return nil, ErrTarget
	}
	sets := map[string]*dataset{}
	for _, s := range lines {
		f := strings.Fields(s)
		if len(f) != 2 || strings.ContainsAny(s, "\r\n") {
			return nil, ErrTarget
		}
		kind, id, _ := strings.Cut(f[0], ":")
		if !device.MatchString(id) {
			return nil, ErrTarget
		}
		d := sets[f[0]]
		if d == nil {
			d = &dataset{map[string]bool{}, map[string]bool{}, map[netip.Prefix]bool{}}
			sets[f[0]] = d
		}
		switch kind {
		case "geosite":
			entry, full := strings.CutPrefix(f[1], "full:")
			name, err := domainName(entry)
			if err != nil {
				return nil, err
			}
			if full {
				d.exact[name] = true
			} else {
				d.domains[name] = true
			}
		case "geoip":
			p, err := netip.ParsePrefix(f[1])
			if err != nil || p.Addr().Is4In6() || p != p.Masked() {
				return nil, ErrTarget
			}
			d.prefixes[p] = true
		default:
			return nil, ErrTarget
		}
	}
	return sets, nil
}
func (r rule) matches(host string, ip netip.Addr) bool {
	return r.domain == host || r.prefix.Contains(ip) || r.set.match(host, ip) || (!ip.IsValid() && r.suffix != "" && (host == r.suffix || strings.HasSuffix(host, "."+r.suffix)))
}
