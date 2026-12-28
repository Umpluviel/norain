package app

import (
	"net/netip"
	"norain.local/norain/internal/network"
)

// Unverified ICE candidates use interface-bound sockets. Only confirmed
// addresses are allowed to create OS-wide host routes.
func (a *Runtime) syncBypass(rows []network.Status) {
	var ips []netip.Addr
	for _, row := range rows {
		ips = append(ips, row.ControlAddress)
		ips = append(ips, row.Underlay...)
		for _, addr := range row.STUN {
			if ap, err := netip.ParseAddrPort(addr); err == nil {
				ips = append(ips, ap.Addr())
			}
		}
	}
	a.bypassError = ""
	if err := a.routes.SyncBypass(a.engine, ips); err != nil {
		a.bypassError = err.Error()
	}
}
