package proxy

import (
	"errors"
	"net/netip"
	"os/exec"
	"strconv"

	"norain.local/norain/internal/network/tunnel"
)

type meshFirewall struct{ undo []func() error }

// Insert only on the virtual interface, addressed to this node, with a
// single verified source. Never open an ephemeral port range on Linux.
func meshRule(iface, local, source, proto, port string) (func() error, error) {
	args := []string{"-i", iface, "-s", source, "-d", local, "-p", proto, "--dport", port, "-m", "comment", "--comment", "norain3:" + iface, "-j", "ACCEPT"}
	do := func(op string) error {
		_, err := command(append([]string{"iptables", "-w", "3", op, "INPUT"}, args...)...)
		return err
	}
	if do("-C") != nil {
		if err := do("-I"); err != nil {
			return nil, err
		}
	}
	return func() error { return do("-D") }, nil
}

func (f *meshFirewall) update(m meshAccess) error {
	var errs []error
	var keep []func() error
	for _, remove := range f.undo {
		if err := remove(); err != nil {
			errs = append(errs, err)
			keep = append(keep, remove)
		}
	}
	f.undo = keep
	if _, err := exec.LookPath("iptables"); err != nil {
		return errors.Join(errs...)
	}
	add := func(sources []string, port string) {
		for _, src := range sources {
			remove, err := meshRule(m.iface, m.local.String(), src, "tcp", port)
			if err != nil {
				errs = append(errs, err)
				continue
			}
			f.undo = append(f.undo, remove)
		}
	}
	add(m.peers, "40663")
	add(m.guests, m.portText())
	return errors.Join(errs...)
}

func allowRelay(t *tunnel.Tunnel, ip netip.Addr, port uint16) (func(), error) {
	if _, err := exec.LookPath("iptables"); t.Net != nil || err != nil {
		return func() {}, nil
	}
	remove, err := meshRule(t.Name, t.IP.String(), ip.String(), "udp", strconv.Itoa(int(port)))
	if err != nil {
		return nil, err
	}
	return func() { _ = remove() }, nil
}
