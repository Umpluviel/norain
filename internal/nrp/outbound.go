package nrp

import (
	"errors"
	"net"
	"strings"
	"time"
)

var ErrOutboundInterface = errors.New("OUTBOUND_INTERFACE_UNAVAILABLE")

// ValidateOutboundInterface inspects local metadata only. It never changes
// routes, DNS, adapter state or another application's proxy configuration.
func ValidateOutboundInterface(name string) error {
	if name == "" {
		return nil
	}
	if len(name) > 128 || strings.TrimSpace(name) != name || strings.ContainsRune(name, 0) {
		return ErrOutboundInterface
	}
	i, err := net.InterfaceByName(name)
	if err != nil || i.Flags&net.FlagUp == 0 {
		return ErrOutboundInterface
	}
	return nil
}

// BindOutboundInterface must be called before this Node is used concurrently.
// It is invocation-scoped; credentials and persistent settings are unchanged.
func (n *Node) BindOutboundInterface(name string) error {
	if err := ValidateOutboundInterface(name); err != nil {
		return err
	}
	n.outboundInterface = name
	return nil
}

func (n *Node) tcpDialer(host string, timeout time.Duration) (*net.Dialer, error) {
	d := &net.Dialer{Timeout: timeout}
	if n.outboundInterface == "" {
		return d, nil
	}
	ip := net.ParseIP(host)
	if ip == nil {
		return nil, errors.New("BOUND_PEER_REQUIRES_NUMERIC_IP")
	}
	// Loopback control calls must stay local even while remote NRP calls are
	// bound to the selected physical adapter.
	if ip.IsLoopback() {
		return d, nil
	}
	if err := ValidateOutboundInterface(n.outboundInterface); err != nil {
		return nil, err
	}
	i, err := net.InterfaceByName(n.outboundInterface)
	if err != nil {
		return nil, ErrOutboundInterface
	}
	addresses, err := i.Addrs()
	if err != nil {
		return nil, ErrOutboundInterface
	}
	var source net.IP
	for _, a := range addresses {
		candidate, _, e := net.ParseCIDR(a.String())
		if e != nil || candidate.IsLoopback() || candidate.IsUnspecified() || candidate.IsMulticast() || candidate.IsLinkLocalUnicast() || (candidate.To4() != nil) != (ip.To4() != nil) {
			continue
		}
		if source != nil && !source.Equal(candidate) {
			return nil, errors.New("OUTBOUND_INTERFACE_AMBIGUOUS")
		}
		source = candidate
	}
	if source == nil {
		return nil, ErrOutboundInterface
	}
	d.LocalAddr = &net.TCPAddr{IP: source}
	d.Control = outboundControl(*i, ip.To4() == nil)
	return d, nil
}
