package nrp

import (
	"errors"
	"net"
	"strconv"
	"strings"
)

func ParsePortRange(s string) (int, int, error) {
	lo, hi, ok := strings.Cut(s, ":")
	min, e1 := strconv.Atoi(lo)
	max, e2 := strconv.Atoi(hi)
	if !ok || e1 != nil || e2 != nil || min < 1024 || max > 65535 || max < min || strconv.Itoa(min) != lo || strconv.Itoa(max) != hi {
		return 0, 0, errors.New("INVALID_PORT_RANGE")
	}
	return min, max, nil
}

func listenWithinRange(network, address, portRange string) (net.Listener, error) {
	if portRange == "" {
		return net.Listen(network, address)
	}
	min, max, err := ParsePortRange(portRange)
	if err != nil {
		return nil, err
	}
	_, port, err := net.SplitHostPort(address)
	if err != nil || port != "0" {
		return nil, errors.New("INVALID_PORT_RANGE")
	}
	// Keep the actual kernel-allocated listener, avoiding a reserve/close/
	// rebind race. No firewall or ephemeral-port system setting is changed.
	for range 1024 {
		l, e := net.Listen(network, address)
		if e != nil {
			return nil, e
		}
		p := l.Addr().(*net.TCPAddr).Port
		if p >= min && p <= max {
			return l, nil
		}
		l.Close()
	}
	return nil, errors.New("PORT_RANGE_UNAVAILABLE")
}
