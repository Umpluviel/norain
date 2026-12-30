package network

import (
	"crypto/tls"
	"errors"
	"maps"
	"math/rand/v2"
	"net"
	"net/netip"
	"strings"
	"time"

	"golang.org/x/net/websocket"
)

// One plan per member and signed roster. Only the event loop changes plans.
// Control failures must not tear down a working ICE session or change its route.
type controlPlan struct {
	attempted, dialing, blocked bool
	connectedAt, next           time.Time
	failures                    int
	flapping                    bool
	reason                      string
	cache                       []cachedAddress
	hint                        *endpointHint
	lastTarget                  string
	newHint, incompatible       bool
	lastFailed                  bool
	enrollmentRetries           int
	hadConnection               bool
}

func (p *controlPlan) start(now time.Time, automatic, manual, wake bool) bool {
	if !automatic {
		p.next = time.Time{}
	}
	if p.dialing || !p.connectedAt.IsZero() {
		return false
	}
	// A manual request permits a fresh authenticated attempt. Neither a
	// changed interface nor an automatic retry may bypass an identity failure.
	if p.attempted && !manual && (!automatic || p.blocked || !wake && now.Before(p.next)) {
		return false
	}
	p.attempted, p.dialing, p.blocked = true, true, false
	p.next = time.Time{}
	return true
}

func (p *controlPlan) connected(now time.Time) {
	p.hadConnection = true
	p.incompatible = false
	p.lastFailed = false
	p.attempted, p.blocked = true, false
	p.connectedAt, p.next = now, time.Time{}
	p.reason = ""
}

func (p *controlPlan) disconnected(now time.Time, backoff bool) {
	if now.Sub(p.connectedAt) >= 10*time.Second {
		p.failures, p.flapping = 0, false
	}
	p.connectedAt = time.Time{}
	p.reason = "控制通道已断开"
	if p.flapping && backoff {
		p.delay(now)
	} else {
		p.next = now
	}
	p.flapping = true
}

var errUnexpectedPeer = errors.New("unexpected peer certificate")
var errPendingEnrollment = errors.New("listener has not accepted enrollment")

func remoteEnrollmentDenial(err error) bool {
	var dial *websocket.DialError
	if errors.As(err, &dial) {
		err = dial.Err
	}
	var remote *net.OpError
	if !errors.As(err, &remote) || remote.Op != "remote error" {
		return false
	}
	switch remote.Err.Error() {
	case "tls: bad certificate", "tls: unknown certificate authority", "tls: certificate unknown", "tls: certificate required":
		return true
	}
	return false
}

func controlAuthFailure(err error) bool {
	// websocket.DialError in x/net does not implement Unwrap.
	var dial *websocket.DialError
	if errors.As(err, &dial) {
		err = dial.Err
	}
	var cert *tls.CertificateVerificationError
	if errors.As(err, &cert) || errors.Is(err, errUnexpectedPeer) {
		return true
	}
	// For TLS over TCP remote alerts use a private crypto/tls error type.
	// Only classify certificate or access denials, not transport failures.
	var remote *net.OpError
	if errors.As(err, &remote) && remote.Op == "remote error" {
		s := remote.Err.Error()
		return strings.Contains(s, "certificate") || s == "tls: access denied"
	}
	return false
}

func (p *controlPlan) failed(now time.Time, err error, backoff bool) {
	p.lastFailed = true
	if errors.Is(err, errPendingEnrollment) && !p.hadConnection && p.enrollmentRetries < 5 {
		// Five additional attempts per signed revision, subject to the
		// existing automatic/manual preference. Never relax mutual TLS.
		p.next = now.Add(time.Second << p.enrollmentRetries)
		p.enrollmentRetries++
		p.reason = "入口暂未接受本机身份，等待签名成员表同步"
		return
	}
	if errors.Is(err, errPendingEnrollment) || controlAuthFailure(err) {
		p.blocked = true
		p.next = time.Time{}
		p.reason = "身份验证失败，已暂停自动重试，请核对成员资格和设备证书"
		return
	}
	p.reason = "控制连接失败：" + err.Error()
	if backoff {
		p.delay(now)
	} else {
		p.next = now.Add(time.Second)
	}
}

func (p *controlPlan) delay(now time.Time) {
	// 1, 2, 4, 8, 16 seconds, then jitter below the 30 second ceiling.
	delay := time.Second << p.failures
	if delay > 30*time.Second {
		delay = 30*time.Second - rand.N(3*time.Second)
	} else {
		p.failures++
	}
	p.next = now.Add(delay)
}

func (n *Node) scheduleControl(p *controlPlan) {
	if !n.autoControl {
		p.next = time.Time{}
		return
	}
	if !p.next.IsZero() && (n.nextControl.IsZero() || p.next.Before(n.nextControl)) {
		n.nextControl = p.next
	}
}

// A DHCP renewal or a Wi-Fi switch can change the local addresses without
// SetPhysical being called. Only sample during a pending automatic retry.
// Keep adapter enumeration outside the event loop, at most one scan at a time.
func (n *Node) checkLocalAddresses() {
	if n.opt.Loopback || n.opt.ControlRetry == nil || !n.autoControl || n.nextControl.IsZero() || n.checkingIPs {
		return
	}
	n.checkingIPs = true
	go func() {
		addrs, err := net.InterfaceAddrs()
		n.post(func() {
			n.checkingIPs = false
			if err == nil {
				n.observeAddresses(addrs)
			}
		})
	}()
}

func (n *Node) observeAddresses(addrs []net.Addr) {
	current := make(map[netip.Addr]bool)
	for _, addr := range addrs {
		if ip, ok := addr.(*net.IPNet); ok {
			if a, ok := netip.AddrFromSlice(ip.IP); ok && n.allowed(a.Unmap()) {
				current[a.Unmap()] = true
			}
		}
	}
	if n.lastIPs != nil && !maps.Equal(n.lastIPs, current) {
		n.routeChanged.Store(true)
	}
	n.lastIPs = current
}

func (p *controlPlan) describe(row *Status, automatic, addressed, expired bool) {
	row.ControlError = p.reason
	switch {
	case expired:
		row.ControlState, row.ControlError = "expired", "成员证书已过期"
	case row.Control:
		row.ControlState = "connected"
	case p.dialing:
		row.ControlState = "dialing"
	case p.blocked:
		row.ControlState = "blocked"
	case !addressed:
		row.ControlState = "waiting"
	case !automatic && (p.attempted || p.hint != nil):
		row.ControlState = "manual"
	case !p.attempted:
		row.ControlState = "pending"
	default:
		row.ControlState, row.NextControlRetry = "backoff", p.next
	}
}
