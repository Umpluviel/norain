// Package transport evaluates the results of transport and service negotiation.
// It does not dial, authenticate, forward traffic, or provide a QUIC stack.
package transport

import (
	"context"
	"errors"
)

type Mode string

const (
	Auto Mode = "auto"
	TCP  Mode = "tcp"
	UDP  Mode = "udp"
)

type Service string

const (
	Stream   Service = "stream"
	Datagram Service = "datagram"
)

type State string

const (
	Unavailable   State = "unavailable"
	NotNegotiated State = "not_negotiated"
	Active        State = "active"
	Rejected      State = "rejected"
)

var (
	// Return this exact error only for a transport known to be unavailable.
	// An unknown or combined failure must never trigger a second attempt.
	ErrUnavailable   = errors.New("transport unavailable")
	ErrNotNegotiated = errors.New("service not negotiated")
	ErrRejected      = errors.New("identity or service authorization rejected")
	ErrInvalid       = errors.New("invalid transport parameters")
)

// Capabilities are scoped to one authorized service on one connection.
// A zero byte limit means no datagram support. Limits exclude framing.
type Capabilities struct {
	Stream        bool
	DatagramBytes int
}

// Session must be populated by a trusted local adapter. Never decode Verified
// or Authorized from a peer's offer. The adapter owns all connection lifetimes.
type Session struct {
	Verified, Authorized bool
	Local, Peer          Capabilities
	// Confirmed comes from the live transport, after its handshake.
	Confirmed Capabilities
}

type Probe func(context.Context, Mode) (Session, error)

type Decision struct {
	Requested Mode    `json:"requested"`
	Service   Service `json:"service"`
	State     State   `json:"state"`
	Actual    Mode    `json:"actual,omitempty"`
	Fallback  string  `json:"fallback,omitempty"`
	Limit     int     `json:"datagram_bytes,omitempty"`
}

// Select probes only the requested path, except for an explicit availability
// failure in auto stream mode. No fallback follows a failed identity check.
func Select(ctx context.Context, mode Mode, service Service, probe Probe) (Decision, error) {
	if mode == "" {
		mode = Auto
	}
	d := Decision{Requested: mode, Service: service, State: Rejected}
	if (mode != Auto && mode != TCP && mode != UDP) || (service != Stream && service != Datagram) || probe == nil {
		return d, ErrInvalid
	}
	if mode == TCP && service == Datagram {
		d.State = Unavailable
		return d, ErrUnavailable
	}
	path := mode
	if path == Auto {
		path = UDP
	}
	for {
		if err := ctx.Err(); err != nil {
			return d, err
		}
		s, err := probe(ctx, path)
		if ctx.Err() != nil {
			return d, ctx.Err()
		}
		if err == ErrUnavailable {
			if mode == Auto && path == UDP && service == Stream {
				d.Fallback = "udp_unavailable"
				path = TCP
				continue
			}
			d.State = Unavailable
			return d, err
		}
		if err == ErrNotNegotiated {
			d.State = NotNegotiated
			return d, err
		}
		if err != nil {
			return d, err
		}
		if !s.Verified || !s.Authorized {
			return d, ErrRejected
		}
		if service == Stream {
			if !s.Local.Stream || !s.Peer.Stream || !s.Confirmed.Stream {
				d.State = NotNegotiated
				return d, ErrNotNegotiated
			}
		} else {
			n := min(s.Local.DatagramBytes, s.Peer.DatagramBytes, s.Confirmed.DatagramBytes, MaxPayload)
			if n <= 0 {
				d.State = NotNegotiated
				return d, ErrNotNegotiated
			}
			d.Limit = n
		}
		d.State, d.Actual = Active, path
		return d, nil
	}
}
