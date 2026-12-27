package proto

import (
	"context"
	"errors"
	"io"
	"net"
	"net/netip"
	"sync"
	"sync/atomic"
	"time"

	"norain.local/norain/internal/routing"
)

// UDPStats counts application payloads, excluding SOCKS headers and NRP frames.
// Association sockets are distinct from the authorized per-target flows.
type UDPStats struct {
	Enabled         bool   `json:"enabled"`
	Transport       string `json:"transport,omitempty"`
	MaxPayload      int64  `json:"max_payload"`
	Associations    int64  `json:"associations"`
	Active          int64  `json:"active"`
	Connected       uint64 `json:"connected"`
	Denied          uint64 `json:"denied"`
	Errors          uint64 `json:"errors"`
	Reconnects      uint64 `json:"reconnects"`
	Dropped         uint64 `json:"dropped"`
	BytesSent       uint64 `json:"bytes_sent"`
	BytesReceived   uint64 `json:"bytes_received"`
	PacketsSent     uint64 `json:"packets_sent"`
	PacketsReceived uint64 `json:"packets_received"`
	LastError       string `json:"last_error"`
}

type forwardUDPStats struct {
	enabled                                        atomic.Bool
	associations, active, maxPayload               atomic.Int64
	connected, denied, errors, reconnects, dropped atomic.Uint64
	sent, received, tx, rx                         atomic.Uint64
	lastError                                      atomic.Pointer[string]
}

func (s *forwardUDPStats) snapshot() UDPStats {
	st := UDPStats{Enabled: s.enabled.Load(), MaxPayload: s.maxPayload.Load(), Associations: s.associations.Load(),
		Active: s.active.Load(), Connected: s.connected.Load(), Denied: s.denied.Load(), Errors: s.errors.Load(),
		Reconnects: s.reconnects.Load(), Dropped: s.dropped.Load(), BytesSent: s.tx.Load(), BytesReceived: s.rx.Load(),
		PacketsSent: s.sent.Load(), PacketsReceived: s.received.Load()}
	if st.Connected > 0 {
		st.Transport = "quic"
	}
	if e := s.lastError.Load(); e != nil {
		st.LastError = *e
	}
	return st
}

func (s *forwardUDPStats) fail(code string) {
	if code == "POLICY_DENIED" {
		s.denied.Add(1)
	} else {
		s.errors.Add(1)
	}
	s.lastError.Store(&code)
}

type udpFlow struct {
	mu      sync.Mutex
	packets chan []byte
	done    chan struct{}
}

// A successful ASSOCIATE reserves only a loopback socket. Each destination
// still requires its own checked exit request. A rejected packet is discarded,
// never forwarded through a local DNS resolver or a direct socket.
func serveForwardUDP(parent context.Context, ctrl net.Conn, host string, port int, opt ForwardOptions, allowed map[string]bool, st *forwardUDPStats) {
	peer := ctrl.RemoteAddr().(*net.TCPAddr).AddrPort().Addr().Unmap()
	requested, err := netip.ParseAddr(host)
	if err != nil || requested.Zone() != "" || !requested.IsUnspecified() && requested.Unmap() != peer {
		st.fail("POLICY_DENIED")
		_ = writeSOCKS5Reply(ctrl, 2, nil, 0)
		return
	}
	ctx, cancel := context.WithCancel(parent)
	defer cancel()
	setup, stop := context.WithTimeout(ctx, 8*time.Second)
	limit, err := opt.UDPMaxPayload(setup)
	stop()
	if err != nil || limit < 1 || limit > 65507 {
		code := "DATAGRAM_UNAVAILABLE"
		if err != nil {
			code = forwardError(err)
		}
		st.fail(code)
		rep := byte(7)
		if code == "POLICY_DENIED" {
			rep = 2
		}
		_ = writeSOCKS5Reply(ctrl, rep, nil, 0)
		return
	}
	st.maxPayload.Store(int64(limit))
	local := ctrl.LocalAddr().(*net.TCPAddr)
	relay, err := net.ListenUDP("udp", &net.UDPAddr{IP: local.IP})
	if err != nil {
		st.fail("LOCAL_CONFLICT")
		_ = writeSOCKS5Reply(ctrl, 1, nil, 0)
		return
	}
	defer relay.Close()
	addr := relay.LocalAddr().(*net.UDPAddr)
	reply, err := buildSOCKS5UDP(addr.String(), nil)
	if err != nil {
		return
	}
	reply[0] = 5 // VER, REP=0, RSV=0, ATYP and the bound UDP endpoint.
	if _, err = ctrl.Write(reply); err != nil {
		return
	}
	_ = ctrl.SetDeadline(time.Time{})
	st.associations.Add(1)
	defer st.associations.Add(-1)
	var wg sync.WaitGroup
	closeRelay := context.AfterFunc(ctx, func() { _ = relay.Close(); _ = ctrl.Close() })
	defer func() { cancel(); _ = ctrl.Close(); closeRelay(); wg.Wait() }()
	wg.Go(func() {
		defer cancel()
		var b [1]byte
		_, _ = ctrl.Read(b[:])
	})
	idle := opt.UDPIdle
	if idle <= 0 {
		idle = time.Minute
	}
	var client netip.AddrPort
	flows := map[string]*udpFlow{}
	seen := map[string]bool{}
	// Full datagrams are read before checking the negotiated application limit.
	// Reading only limit bytes would silently forward a truncated prefix.
	buf := make([]byte, 65535)
	for {
		n, src, e := relay.ReadFromUDPAddrPort(buf)
		if e != nil {
			return
		}
		if src.Addr().Unmap() != peer || port != 0 && int(src.Port()) != port || client.IsValid() && client != src {
			st.denied.Add(1)
			st.dropped.Add(1)
			continue
		}
		target, payload, e := parseSOCKS5UDP(buf[:n])
		if e != nil {
			st.dropped.Add(1)
			continue
		}
		target, e = routing.Normalize(target)
		if e != nil || !forwardPermitted(allowed, target) {
			st.fail("POLICY_DENIED")
			st.dropped.Add(1)
			continue
		}
		if opt.Routes != nil {
			d, e := opt.Routes.Decide(target)
			if e != nil || d.Action != "proxy" || d.Exit != opt.RemoteEndpoint {
				st.fail("POLICY_DENIED")
				st.dropped.Add(1)
				continue
			}
		}
		if len(payload) > limit {
			st.fail("DATAGRAM_TOO_LARGE")
			st.dropped.Add(1)
			continue
		}
		client = src
		for key, f := range flows {
			select {
			case <-f.done:
				delete(flows, key)
			default:
			}
		}
		f := flows[target]
		if f == nil {
			if len(flows) >= 8 {
				st.fail("BUSY")
				st.dropped.Add(1)
				continue
			}
			f = &udpFlow{packets: make(chan []byte, 16), done: make(chan struct{})}
			flows[target] = f
			again := seen[target]
			seen[target] = true
			f.packets <- append([]byte(nil), payload...)
			wg.Go(func() {
				defer func() {
					// Finish and account any unsent packets under the same lock as
					// enqueue, including packets received while the dial was pending.
					f.mu.Lock()
					defer f.mu.Unlock()
					close(f.done)
					st.dropped.Add(uint64(len(f.packets)))
				}()
				f.run(ctx, relay, src, target, opt.DialUDP, limit, idle, again, st)
			})
			continue
		}
		f.mu.Lock()
		select {
		case <-f.done:
			st.dropped.Add(1)
		default:
			select {
			case f.packets <- append([]byte(nil), payload...):
			default:
				st.dropped.Add(1)
			}
		}
		f.mu.Unlock()
	}
}

func (f *udpFlow) run(parent context.Context, relay *net.UDPConn, src netip.AddrPort, target string, dial func(context.Context, string) (net.Conn, error), limit int, idle time.Duration, again bool, st *forwardUDPStats) {
	setup, stop := context.WithTimeout(parent, 8*time.Second)
	up, err := dial(setup, target)
	stop()
	if err != nil {
		if parent.Err() == nil {
			st.fail(forwardError(err))
		}
		return
	}
	ctx, cancel := context.WithCancel(parent)
	defer cancel()
	closeUp := sync.OnceFunc(func() { _ = up.Close() })
	st.connected.Add(1)
	if again {
		st.reconnects.Add(1)
	}
	st.active.Add(1)
	defer st.active.Add(-1)
	done := make(chan error, 1)
	activity := make(chan struct{}, 1)
	// The reader owns packet boundaries. Never stream-copy a datagram socket.
	go func() {
		buf := make([]byte, limit+1)
		for {
			n, err := up.Read(buf)
			if err != nil {
				done <- err
				return
			}
			if ctx.Err() != nil {
				done <- ctx.Err()
				return
			}
			if n > limit {
				st.dropped.Add(1)
				continue
			}
			packet, e := buildSOCKS5UDP(target, buf[:n])
			if e != nil {
				done <- e
				return
			}
			if _, e = relay.WriteToUDPAddrPort(packet, src); e != nil {
				done <- e
				return
			}
			st.rx.Add(uint64(n))
			st.received.Add(1)
			select {
			case activity <- struct{}{}:
			default:
			}
		}
	}()
	timer := time.NewTimer(idle)
	defer timer.Stop()
	finished := false
	defer func() {
		cancel()
		closeUp()
		if !finished {
			<-done
		}
	}()
	interrupt := context.AfterFunc(ctx, closeUp)
	defer interrupt()
	for {
		select {
		case <-ctx.Done():
			return
		case <-timer.C:
			return
		case <-activity:
			timer.Reset(idle)
		case e := <-done:
			finished = true
			if ctx.Err() == nil && !errors.Is(e, io.EOF) && !errors.Is(e, net.ErrClosed) {
				st.fail(forwardError(e))
			}
			return
		case packet := <-f.packets:
			if ctx.Err() != nil {
				return
			}
			_ = up.SetWriteDeadline(time.Now().Add(min(idle, 5*time.Second)))
			n, e := up.Write(packet)
			if e != nil || n != len(packet) {
				if ctx.Err() == nil {
					if e == nil {
						e = io.ErrShortWrite
					}
					st.fail(forwardError(e))
					st.dropped.Add(1)
				}
				return
			}
			st.tx.Add(uint64(n))
			st.sent.Add(1)
			timer.Reset(idle)
		}
	}
}
