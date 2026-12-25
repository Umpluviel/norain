package nrp

import (
	"context"
	"net"
	"slices"
	"time"

	"github.com/quic-go/quic-go"
)

func (s *Service) handlePackets(m *muxSession, st *quic.Stream, peer string, req Object) {
	op, _ := req["operation_id"].(string)
	reply := Object{"operation_id": op, "device": s.node.Device, "version": 1}
	fail := func(code string) { reply["error"] = code; _ = Send(st, reply) }
	action, _ := req["action"].(string)
	target, ok := req["target"].(string)
	if req["network"] != s.node.Network || req["version"] != float64(1) || !operationPattern.MatchString(op) || !ok || len(req) != 5 {
		fail("INVALID_ARGUMENT")
		return
	}
	d := m.conn.ConnectionState().SupportsDatagrams
	if !d.Local || !d.Remote || s.healthOnly || s.isolated.Load() || slices.Contains(s.settings.Blocked, peer) || !s.node.IsServer() || peer == s.node.Device {
		fail("POLICY_DENIED")
		return
	}
	e := s.udpExit
	slots := s.ipSlots
	var client *tcpClientPolicy
	switch action {
	case "udp_connect":
		if e == nil || e.clients[peer] == nil || !e.clients[peer].allow[target] {
			fail("POLICY_DENIED")
			return
		}
		slots = e.slots
		client = e.clients[peer]
	case "ip_tunnel":
		if s.ipHandler == nil || target != "" {
			fail("POLICY_DENIED")
			return
		}
	default:
		fail("INVALID_ARGUMENT")
		return
	}
	grant, snap, err := s.store.CheckGrantWithEpoch(s.node.Network, peer, s.node.Device, action, time.Now())
	if err != nil {
		fail(err.Error())
		return
	}
	select {
	case slots <- struct{}{}:
		defer func() { <-slots }()
	default:
		fail("BUSY")
		return
	}
	ctx, cleanup, err := s.bindGrantContext(m.conn.Context(), grant, snap, peer, action, nil, true)
	if err != nil {
		fail(err.Error())
		return
	}
	defer cleanup()
	var up net.Conn
	if client != nil {
		setup, cancel := context.WithTimeout(ctx, 5*time.Second)
		defer cancel()
		addr, err := e.resolve(setup, peer, target, s.node.Device, e.lookup)
		if err != nil {
			fail(err.Error())
			return
		}
		up, err = new(net.Dialer).DialContext(setup, "udp", addr.String())
		if err != nil {
			fail("TARGET_UNAVAILABLE")
			return
		}
		defer up.Close()
	}
	verified, err := s.store.VerifyGrant(grant.ID, s.node.Network, peer, s.node.Device, action, snap, time.Now())
	if err != nil || verified.Generation != grant.Generation || ctx.Err() != nil || s.isolated.Load() {
		fail("GRANT_REQUIRED")
		return
	}
	p := m.attach(st)
	defer p.Close()
	stop := context.AfterFunc(ctx, func() { _ = p.Close() })
	defer stop()
	reply["state"] = action
	reply["target"] = target
	reply["transport"] = "quic"
	if Send(st, reply) != nil {
		return
	}
	_ = st.SetDeadline(time.Time{})
	go p.watch()
	if client == nil {
		s.ipHandler(p.ctx, peer, p)
		return
	}
	client.active.Add(1)
	defer client.active.Add(-1)
	e.quic.active.Add(1)
	defer e.quic.active.Add(-1)
	e.forwardUDP(p, up, client)
}

// Use a connected UDP socket so replies can only come from the authorized
// endpoint. A receive buffer one byte over the limit detects truncation.
func (e *tcpExit) forwardUDP(p *packetConn, up net.Conn, client *tcpClientPolicy) {
	stop := context.AfterFunc(p.ctx, func() { _ = up.Close() })
	defer stop()
	refresh := func() { deadline := time.Now().Add(e.idle); _ = up.SetDeadline(deadline); _ = p.SetDeadline(deadline) }
	refresh()
	done := make(chan struct{})
	go func() {
		defer close(done)
		defer p.Close()
		buf := make([]byte, MaxUDPPayload)
		for {
			n, err := p.Read(buf)
			if err != nil || p.ctx.Err() != nil {
				return
			}
			sent, err := up.Write(buf[:n])
			if err != nil || sent != n {
				return
			}
			client.bytesIn.Add(uint64(n))
			e.quic.bytesIn.Add(uint64(n))
			refresh()
		}
	}()
	buf := make([]byte, 65536)
	for {
		n, err := up.Read(buf)
		if err != nil {
			break
		}
		if n > MaxUDPPayload {
			continue
		}
		if _, err = p.Write(buf[:n]); err != nil {
			break
		}
		client.bytesOut.Add(uint64(n))
		e.quic.bytesOut.Add(uint64(n))
		refresh()
	}
	_ = p.Close()
	_ = up.Close()
	<-done
}
