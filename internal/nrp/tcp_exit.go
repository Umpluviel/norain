package nrp

import (
	"context"
	"io"
	"net"
	"slices"
	"sync/atomic"
	"time"
)

type exitConn interface {
	net.Conn
	CloseWrite() error
}

func (s *Service) handleTCPConnect(c exitConn, peer, role string, req Object, transport string) {
	op, _ := req["operation_id"].(string)
	reply := Object{"device": s.node.Device, "version": 1, "operation_id": op}
	fail := func(code string) { reply["error"] = code; _ = Send(c, reply) }
	if req["network"] != s.node.Network || req["version"] != float64(1) {
		fail("INCOMPATIBLE")
		return
	}
	target, _ := req["target"].(string)
	if req["action"] != "tcp_connect" || len(op) != 32 || !operationPattern.MatchString(op) || target == "" || len(req) != 5 {
		fail("INVALID_ARGUMENT")
		return
	}
	e := s.tcpExit
	if e == nil || s.healthOnly || !s.node.IsServer() || role != "client" || peer == s.node.Device || s.isolated.Load() || slices.Contains(s.settings.Blocked, peer) {
		fail("POLICY_DENIED")
		return
	}
	client := e.clients[peer]
	if client == nil || !client.allow[target] {
		fail("POLICY_DENIED")
		return
	}
	const action = "tcp_connect"
	grant, snap, err := s.store.CheckGrantWithEpoch(s.node.Network, peer, s.node.Device, action, time.Now())
	if err != nil {
		fail(err.Error())
		return
	}
	select {
	case e.slots <- struct{}{}:
		defer func() { <-e.slots }()
	default:
		fail("BUSY")
		return
	}
	ctx, cleanup, err := s.bindGrantContext(s.serviceContext(), grant, snap, peer, action, nil, true)
	if err != nil {
		fail(err.Error())
		return
	}
	defer cleanup()
	stopStream := context.AfterFunc(ctx, func() { abortExit(c) })
	defer stopStream()
	dialCtx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	addr, err := e.resolve(dialCtx, peer, target, s.node.Device, e.lookup)
	if err != nil {
		fail(err.Error())
		return
	}
	up, err := new(net.Dialer).DialContext(dialCtx, "tcp", addr.String())
	if err != nil {
		fail("TARGET_UNAVAILABLE")
		return
	}
	defer up.Close()
	interrupt := context.AfterFunc(ctx, func() { _ = up.Close() })
	defer interrupt()
	v, err := s.store.VerifyGrant(grant.ID, s.node.Network, peer, s.node.Device, action, snap, time.Now())
	if err != nil || v.Generation != grant.Generation || ctx.Err() != nil || s.isolated.Load() {
		fail("GRANT_REQUIRED")
		return
	}
	reply["state"] = "tcp_connected"
	reply["target"] = target
	reply["transport"] = transport
	counts := &e.tcp
	if transport == "quic" {
		counts = &e.quic
	}
	counts.active.Add(1)
	defer counts.active.Add(-1)
	client.active.Add(1)
	defer client.active.Add(-1)
	if Send(c, reply) != nil {
		return
	}
	if e.forward(c, up, client, counts) {
		if q, ok := c.(*quicExitStream); ok && ctx.Err() == nil {
			q.confirm(ctx, e.idle)
		} else if q, ok := c.(*muxStream); ok && ctx.Err() == nil {
			q.confirmed.Store(true)
		}
	}
}

type tcpWriter struct {
	dst       net.Conn
	count     *atomic.Uint64
	transport *atomic.Uint64
	refresh   func()
}

func (w tcpWriter) Write(p []byte) (int, error) {
	n, err := w.dst.Write(p)
	if n > 0 {
		w.count.Add(uint64(n))
		w.transport.Add(uint64(n))
		w.refresh()
	}
	return n, err
}

func (e *tcpExit) forward(c exitConn, up net.Conn, client *tcpClientPolicy, counts *exitCounters) bool {
	// A single active direction must keep both halves alive.
	refresh := func() {
		deadline := time.Now().Add(e.idle)
		_ = c.SetDeadline(deadline)
		_ = up.SetDeadline(deadline)
	}
	refresh()
	finished := make(chan bool, 1)
	go func() {
		_, err := io.Copy(tcpWriter{up, &client.bytesIn, &counts.bytesIn, refresh}, c)
		if err == nil {
			// The client can close its write half while waiting for the response.
			if tcp, ok := up.(*net.TCPConn); ok && tcp.CloseWrite() == nil {
				finished <- true
				return
			}
		}
		_ = up.Close()
		finished <- false
	}()
	_, err := io.Copy(tcpWriter{c, &client.bytesOut, &counts.bytesOut, refresh}, up)
	sent := err == nil && c.CloseWrite() == nil
	if !sent {
		abortExit(c)
		_ = up.Close()
	}
	return <-finished && sent
}
