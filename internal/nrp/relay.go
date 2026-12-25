package nrp

import (
	"context"
	"crypto/tls"
	"errors"
	"io"
	"net"
	"slices"
	"strconv"
	"sync"
	"time"
)

// DialViaRelay opens an opaque stream through relayAddr (S1/S2) to targetDevice,
// and establishes a full end-to-end TLS 1.3 mTLS session directly with targetDevice.
// The relay server only sees inner TLS 1.3 ciphertext and never holds business plaintext keys.
func DialViaRelay(n *Node, relayAddr Address, targetDevice string) (*tls.Conn, error) {
	if !ValidDeviceID(targetDevice) || targetDevice == n.Device {
		return nil, errors.New("INVALID_ARGUMENT")
	}
	outer, err := n.DialHost(relayAddr.Device, relayAddr.Host, relayAddr.Port)
	if err != nil {
		var certErr *tls.CertificateVerificationError
		if errors.As(err, &certErr) {
			return nil, errors.New("IDENTITY_MISMATCH")
		}
		return nil, errors.New("TARGET_UNAVAILABLE")
	}
	opID := ID()
	req := Object{
		"network":      n.Network,
		"version":      1,
		"operation_id": opID,
		"action":       "relay",
		"target":       targetDevice,
	}
	if err := Send(outer, req); err != nil {
		outer.Close()
		return nil, errors.New("CHANNEL_FAILED")
	}
	reply, err := Receive(outer)
	if err != nil {
		outer.Close()
		return nil, errors.New("CHANNEL_FAILED")
	}
	if code, ok := reply["error"].(string); ok {
		outer.Close()
		return nil, errors.New(code)
	}
	if reply["state"] != "relayed" || reply["operation_id"] != opID {
		outer.Close()
		return nil, errors.New("INCOMPATIBLE")
	}
	// Clear short control deadline and establish end-to-end TLS 1.3 directly with targetDevice.
	_ = outer.SetDeadline(time.Now().Add(15 * time.Second))
	cfg := n.Config.Clone()
	cfg.ServerName = targetDevice
	inner := tls.Client(outer, cfg)
	if err := inner.Handshake(); err != nil {
		outer.Close()
		var certErr *tls.CertificateVerificationError
		if errors.As(err, &certErr) {
			return nil, errors.New("IDENTITY_MISMATCH")
		}
		return nil, errors.New("CHANNEL_FAILED")
	}
	return inner, nil
}

// CallViaRelay sends a single NRP request over an end-to-end encrypted relay tunnel.
func CallViaRelay(n *Node, relayAddr Address, targetDevice string, request Object) (Object, error) {
	inner, err := DialViaRelay(n, relayAddr, targetDevice)
	if err != nil {
		return nil, err
	}
	defer inner.Close()
	msg := Object{"network": n.Network, "version": 1, "operation_id": ID()}
	for k, v := range request {
		if _, reserved := msg[k]; !reserved {
			msg[k] = v
		}
	}
	if err := Send(inner, msg); err != nil {
		return nil, errors.New("CHANNEL_FAILED")
	}
	reply, err := Receive(inner)
	if err != nil {
		return nil, errors.New("CHANNEL_FAILED")
	}
	if reply["operation_id"] != msg["operation_id"] || reply["device"] != targetDevice || reply["version"] != float64(1) {
		return nil, errors.New("INCOMPATIBLE")
	}
	if code, ok := reply["error"].(string); ok {
		return nil, errors.New(code)
	}
	return reply, nil
}

// spliceRelay connects S to target's raw TCP port and blindly copies ciphertext bytes.
// Optional observer callback lets tests verify that S never sees business plaintext.
func (s *Service) handleRelay(conn *tls.Conn, peer string, req Object) {
	opID, _ := req["operation_id"].(string)
	sendErr := func(code string) {
		reply := Object{"error": code, "device": s.node.Device, "version": 1}
		if len(opID) == 32 {
			reply["operation_id"] = opID
		}
		_ = Send(conn, reply)
	}
	if !s.node.IsServer() || s.healthOnly || s.disableRelay || s.isolated.Load() {
		sendErr("POLICY_DENIED")
		return
	}
	if req["network"] != s.node.Network || req["version"] != float64(1) {
		sendErr("INCOMPATIBLE")
		return
	}
	target, _ := req["target"].(string)
	if !ValidDeviceID(target) || target == peer || slices.Contains(s.settings.Blocked, target) || slices.Contains(s.settings.Blocked, peer) {
		sendErr("POLICY_DENIED")
		return
	}
	var targetAddr Address
	found := false
	for _, a := range s.active() {
		if a.Device == target {
			targetAddr = a
			found = true
			break
		}
	}
	if !found {
		sendErr("TARGET_UNAVAILABLE")
		return
	}
	targetHost := targetAddr.Host
	if targetHost == "" {
		targetHost = Host
	}
	dialer := net.Dialer{Timeout: 5 * time.Second}
	up, err := dialer.DialContext(s.serviceContext(), "tcp", net.JoinHostPort(targetHost, strconv.Itoa(targetAddr.Port)))
	if err != nil {
		sendErr("TARGET_UNAVAILABLE")
		return
	}
	defer up.Close()
	stopUp := context.AfterFunc(s.serviceContext(), func() { _ = up.Close() })
	defer stopUp()
	reply := Object{"state": "relayed", "target": target, "device": s.node.Device, "version": 1}
	if len(opID) == 32 {
		reply["operation_id"] = opID
	}
	if err := Send(conn, reply); err != nil {
		return
	}
	_ = conn.SetDeadline(time.Time{})
	_ = up.SetDeadline(time.Time{})
	var wg sync.WaitGroup
	wg.Go(func() {
		n, _ := io.Copy(up, conn)
		s.relayBytes.Add(uint64(n))
		if cw, ok := up.(interface{ CloseWrite() error }); ok {
			_ = cw.CloseWrite()
		}
	})
	n, _ := io.Copy(conn, up)
	s.relayBytes.Add(uint64(n))
	wg.Wait()
}
