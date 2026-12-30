package main

import (
	"bufio"
	"context"
	"encoding/hex"
	"errors"
	"io"
	"net"
	"net/http"
	"net/netip"
	"strings"
	"time"

	"norain.local/norain/internal/controlowner"
	"norain.local/norain/internal/identity"
	"norain.local/norain/internal/instancelock"
	"norain.local/norain/internal/multitun"
)

const meshProtocol = "norain-mesh/1"

type meshStream struct {
	net.Conn
	reader *bufio.Reader // The upgrade response and first packet may arrive together.
	stop   func() bool
}

func (s *meshStream) Read(p []byte) (int, error) { return s.reader.Read(p) }
func (s *meshStream) Close() error {
	s.stop()
	return s.Conn.Close()
}

func (d profile) ownsSharedEndpoint(ep endpoint) bool {
	if ep.PID <= 0 || ep.CoreVersion != version {
		return false
	}
	pid, err := controlowner.PID(ep.Addr)
	if err != nil || pid != ep.PID {
		return false
	}
	busy, err := instancelock.Busy(string(d))
	return err == nil && busy
}

// The context owns the returned stream. Only the handshake has a time limit.
// Never send the profile secret to an unverified listener or follow redirects.
func (d profile) connectSharedPort(ctx context.Context, deviceID string, ip netip.Addr, signature []byte) (net.Conn, error) {
	if _, err := hex.DecodeString(deviceID); err != nil || len(deviceID) != 64 ||
		!identity.Subnet.Contains(ip) || ip == identity.Subnet.Addr() || !identity.Subnet.Contains(ip.Next()) {
		return nil, errors.New("共享网卡需要完整设备指纹和有效的原始虚拟地址")
	}
	fail := errors.New("无法核实同版本用户态节点的本机控制端口和运行锁")
	ep, err := d.readEndpoint()
	if err != nil || !d.ownsSharedEndpoint(ep) {
		return nil, fail
	}
	dialer := net.Dialer{Timeout: 5 * time.Second}
	c, err := dialer.DialContext(ctx, "tcp4", ep.Addr)
	if err != nil {
		return nil, err
	}
	s := &meshStream{Conn: c, stop: context.AfterFunc(ctx, func() { c.Close() })}
	ok := false
	defer func() {
		if !ok {
			s.Close()
		}
	}()
	current, err := d.readEndpoint()
	if err != nil || current != ep || !d.ownsSharedEndpoint(ep) {
		return nil, fail
	}
	if err := c.SetDeadline(time.Now().Add(5 * time.Second)); err != nil {
		return nil, err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, "http://"+ep.Addr+"/mesh-tun", nil)
	if err != nil {
		return nil, fail
	}
	req.Header.Set("Authorization", "Bearer "+ep.Token)
	req.Header.Set("Connection", "Upgrade")
	req.Header.Set("Upgrade", meshProtocol)
	req.Header.Set("Norain-Device", deviceID)
	req.Header.Set("Norain-IP", ip.String())
	req.Header.Set("Norain-Roster", hex.EncodeToString(signature))
	if err = req.Write(c); err != nil {
		return nil, errors.New("无法连接本机共享网卡接口")
	}
	header := &io.LimitedReader{R: c, N: 4096}
	s.reader = bufio.NewReader(header)
	res, err := http.ReadResponse(s.reader, req)
	if err != nil || res.StatusCode != http.StatusSwitchingProtocols ||
		!strings.EqualFold(res.Header.Get("Connection"), "Upgrade") || res.Header.Get("Upgrade") != meshProtocol {
		return nil, errors.New("节点拒绝共享网卡，请检查本机身份、虚拟地址、用户态模式及网卡占用")
	}
	header.N = 1<<63 - 1
	if err := c.SetDeadline(time.Time{}); err != nil {
		return nil, err
	}
	ok = true
	return s, nil
}

// The admin handler has already authenticated the bearer and exact host.
func (a *admin) serveSharedPort(w http.ResponseWriter, r *http.Request) {
	if r.ContentLength != 0 || !strings.EqualFold(r.Header.Get("Connection"), "Upgrade") || r.Header.Get("Upgrade") != meshProtocol {
		http.Error(w, "invalid upgrade", http.StatusBadRequest)
		return
	}
	rt := a.active.Load()
	if rt == nil {
		http.Error(w, "not running", http.StatusServiceUnavailable)
		return
	}
	port, release, err := rt.AttachSharedPort(r.Header.Get("Norain-Device"), r.Header.Get("Norain-IP"), r.Header.Get("Norain-Roster"))
	if err != nil {
		http.Error(w, "unavailable", http.StatusConflict)
		return
	}
	defer release()
	c, rw, err := http.NewResponseController(w).Hijack()
	if err != nil {
		return
	}
	defer c.Close()
	if err = c.SetDeadline(time.Now().Add(5 * time.Second)); err != nil {
		return
	}
	if _, err = io.WriteString(c, "HTTP/1.1 101 Switching Protocols\r\nConnection: Upgrade\r\nUpgrade: "+meshProtocol+"\r\n\r\n"); err != nil {
		return
	}
	if err = c.SetDeadline(time.Time{}); err != nil {
		return
	}
	ctx, cancel := context.WithCancel(r.Context())
	defer cancel()
	done := make(chan struct{})
	defer func() {
		c.Close()
		<-done
	}()
	go func() {
		defer close(done)
		defer cancel()
		defer c.Close()
		for {
			packet, err := multitun.ReadPacket(rw.Reader)
			if err != nil || errors.Is(port.Send(packet), net.ErrClosed) {
				return
			}
		}
	}()
	for {
		packet, err := port.Receive(ctx)
		if err != nil || c.SetWriteDeadline(time.Now().Add(10*time.Second)) != nil || multitun.WritePacket(c, packet) != nil {
			return
		}
	}
}
