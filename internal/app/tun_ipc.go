package app

import (
	"context"
	"encoding/hex"
	"errors"

	"norain.local/norain/internal/network/tunnel"
)

// AttachSharedPort ties the broker to this generation of the signed membership.
// A roster reload closes the old tunnel and its port, even if the core stays up.
func (a *Runtime) AttachSharedPort(deviceID, ip, roster string) (*tunnel.HostPort, func(), error) {
	if a.ctx.Err() != nil || a.me.ID() != deviceID || a.me.IP.String() != ip || a.node.Tunnel.Net == nil || roster != hex.EncodeToString(a.r.Signature) {
		return nil, nil, errors.New("请核对用户态节点的设备指纹和虚拟地址")
	}
	port, err := a.node.Tunnel.AttachHost()
	if err != nil {
		return nil, nil, err
	}
	// Stop accepting host packets at cancellation, before application
	// shutdown waits for outstanding transfers and provider sessions.
	stop := context.AfterFunc(a.ctx, func() { port.Close() })
	return port, func() {
		stop()
		port.Close()
	}, nil
}
