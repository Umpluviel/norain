package proxy

import (
	"context"
	"net"
	"time"
)

// WireGuard's userspace Net exposes no SO_REUSEADDR. A closed connection
// can leave its private stack unable to bind the same port during TIME_WAIT.
// Keep at most one userspace listener, never a host socket. A withdrawn
// listener closes new connections without reading them. Grants and all
// established streams belong to the cancelled server generation.
type virtualListener struct {
	net.Listener
	port   uint16
	server *Server
	ctx    context.Context
	retire *time.Timer
}

// The provider mutex protects the generation, service and expiry timer.
func (p *Provider) releaseVirtual() {
	if v := p.virtual; v != nil {
		if v.retire != nil {
			v.retire.Stop()
		}
		v.Close()
		p.virtual = nil
	}
}
func (p *Provider) pauseVirtual() {
	v := p.virtual
	if v == nil || v.server == nil {
		return
	}
	v.server = nil
	v.ctx = nil
	var timer *time.Timer
	timer = time.AfterFunc(2*time.Minute, func() {
		p.mu.Lock()
		defer p.mu.Unlock()
		if p.virtual == v && v.retire == timer && v.server == nil {
			p.releaseVirtual()
		}
	})
	v.retire = timer
}
func (p *Provider) serveVirtual(ctx context.Context, port uint16, srv *Server) error {
	if p.virtual == nil || p.virtual.port != port {
		listener, err := p.t.ListenTCP(port)
		if err != nil {
			return err
		}
		p.releaseVirtual()
		v := &virtualListener{Listener: listener, port: port}
		p.virtual = v
		go p.acceptVirtual(v)
	}
	v := p.virtual
	if v.retire != nil {
		v.retire.Stop()
		v.retire = nil
	}
	v.server, v.ctx = srv, ctx
	return nil
}
func (p *Provider) acceptVirtual(v *virtualListener) {
	for {
		c, err := v.Accept()
		if err != nil {
			return
		}
		p.mu.RLock()
		if p.virtual != v || v.server == nil || v.ctx.Err() != nil {
			p.mu.RUnlock()
			c.Close()
			continue
		}
		v.server.dispatch(v.ctx, c, false)
		p.mu.RUnlock()
	}
}
