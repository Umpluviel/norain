package app

import (
	"context"
	"crypto/rand"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"os"
	"path/filepath"

	"norain.local/norain/internal/identity"
	"norain.local/norain/internal/proxy"
)

// The local application credential is independent of the exit's SOCKS grant.
// Only the explicit credentials action returns it to the local operator.
type AppProxyStatus struct {
	Configured, Running, Ready, Startup bool
	Address, Exit, ExitID, Error        string
	Port                                uint16
	User                                string `json:",omitempty"`
	Password                            string `json:",omitempty"`
}

type appConfig struct {
	Owner, Device, ExitID, Exit string
	Joined, ExitJoined          uint64
	Port                        uint16
	Startup                     bool
	Local                       proxy.Grant
}

// All mutations are serialized by Runtime.change. Accept loops only capture
// immutable settings, so switching profiles never redirects existing sockets.
type appProxy struct {
	cfg      appConfig
	err      error
	listener net.Listener
	cancel   context.CancelFunc
	done     <-chan struct{}
}

func (p *appProxy) stop() {
	if p.cancel != nil {
		p.cancel()
		p.listener.Close()
		<-p.done
		p.listener, p.cancel, p.done = nil, nil, nil
	}
}

func (c appConfig) matches(a *Runtime) bool {
	if c.Device == "" || c.Owner != a.r.Owner() || c.Device != a.me.ID() || c.Joined != a.me.Joined {
		return false
	}
	m, ok := a.r.Find(c.ExitID)
	return ok && m.Name == c.Exit && m.Joined == c.ExitJoined && m.ID() != a.me.ID()
}

func (a *Runtime) appListener(port uint16) (net.Listener, error) {
	addr := netip.AddrPortFrom(netip.MustParseAddr("127.0.0.1"), port)
	ln, err := net.ListenTCP("tcp4", net.TCPAddrFromAddrPort(addr))
	if err != nil {
		return nil, fmt.Errorf("应用代理无法监听 %s，请确认端口可用或另选端口: %w", addr, err)
	}
	return ln, nil
}

func (a *Runtime) serveAppProxy(ln net.Listener, c appConfig) {
	ctx, cancel := context.WithCancel(a.ctx)
	done := make(chan struct{})
	p := &a.appProxy
	p.listener, p.cancel, p.done = ln, cancel, done
	dial := func(ctx context.Context, target string) (net.Conn, error) {
		// Resolve and connect only through this mesh's authenticated exit. Never
		// use the host resolver or a direct fallback when an exit is unavailable.
		x, ok := a.lookup(c.ExitID)
		if !ok {
			return nil, errors.New("应用代理出口已离线或授权已撤销")
		}
		return x.Dial(ctx, a.node.Tunnel, "tcp", target)
	}
	go func() {
		defer close(done)
		defer cancel()
		closeListener := context.AfterFunc(ctx, func() { ln.Close() })
		defer closeListener()
		defer ln.Close()
		slots := make(chan struct{}, 128)
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			select {
			case slots <- struct{}{}:
				go func() {
					defer func() { <-slots }()
					proxy.ServeAppConn(ctx, conn, c.Local, dial)
				}()
			default:
				conn.Close()
			}
		}
	}()
}

func (a *Runtime) appStatus(credentials bool) *AppProxyStatus {
	p := &a.appProxy
	c := p.cfg
	s := &AppProxyStatus{Configured: c.Device != "", Startup: c.Startup, Port: c.Port, Exit: c.Exit, ExitID: c.ExitID}
	if p.err != nil {
		s.Error = p.err.Error()
	}
	if !s.Configured {
		return s
	}
	s.Address = netip.AddrPortFrom(netip.MustParseAddr("127.0.0.1"), c.Port).String()
	if credentials {
		s.User, s.Password = c.Local.User, c.Local.Password
	}
	if p.done != nil {
		select {
		case <-p.done:
			s.Error = "应用代理监听已停止，请手动重新启动"
		default:
			s.Running = true
			_, s.Ready = a.lookup(c.ExitID)
		}
	}
	return s
}

func (a *Runtime) appCommand(q Request) (Reply, error) {
	p := &a.appProxy
	c := p.cfg
	path := filepath.Join(a.dir, appProxyFile)
	switch q.Action {
	case "app-start":
		m, ok := a.memberByName(q.Peer)
		if !ok {
			return Reply{}, errors.New("请选择当前网络中的出口成员")
		}
		if _, ok := a.lookup(m.ID()); !ok {
			return Reply{}, errors.New("出口尚未就绪或未授权，请检查本网络的出口授权")
		}
		if a.appStatus(false).Running {
			return Reply{}, errors.New("应用代理已启动，请先停止再修改配置")
		}
		if p.err != nil && c.Device == "" {
			return Reply{}, p.err
		}
		if !c.matches(a) || c.ExitID != m.ID() {
			c = appConfig{Owner: a.r.Owner(), Device: a.me.ID(), Joined: a.me.Joined, ExitID: m.ID(), ExitJoined: m.Joined, Exit: m.Name, Local: proxy.Grant{User: rand.Text(), Password: rand.Text() + rand.Text()}}
		}
		if q.Port != 0 {
			c.Port = q.Port
		}
		ln, err := a.appListener(c.Port)
		if err != nil && q.Port == 0 && c.Port != 0 {
			// An explicit request for automatic selection can move to a new
			// port. Unattended recovery never switches a configured address.
			ln, err = a.appListener(0)
		}
		if err != nil {
			return Reply{}, err
		}
		c.Port = ln.Addr().(*net.TCPAddr).AddrPort().Port()
		c.Startup = q.Startup
		if err = identity.Write(path, c); err != nil {
			ln.Close()
			return Reply{}, err
		}
		p.stop()
		p.cfg, p.err = c, nil
		a.serveAppProxy(ln, c)
	case "app-startup", "app-stop":
		if c.Device == "" {
			return Reply{}, errors.New("尚未配置应用代理")
		}
		c.Startup = q.Action == "app-startup" && q.Startup
		if c.Startup && !c.matches(a) {
			return Reply{}, errors.New("原网络或出口身份已变更，请重新选择出口")
		}
		if q.Action == "app-stop" {
			p.stop()
		}
		if err := identity.Write(path, c); err != nil {
			return Reply{}, err
		}
		p.cfg = c
		if !c.Startup && c.matches(a) {
			p.err = nil
		}
	case "app-revoke":
		p.stop()
		if i, err := os.Lstat(path); err != nil && !os.IsNotExist(err) || err == nil && !i.Mode().IsRegular() {
			return Reply{}, errors.New("无法确认 app-proxy.key 为普通文件，已保留原路径")
		}
		if err := os.Remove(path); err != nil && !os.IsNotExist(err) {
			return Reply{}, err
		}
		*p = appProxy{}
	case "app-credentials":
		if !c.matches(a) {
			return Reply{}, errors.New("尚未配置当前网络的应用代理")
		}
	case "app-status":
	default:
		return Reply{}, errors.New("不支持的应用代理操作")
	}
	return Reply{AppProxy: a.appStatus(q.Action == "app-credentials")}, nil
}
