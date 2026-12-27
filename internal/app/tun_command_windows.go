package app

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"os"
	"os/signal"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"sync"

	"golang.org/x/sys/windows"
	"norain.local/norain/internal/netplane"
	"norain.local/norain/internal/nrp"
)

type dedicatedTUN struct {
	bindHost, portRange, outboundInterface string
	home, endpoint                         string
	server                                 bool
	port                                   int
	cfg                                    netplane.TUNConfig
	policy                                 netplane.TunnelConfig
	driver                                 netplane.WindowsDriver
}

var dedicatedName = regexp.MustCompile("^norain-[a-zA-Z0-9_-]{1,25}$")

func runTUNCommand(role, action string, opts map[string]string, flags map[string]bool) (Result, error) {
	return windowsTUNCommand(role, action, opts, flags, runDedicatedTUN)
}

func windowsTUNCommand(role, action string, opts map[string]string, flags map[string]bool, run func(string, string, dedicatedTUN) error) (Result, error) {
	bad := errors.New("INVALID_ARGUMENT")
	d := dedicatedTUN{home: opts["--home"], endpoint: opts["--endpoint"], server: action == "serve"}
	d.bindHost, d.portRange, d.outboundInterface = opts["--host"], opts["--port-range"], opts["--bind-interface"]
	if d.bindHost == "" {
		d.bindHost = nrp.Host
	}
	if action != "restore" {
		if (!d.server && (opts["--host"] != "" || d.portRange != "")) || d.server && d.bindHost != "0.0.0.0" && d.bindHost != nrp.Host {
			return nil, bad
		}
		if err := nrp.ValidateOutboundInterface(d.outboundInterface); err != nil {
			return nil, err
		}
		if d.portRange != "" {
			if _, _, err := nrp.ParsePortRange(d.portRange); err != nil || opts["--port"] != "0" {
				return nil, bad
			}
		}
	}
	d.cfg.Name = opts["--name"]
	if !dedicatedName.MatchString(d.cfg.Name) || !filepath.IsAbs(d.home) || len(filepath.VolumeName(d.home)) != 2 || flags["--watch-parent"] {
		return nil, bad
	}
	out := Result{"action": "tun_" + action, "applied": false, "dry_run": true, "network_io": false, "name": d.cfg.Name}
	if action != "restore" {
		if !nrp.ValidDeviceID(d.endpoint) || d.server != (nrp.InferDeviceRole(role) == "server") || d.server && opts["--dns"] != "" {
			return nil, bad
		}
		if s := opts["--port"]; s != "" {
			v, err := strconv.ParseUint(s, 10, 16)
			if err != nil || v == 0 && d.portRange == "" || !d.server {
				return nil, bad
			}
			d.port = int(v)
		}
		plan, err := tunPlan(opts)
		if err != nil {
			return nil, err
		}
		d.cfg.Addresses = plan["addresses"].([]netip.Prefix)
		d.cfg.MTU = plan["mtu"].(int)
		d.cfg.Mode = opts["--mode"]
		d.cfg.DNS = plan["dns"].([]netip.Addr)
		if d.cfg.Mode == "split" {
			for _, s := range strings.Split(opts["--routes"], ",") {
				p, err := netip.ParsePrefix(s)
				if err != nil {
					return nil, bad
				}
				d.cfg.Routes = append(d.cfg.Routes, p)
			}
		}
		if err := netplane.ValidateDedicatedTUN(d.cfg, nil, nil); err != nil {
			return nil, err
		}
		routes := plan["routes"].([]netip.Prefix)
		d.policy.MTU = d.cfg.MTU
		for _, a := range d.cfg.Addresses {
			d.policy.Local = append(d.policy.Local, netip.PrefixFrom(a.Addr(), a.Addr().BitLen()))
		}
		for _, s := range strings.Split(opts["--allowed-ips"], ",") {
			p, e := netip.ParsePrefix(s)
			if e != nil || p != p.Masked() || p.Addr().Is4In6() || d.server && p.Bits() != p.Addr().BitLen() || slices.Contains(d.policy.Remote, p) ||
				!slices.ContainsFunc(routes, func(r netip.Prefix) bool { return r.Bits() <= p.Bits() && r.Contains(p.Addr()) }) ||
				slices.ContainsFunc(d.policy.Local, func(a netip.Prefix) bool { return p.Contains(a.Addr()) }) {
				return nil, bad
			}
			d.policy.Remote = append(d.policy.Remote, p)
		}
		for _, ip := range d.cfg.DNS {
			if !slices.ContainsFunc(d.policy.Remote, func(p netip.Prefix) bool { return p.Contains(ip) }) {
				return nil, bad
			}
		}
		out["plan"], out["endpoint"], out["allowed_ips"] = plan, d.endpoint, d.policy.Remote
		out["outbound_interface"], out["host"], out["port_range"] = d.outboundInterface, d.bindHost, d.portRange
	}
	if !flags["--apply"] {
		return out, nil
	}
	if !flags["--dedicated"] {
		return nil, errors.New("DEDICATED_INSTANCE_REQUIRED")
	}
	if action != "restore" {
		d.driver = netplane.WindowsDriver{Path: opts["--wintun"], SHA256: opts["--sha256"]}
		digest, err := hex.DecodeString(d.driver.SHA256)
		if err != nil || len(digest) != sha256.Size || !filepath.IsAbs(d.driver.Path) || len(filepath.VolumeName(d.driver.Path)) != 2 || !strings.EqualFold(filepath.Base(d.driver.Path), "wintun.dll") {
			return nil, bad
		}
	}
	if err := run(role, action, d); err != nil {
		return nil, err
	}
	return Result{"action": "tun_" + action, "state": "stopped", "name": d.cfg.Name, "applied": true}, nil
}

func runDedicatedTUN(role, action string, d dedicatedTUN) error {
	n, err := nrp.Load(d.home)
	if err != nil {
		return err
	}
	if !nodeMatchesRole(n, role) || n.Device == d.endpoint {
		return errors.New("IDENTITY_MISMATCH")
	}
	identityOwner, err := n.OperationOwner()
	if err != nil {
		return err
	}
	owner := fmt.Sprintf("Local\\NorainTUN-%x", sha256.Sum256([]byte(n.Network+"|"+n.Device+"|"+identityOwner+"|"+strings.ToLower(d.cfg.Name))))
	if action == "restore" {
		return requestTUNStop(owner)
	}
	ctx, cancel := signal.NotifyContext(context.Background(), os.Interrupt)
	defer cancel()
	return withTUNStop(ctx, owner, func(ctx context.Context) error {
		link := func(ctx context.Context, c net.Conn) error {
			dev, e := netplane.OpenWindowsTUN(ctx, d.cfg, d.driver)
			if e != nil {
				if os.Getenv("NORAIN_TUN_DIAGNOSTICS") == "1" {
					fmt.Fprintf(os.Stderr, "[norain-tun] adapter-open: %v\n", e)
				}
				return e
			}
			e = netplane.RunTunnel(ctx, dev, c, d.policy)
			if e != nil && os.Getenv("NORAIN_TUN_DIAGNOSTICS") == "1" {
				fmt.Fprintf(os.Stderr, "[norain-tun] packet-loop: %v\n", e)
				if connected, ok := c.(interface{ ConnectionContext() context.Context }); ok {
					fmt.Fprintf(os.Stderr, "[norain-tun] connection-cause: %v\n", context.Cause(connected.ConnectionContext()))
				}
			}
			if ctx.Err() != nil {
				e = nil
			}
			return errors.Join(e, dev.Close())
		}
		if !d.server {
			exit, e := nrp.NewIPExitClient(n, d.endpoint, d.outboundInterface)
			if e != nil {
				return e
			}
			defer exit.Close()
			c, e := exit.DialIP(ctx)
			if e != nil {
				return e
			}
			defer c.Close()
			return link(ctx, c)
		}
		var active sync.Mutex
		var stopped bool
		var last error
		child, stop := context.WithCancel(ctx)
		defer stop()
		handler := func(peerCtx context.Context, peer string, c net.Conn) {
			if peer != d.endpoint || !active.TryLock() {
				return
			}
			defer active.Unlock()
			if stopped || child.Err() != nil {
				return
			}
			if err := link(peerCtx, c); err != nil {
				last = err
				stop()
			}
		}
		if e := n.BindOutboundInterface(d.outboundInterface); e != nil {
			return e
		}
		e := nrp.ServeHostWithOptions(child, n, d.bindHost, d.port, func(nrp.Address) {}, nrp.ServiceOptions{PortRange: d.portRange, EnableQUIC: true, IPHandler: handler})
		stop()
		active.Lock()
		stopped = true
		defer active.Unlock()
		if errors.Is(e, context.Canceled) && ctx.Err() != nil {
			e = nil
		}
		return errors.Join(e, last)
	})
}

// The active process owns the adapter and all snapshots. A restore request
// only signals the exact instance in this Windows session. Never reopen an
// existing adapter or act on an untrusted on-disk rollback recipe.
func tunEvent(owner string, create bool, access uint32) (windows.Handle, error) {
	name, err := windows.UTF16PtrFromString(owner)
	if err != nil {
		return 0, err
	}
	if !create {
		return windows.OpenEvent(access, false, name)
	}
	h, err := windows.CreateEvent(nil, 1, 0, name)
	if err != nil && h != 0 {
		windows.CloseHandle(h)
		return 0, err
	}
	return h, err
}

func requestTUNStop(owner string) error {
	request, err := tunEvent(owner, false, windows.EVENT_MODIFY_STATE)
	if err != nil {
		return err
	}
	defer windows.CloseHandle(request)
	ack, err := tunEvent(owner+"-done", false, windows.SYNCHRONIZE)
	if err != nil {
		return err
	}
	defer windows.CloseHandle(ack)
	if err := windows.SetEvent(request); err != nil {
		return err
	}
	state, err := windows.WaitForSingleObject(ack, 15000)
	if err != nil {
		return err
	}
	if state != windows.WAIT_OBJECT_0 {
		return errors.New("TUN_RESTORE_UNCONFIRMED")
	}
	return nil
}

func withTUNStop(parent context.Context, owner string, fn func(context.Context) error) error {
	request, err := tunEvent(owner, true, 0)
	if err != nil {
		return err
	}
	defer windows.CloseHandle(request)
	ack, err := tunEvent(owner+"-done", true, 0)
	if err != nil {
		return err
	}
	defer windows.CloseHandle(ack)
	ctx, cancel := context.WithCancel(parent)
	defer cancel()
	done := make(chan error, 1)
	go func() {
		for ctx.Err() == nil {
			state, e := windows.WaitForSingleObject(request, 100)
			if e != nil {
				cancel()
				done <- e
				return
			}
			if state == windows.WAIT_OBJECT_0 {
				cancel()
				break
			}
		}
		done <- nil
	}()
	err = fn(ctx)
	cancel()
	if err = errors.Join(err, <-done); err != nil {
		return err
	}
	return windows.SetEvent(ack)
}
