// Command norain runs the same mesh participant on a desktop or server.
package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"net/netip"
	"os"
	"os/signal"
	"path/filepath"
	"slices"
	"strings"
	"syscall"
	"time"

	"norain.local/norain/internal/app"
	"norain.local/norain/internal/identity"
	"norain.local/norain/internal/network"
)

func main() {
	ctx, cancel := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer cancel()
	if e := run(ctx, os.Args[1:]); e != nil {
		fmt.Fprintln(os.Stderr, "norain3:", e)
		os.Exit(1)
	}
}

type profile string

func (d profile) path(s string) string { return filepath.Join(string(d), s) }

func (d profile) keys() (identity.Keys, error) {
	k, e := identity.Read[identity.Keys](d.path("device.key"))
	if e != nil {
		return k, e
	}
	return k, k.Validate()
}

func (d profile) read() (identity.Roster, error) {
	r, e := identity.Read[identity.Roster](d.path("network.nri"))
	if e != nil {
		return r, e
	}
	return r, r.Verify(r.Owner())
}

// Serialize membership writes across CLI processes and a running node.
func (d profile) locked(f func() error) error {
	if e := os.MkdirAll(string(d), 0700); e != nil {
		return e
	}
	lock := d.path("write.lock")
	h, e := os.OpenFile(lock, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0600)
	if e != nil {
		return e
	}
	defer os.Remove(lock)
	defer h.Close()
	return f()
}

func (d profile) save(r identity.Roster) error {
	old, e := d.read()
	if e == nil {
		if e = r.Verify(old.Owner()); e != nil {
			return e
		}
		if r.Version <= old.Version {
			return errors.New("拒绝相同或更早的成员表")
		}
	} else if !os.IsNotExist(e) {
		return e
	} else if e = r.Verify(r.Owner()); e != nil {
		return e
	}
	return identity.Write(d.path("network.nri"), r)
}

func show(r identity.Roster) {
	fmt.Printf("owner=%s  version=%d\n", r.Owner(), r.Version)
	for _, m := range r.Members {
		fmt.Printf("%-14s %-16s %s\n", m.IP, m.Name, m.Address)
	}
}

func (d profile) RemoveSelf(peer identity.Member) (next identity.Roster, err error) {
	err = d.locked(func() error {
		k, e := d.keys()
		if e != nil {
			return e
		}
		r, e := d.read()
		if e != nil {
			return e
		}
		current, ok := r.Find(peer.ID())
		if !ok || current.Joined != peer.Joined {
			return errors.New("成员资格已变更")
		}
		next, e = r.Remove(k, current.Name)
		if e != nil {
			return e
		}
		return d.save(next)
	})
	return
}

func (d profile) RecordLeave(next identity.Roster) error {
	return d.locked(func() error {
		k, e := d.keys()
		if e != nil {
			return e
		}
		if _, ok := next.Find(k.Device.ID()); ok {
			return errors.New("成员资格仍有效")
		}
		return d.save(next)
	})
}

func defaultProfile() string {
	if exe, err := os.Executable(); err == nil {
		if b, err := os.ReadFile(filepath.Join(filepath.Dir(exe), "norain.profile")); err == nil {
			if v := strings.TrimSpace(string(b)); filepath.IsAbs(v) {
				return v
			}
		}
	}
	return ".norain"
}

func run(ctx context.Context, args []string) error {
	f := flag.NewFlagSet("norain3", flag.ContinueOnError)
	showVersion := f.Bool("version", false, "显示程序版本")
	dir := f.String("dir", defaultProfile(), "device state directory")
	f.Usage = func() { fmt.Println(usage) }
	if e := f.Parse(args); e != nil {
		if errors.Is(e, flag.ErrHelp) {
			return nil
		}
		return e
	}
	d := profile(*dir)
	args = f.Args()
	if *showVersion || len(args) == 1 && args[0] == "version" {
		fmt.Println("Norain " + version)
		return nil
	}
	if len(args) > 0 && (args[0] == "help" || slices.Contains([]string{"-help", "--help", "-h"}, args[len(args)-1])) {
		topic := args[0]
		if topic == "help" && len(args) > 1 {
			topic = args[1]
		}
		fmt.Println(helpFor(topic))
		return nil
	}
	if len(args) == 0 {
		fmt.Println(usage)
		return nil
	}
	switch args[0] {
	case "start":
		return d.background(args[1:])
	case "startup":
		op := "status"
		if len(args) == 2 {
			op = args[1]
		} else if len(args) > 2 {
			return errors.New("用法 norain3 startup on|off|status")
		}
		state, e := d.startup(op)
		if e == nil {
			fmt.Println(state)
		}
		return e
	case "stop":
		if len(args) != 1 {
			return errors.New("用法 norain3 stop")
		}
		return d.invoke(ctx, []string{"node", "shutdown"})
	case "demo":
		return demo(ctx)
	case "network":
		if len(args) < 2 {
			return errors.New(usage)
		}
		if args[1] == "leave" && len(args) == 2 {
			return d.invoke(ctx, args)
		}
		if args[1] == "id" {
			k, e := d.keys()
			if e != nil {
				return e
			}
			fmt.Printf("device=%s  id=%s\n", k.Device.Name, k.Device.ID())
			return nil
		}
		if args[1] == "list" {
			r, e := d.read()
			if e != nil {
				return e
			}
			show(r)
			return nil
		}
		return d.locked(func() error { return d.manage(args[1], args[2:]) })
	case "desktop":
		return d.desktop(args[1:], false)
	case "up":
		return d.up(ctx, args[1:], false)
	case "desktop-host":
		// Hiding the window keeps this pipe open. Exiting the tray app
		// or losing its parent releases our TUN and policy routes.
		live, cancel := context.WithCancel(ctx)
		defer cancel()
		go func() { _, _ = io.Copy(io.Discard, os.Stdin); cancel() }()
		return d.up(live, args[1:], true)
	case "open", "file", "proxy":
		return d.invoke(ctx, args)
	case "status":
		snap, e := identity.Read[snapshot](d.path("status.json"))
		if e != nil {
			return e
		}
		if time.Since(snap.At) > 5*time.Second {
			return errors.New("状态已过期，本机可能已离线")
		}
		if len(args) == 2 && args[1] == "-json" {
			return json.NewEncoder(os.Stdout).Encode(snap)
		}
		snap.print()
		return nil
	default:
		return errors.New(usage)
	}
}

func (d profile) manage(op string, args []string) error {
	f := flag.NewFlagSet(op, flag.ContinueOnError)
	name := f.String("name", "", "device name")
	address := f.String("addr", "", "advertised physical IP:port")
	file := f.String("file", "", "input request or invitation")
	id := f.String("id", "", "trusted fingerprint")
	if e := f.Parse(args); e != nil {
		return e
	}
	if f.NArg() != 0 {
		return errors.New(usage)
	}
	if !slices.Contains([]string{"create", "request", "invite", "join", "remove"}, op) {
		return errors.New(usage)
	}
	k, e := d.keys()
	if e != nil {
		if !os.IsNotExist(e) || (op != "create" && op != "request") {
			return e
		}
		k, e = identity.Generate(*name, *address)
		if e != nil {
			return e
		}
		if e = identity.Write(d.path("device.key"), k); e != nil {
			return e
		}
	} else if op == "create" || op == "request" {
		if (*name != "" && *name != k.Device.Name) || (*address != "" && *address != k.Device.Address) {
			return errors.New("此目录已有其他身份，请选择独立的 -dir")
		}
	}
	fmt.Printf("device=%s  id=%s\n", k.Device.Name, k.Device.ID())
	var r identity.Roster
	switch op {
	case "request":
		dest := d.path(k.Device.Name + ".request")
		if e = identity.Write(dest, k.Request()); e != nil {
			return e
		}
		fmt.Println(dest)
		return nil
	case "create":
		if _, e = os.Stat(d.path("network.nri")); !os.IsNotExist(e) {
			return errors.New("已有网络或无法检查成员表")
		}
		r, e = identity.Create(k)
	case "join":
		r, e = identity.Read[identity.Roster](*file)
		if e != nil {
			return e
		}
		if e = r.Verify(*id); e != nil {
			return e
		}
		me, ok := r.Find(k.Device.ID())
		if !ok || !bytes.Equal(me.WireKey, k.Device.WireKey) {
			return errors.New("此邀请未授权本机")
		}
	case "invite", "remove":
		r, e = d.read()
		if e != nil {
			return e
		}
		if op == "invite" {
			q, err := identity.Read[identity.Request](*file)
			if err != nil {
				return err
			}
			if q.Device.ID() != *id {
				return errors.New("申请设备指纹不匹配")
			}
			r, e = r.Invite(k, q)
		} else {
			r, e = r.Remove(k, *name)
		}
	}
	if e != nil {
		return e
	}
	if e = d.save(r); e != nil {
		return e
	}
	show(r)
	fmt.Println(d.path("network.nri"))
	return nil
}

type snapshot struct {
	At      time.Time
	IP      netip.Addr
	Version uint64
	Peers   []network.Status
}

func (s snapshot) print() {
	fmt.Printf("%s  %s  v%d\n", s.At.Format(time.RFC3339), s.IP, s.Version)
	for _, p := range s.Peers {
		last := "-"
		if !p.LastICE.IsZero() {
			last = p.LastICE.Local().Format(time.RFC3339)
		}
		fmt.Printf("  %-12s %-12s control=%t path=%s ready=%v stun=%v lastICE=%s directBytes=%d relayBytes=%d %s %s\n", p.Name, p.IP, p.Control, p.Path, p.Candidates, p.STUN, last, p.DirectBytes, p.RelayBytes, p.Reason, p.Diagnostic)
	}
}

func (d profile) up(ctx context.Context, args []string, desktop bool) error {
	f := flag.NewFlagSet("up", flag.ContinueOnError)
	var o network.Options
	f.BoolVar(&o.System, "tun", false, "use system TUN")
	f.StringVar(&o.TunName, "tun-name", "", "virtual network interface name (default norain3)")
	f.BoolVar(&o.Loopback, "loopback", false, "restrict ICE candidates to loopback")
	f.StringVar(&o.Family, "family", "", "ICE address family 4 or 6")
	f.StringVar(&o.Listen, "listen", "", "physical control IP:port")
	f.StringVar(&o.PublicIP, "public-ip", "", "external IP for a static 1:1 mapping on the control interface")
	f.StringVar(&o.UDP, "udp", "", "bind ICE host candidates to one shared UDP IP:port")
	f.StringVar(&o.Relay, "relay", "", "enable member TURN on UDP IP:port")
	stuns := f.String("stun", "", "comma-separated UDP IP:port listeners")
	target := f.String("ping", "", "periodic userspace ICMP target")
	if e := f.Parse(args); e != nil {
		return e
	}
	if f.NArg() != 0 {
		return errors.New(usage)
	}
	if o.System && o.TunName == "" {
		b, err := os.ReadFile(d.path("tun-name.txt"))
		if err != nil && !os.IsNotExist(err) {
			return err
		}
		o.TunName = strings.TrimSpace(string(b))
	}
	if *stuns != "" {
		o.STUN = strings.Split(*stuns, ",")
	}
	var ip netip.Addr
	if *target != "" {
		var e error
		ip, e = netip.ParseAddr(*target)
		if e != nil || o.System {
			return errors.New("-ping 需要用户态模式和有效的虚拟 IPv4 地址")
		}
	}
	admin, e := d.local()
	if e != nil {
		return e
	}
	defer admin.close()
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	go func() {
		select {
		case <-admin.stop:
			cancel()
		case <-ctx.Done():
		}
	}()
	o.Update = func(next identity.Roster) error { return d.locked(func() error { return d.save(next) }) }
	for {
		r, e := d.read()
		if desktop && os.IsNotExist(e) {
			select {
			case <-ctx.Done():
				return nil
			case <-time.After(time.Second):
				continue
			}
		}
		if e != nil {
			return e
		}
		k, e := d.keys()
		if e != nil {
			return e
		}
		if _, ok := r.Find(k.Device.ID()); !ok {
			if !desktop {
				fmt.Println("本机已退出网络")
				return nil
			}
			select {
			case <-ctx.Done():
				return nil
			case <-time.After(time.Second):
				continue
			}
		}
		if ip.IsValid() {
			m, ok := r.ByIP(ip)
			if !identity.Subnet.Contains(ip) || ip == identity.Subnet.Addr() || !identity.Subnet.Contains(ip.Next()) || m.ID() == k.Device.ID() {
				return errors.New("ping 目标须为其他成员")
			}
			if !ok {
				fmt.Println("等待签名成员表包含目标，暂不发包", ip)
			}
		}
		e = d.serve(ctx, k, r, o, ip, admin)
		if !errors.Is(e, network.ErrUpdated) {
			return e
		}
		fmt.Println("检测到更新的签名成员表，正在重建连接")
	}
}

func (d profile) serve(ctx context.Context, k identity.Keys, r identity.Roster, o network.Options, ip netip.Addr, admin *admin) (ret error) {
	n, e := network.Start(ctx, k, r, o)
	if e != nil {
		return e
	}
	defer n.Close()
	rt, e := app.NewWithMembership(ctx, n, r, string(d), d)
	if e != nil {
		return e
	}
	admin.active.Store(rt)
	defer func() {
		admin.active.Store(nil)
		if closeErr := rt.Close(); closeErr != nil {
			ret = closeErr
		}
	}()
	fmt.Printf("Norain 3.0  %s  %s  tun=%t\n", k.Device.Name, n.Tunnel.IP, o.System)
	t := time.NewTicker(time.Second)
	defer t.Stop()
	defer os.Remove(d.path("status.json"))
	for {
		select {
		case <-ctx.Done():
			return nil
		case e := <-n.Errors():
			return e
		case now := <-t.C:
			next, e := identity.Read[identity.Roster](d.path("network.nri"))
			if e != nil {
				return e
			}
			if next.Version > r.Version {
				if e = next.Verify(r.Owner()); e != nil {
					return e
				}
				return network.ErrUpdated
			}
			snap := snapshot{now, n.Tunnel.IP, r.Version, n.Status()}
			snap.print()
			if e = identity.Write(d.path("status.json"), snap); e != nil {
				return e
			}
			for _, s := range snap.Peers {
				if ip == s.IP && s.Path != "unreachable" {
					start := time.Now()
					if e = n.Tunnel.Ping(ip, 900*time.Millisecond); e != nil {
						fmt.Println("ping", ip, e)
					} else {
						fmt.Println("ICMP reply", ip, time.Since(start))
					}
				}
			}
		}
	}
}
