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
	"norain.local/norain/internal/instancelock"
	"norain.local/norain/internal/network"
	"norain.local/norain/internal/networks"
	"norain.local/norain/internal/resourceguard"
)

func main() {
	if launchMaintenance() {
		return
	}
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
		if os.IsNotExist(e) {
			if m, err := d.mark(); err != nil || m.Version != 0 {
				return r, errors.New("已有成员版本记录但缺少 network.nri，请恢复最新签名成员表")
			}
		}
		return r, e
	}
	return r, d.checkMembership(r)
}

// Serialize membership writes across CLI processes and a running node.
func (d profile) locked(f func() error) (result error) {
	// Do not recreate a selected child after another process archives it.
	if _, child := d.parentProfile(); !child {
		if e := os.MkdirAll(string(d), 0700); e != nil {
			return e
		}
	}
	if e := d.checkParentLock(); e != nil {
		return e
	}
	h, e := instancelock.AcquireWriter(string(d))
	if e != nil {
		return e
	}
	defer func() {
		if closeErr := h.Close(); closeErr != nil {
			result = errors.Join(result, closeErr)
		}
	}()
	if e = d.checkParentLock(); e != nil {
		return e
	}
	return f()
}

func (d profile) save(r identity.Roster) error {
	old, e := d.read()
	if e == nil {
		if r.Version <= old.Version {
			return errors.New("拒绝相同或更早的成员表")
		}
		if e = r.VerifySuccessor(old); e != nil {
			return e
		}
	} else if !os.IsNotExist(e) {
		return e
	} else if e = r.Verify(r.Owner()); e != nil {
		return e
	}
	return d.commitMembership(old, r)
}

func show(r identity.Roster) {
	if r.Shared() {
		fmt.Printf("network=%s  version=%d  mode=shared  全员共管\n", r.Owner(), r.Version)
	} else {
		fmt.Printf("owner=%s  version=%d\n", r.Owner(), r.Version)
	}
	for _, m := range r.Members {
		fmt.Printf("%-14s %-16s %s\n", m.IP, m.Name, m.Address)
	}
}

func (d profile) RemoveSelf(peer identity.Member) (identity.Roster, error) {
	return d.removeLeavingMember(peer, nil)
}

func (d profile) RecordLeave(next identity.Roster) error {
	for attempt := 0; ; attempt++ {
		err := d.locked(func() error { return d.recordLeave(next) })
		if !errors.Is(err, os.ErrExist) || attempt >= 5 {
			return err
		}
		time.Sleep((10 << attempt) * time.Millisecond)
	}
}

func run(ctx context.Context, args []string) error {
	f := flag.NewFlagSet("norain3", flag.ContinueOnError)
	showVersion := f.Bool("version", false, "显示程序版本")
	dir := f.String("dir", "", "device state directory")
	networkName := f.String("network", "default", "独立网络名称")
	f.Usage = func() { fmt.Println(usage) }
	if e := f.Parse(args); e != nil {
		if errors.Is(e, flag.ErrHelp) {
			return nil
		}
		return e
	}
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
	// The official release depends only on the program version. Even a
	// missing or broken profile must not make the version check fail.
	if len(args) >= 2 && args[0] == "upgrade" && args[1] == "latest" {
		return profile("").upgrade(args[1:], os.Stdout)
	}
	explicit := false
	f.Visit(func(opt *flag.Flag) {
		if opt.Name == "dir" {
			explicit = true
		}
	})
	d := profile(*dir)
	if !explicit {
		exe, err := os.Executable()
		if err != nil {
			return err
		}
		d, err = installedProfile(filepath.Dir(exe))
		if err != nil {
			return err
		}
	}
	if strings.TrimSpace(string(d)) == "" {
		return errors.New("配置目录不能为空")
	}
	if networks.IsArchived(string(d)) {
		return errors.New("归档网络不可直接操作，请先执行 networks restore 恢复")
	}
	if *networkName == "" {
		return errors.New("网络名称不能为空")
	}
	if args[0] == "networks" {
		if *networkName != "default" {
			return errors.New("请在主配置目录管理网络列表")
		}
		return d.networks(ctx, args[1:])
	}
	selected, err := d.selectNetwork(*networkName)
	if err != nil {
		return err
	}
	d = selected
	switch args[0] {
	case "uninstall":
		return d.uninstall(args[1:])
	case "repair":
		return d.repairFiles(args[1:])
	case "recover":
		return d.recoverNetwork(args[1:])
	case "reset":
		return d.resetPreferences(args[1:])
	case "desktop-resume":
		fmt.Println(d.silentOwner(ctx))
		return nil
	case "upgrade":
		return d.upgrade(args[1:], os.Stdout)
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
		if args[1] == "authority" {
			return d.authority(args[2:], os.Stdout)
		}
		if (args[1] == "id" || args[1] == "list") && len(args) != 2 {
			return errors.New(networkHelp)
		}
		if args[1] == "id" {
			k, e := d.keys()
			if e != nil {
				return e
			}
			fmt.Printf("device=%s  id=%s\n", k.Device.Name, k.Device.ID())
			if warning := k.Device.ExpiryWarning(); warning != "" {
				fmt.Fprintln(os.Stderr, warning)
			}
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
		return d.registration(args[1], func() error { return d.manage(args[1], args[2:]) })
	case "desktop":
		return d.desktop(args[1:], false)
	case "up":
		return d.up(ctx, args[1:], false)
	case "desktop-host":
		return d.up(ctx, args[1:], true)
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

// Preserve the entire damaged profile for recovery, even the list of
// files. The definitive identity check still runs under the writer lock.
func (d profile) registration(op string, fn func() error) error {
	if op == "create" || op == "create-shared" || op == "request" {
		if _, err := os.Lstat(d.path("device.key")); os.IsNotExist(err) {
			if err = d.canInitialize(); err != nil {
				return err
			}
		}
	}
	return d.locked(fn)
}

func (d profile) checkRequestTarget(k identity.Keys) error {
	name := k.Device.Name + ".request"
	if !filepath.IsLocal(name) {
		return errors.New("无效的申请文件名")
	}
	input := authorityChange{file: d.path(name)}
	if _, err := os.Lstat(input.file); os.IsNotExist(err) {
		return nil
	}
	var existing identity.Request
	if input.readInput(&existing) != nil || existing.Validate() != nil || !bytes.Equal(existing.Signature, k.Request().Signature) {
		return errors.New("同名申请文件已存在，请先核实并移走该文件")
	}
	return nil
}

func (d profile) manage(op string, args []string) error {
	f := flag.NewFlagSet(op, flag.ContinueOnError)
	var shared bool
	var preview bool
	var digest string
	if op == "create" {
		f.BoolVar(&shared, "shared", false, "全员共管，任一成员可邀请、移除他人和解散网络")
	} else if op == "join" {
		f.BoolVar(&preview, "preview", false, "核对邀请与管理模式，不加入")
		f.StringVar(&digest, "sha256", "", "预览时核对的邀请文件摘要")
	}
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
		if e = d.canInitialize(); e != nil {
			return e
		}
		k, e = identity.Generate(*name, *address)
		if e != nil {
			return e
		}
		if op == "request" {
			if e = d.checkRequestTarget(k); e != nil {
				return e
			}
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
	if warning := k.Device.ExpiryWarning(); warning != "" && k.Device.CheckCurrent() == nil {
		fmt.Fprintln(os.Stderr, warning)
	}
	var r identity.Roster
	switch op {
	case "request":
		if e = k.Device.CheckCurrent(); e != nil {
			return e
		}
		if e = d.checkRequestTarget(k); e != nil {
			return e
		}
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
		if shared {
			r, e = identity.CreateShared(k)
		} else {
			r, e = identity.Create(k)
		}
	case "join":
		r, digest, e = d.checkInvitation(k, *file, *id, digest)
		if e != nil {
			return e
		}
		if preview {
			mode := "单一建网者，可委派管理权限"
			if r.Shared() {
				mode = "全员共管，任一成员均可邀请、移除他人或解散整个网络"
			}
			fmt.Printf("邀请预览  %s  v%d\n指纹 %s\nsha256=%s\n", mode, r.Version, r.Owner(), digest)
			return nil
		}
	case "invite", "remove":
		r, e = d.read()
		if e != nil {
			return e
		}
		if op == "invite" {
			var q identity.Request
			input := authorityChange{file: *file}
			if err := input.readInput(&q); err != nil {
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
		control := p.ControlState
		if p.Negotiation != "" {
			control += fmt.Sprintf(" negotiation=%s peer=%s protocol=%d source=%s", p.Negotiation, p.ProgramVersion, p.ProtocolVersion, p.ControlSource)
		}
		if !p.NextControlRetry.IsZero() {
			control += " retry=" + p.NextControlRetry.Local().Format(time.RFC3339)
		}
		if p.ControlError != "" {
			control += " " + p.ControlError
		}
		fmt.Printf("  %-12s %-12s control=%t path=%s ready=%v stun=%v lastICE=%s directBytes=%d relayBytes=%d %s %s %s\n", p.Name, p.IP, p.Control, p.Path, p.Candidates, p.STUN, last, p.DirectBytes, p.RelayBytes, p.Reason, p.Diagnostic, control)
	}
}

// Only the desktop that won the instance lock may initialize this setting.
// Attaching to a CLI node must leave the CLI's retry policy alone.
func (d profile) initDesktop() error {
	path := d.path("desktop-reconnect")
	f, err := os.OpenFile(path, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0600)
	if os.IsExist(err) {
		b, err := os.ReadFile(path)
		if err != nil || (string(b) != "on" && string(b) != "off") {
			return errors.New("无法读取 desktop-reconnect，请检查重连设置")
		}
		return nil
	}
	if err != nil {
		return err
	}
	_, err = f.WriteString("on")
	return errors.Join(err, f.Close())
}

func (d profile) up(ctx context.Context, args []string, desktop bool) error {
	if err := d.checkParentLock(); err != nil {
		return err
	}
	f := flag.NewFlagSet("up", flag.ContinueOnError)
	var o network.Options
	o.ProgramVersion = version
	o.CacheDir = string(d)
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
	if e := resourceguard.ValidateListeners(o.UDP, o.Relay, o.STUN); e != nil {
		return e
	}
	var ip netip.Addr
	if *target != "" {
		var e error
		ip, e = netip.ParseAddr(*target)
		if e != nil || o.System {
			return errors.New("-ping 需要用户态模式和有效的虚拟 IPv4 地址")
		}
	}
	admin, e := d.openControl(desktop)
	if e != nil {
		return e
	}
	defer admin.close()
	releaseStop, err := watchRecovery(admin)
	if err != nil {
		return err
	}
	defer releaseStop()
	if err := d.checkParentLock(); err != nil {
		return err
	}
	if o.System {
		lease, err := resourceguard.AcquireSystem(o.TunName)
		if err != nil {
			return err
		}
		defer lease.Close()
	}
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	if desktop {
		// EOF normally releases the tunnel, even if the desktop crashes.
		// Only a previously acknowledged tray action may keep this core.
		go func() {
			_, _ = io.Copy(io.Discard, os.Stdin)
			if !admin.silent.Load() {
				cancel()
			}
		}()
	}
	go func() {
		select {
		case <-admin.stop:
			cancel()
		case <-ctx.Done():
		}
	}()
	o.Update = d.syncRoster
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
			if !d.verifiedDeparture(k.Device.ID(), r) {
				return errors.New("本机不在成员表中，无法确认退网记录")
			}
			if e = d.pinMembership(r); e != nil {
				return e
			}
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
		if e = d.pinMembership(r); e != nil {
			return e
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
	o.ControlRetry = func() (bool, bool) {
		b, err := os.ReadFile(d.path("desktop-reconnect"))
		manual := os.Remove(d.path("desktop-retry")) == nil
		if os.IsNotExist(err) {
			return true, manual
		} // CLI-only profile
		return string(b) == "on", manual
	}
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
	fmt.Printf("Norain %s  %s  %s  tun=%t\n", version, k.Device.Name, n.Tunnel.IP, o.System)
	if warning := k.Device.ExpiryWarning(); warning != "" {
		fmt.Fprintln(os.Stderr, warning)
	}
	t := time.NewTicker(time.Second)
	defer t.Stop()
	defer os.Remove(d.path("status.json"))
	// The issuer of a shared or delegated invitation may be a different
	// member from the listener. Notice atomic roster replacements quickly
	// so that the listener can authorize the new peer on its first dial.
	// Only sample metadata here. The normal one-second read is a fallback
	// for filesystems with coarse timestamps or a missed replacement.
	var changes <-chan time.Time
	var observed os.FileInfo
	if r.Authority != nil {
		watcher := time.NewTicker(100 * time.Millisecond)
		defer watcher.Stop()
		changes = watcher.C
	}
	var lastWarning time.Time
	for {
		var now time.Time
		select {
		case <-ctx.Done():
			return nil
		case e := <-n.Errors():
			return e
		case <-changes:
			info, err := os.Lstat(d.path("network.nri"))
			if err != nil || observed != nil && observed.Size() == info.Size() && observed.ModTime().Equal(info.ModTime()) {
				continue
			}
			if _, err := os.Lstat(d.path("write.lock")); !os.IsNotExist(err) {
				continue
			}
			observed = info
		case now = <-t.C:
		}
		next, e := identity.Read[identity.Roster](d.path("network.nri"))
		if e != nil {
			return e
		}
		if next.Version < r.Version || next.Version == r.Version && !bytes.Equal(next.Signature, r.Signature) {
			return errors.New("运行期间成员表倒退或同版本内容冲突，已停止节点")
		}
		if next.Version > r.Version {
			if e = next.VerifySuccessor(r); e != nil {
				return e
			}
			// The next node may no longer have a route to these members.
			// Deliver a signed removal or dissolution on the existing links.
			if e = n.PublishRoster(next); e != nil {
				// A peer may already have saved and forwarded this same
				// revision, cancelling the node before the ticker noticed it.
				if errors.Is(e, context.Canceled) {
					select {
					case stopped := <-n.Errors():
						return stopped
					case <-ctx.Done():
						return nil
					default:
					}
				}
				fmt.Fprintln(os.Stderr, "成员表已更新，未能全部发送，离线设备需要导入新版名单", e)
			}
			return network.ErrUpdated
		}
		if now.IsZero() {
			continue
		}
		snap := snapshot{now, n.Tunnel.IP, r.Version, n.Status()}
		snap.print()
		if e = identity.Write(d.path("status.json"), snap); e != nil {
			// status.json is a derived display cache. A read lock should
			// never tear down a tunnel, proxy lease or live transfer.
			if now.Sub(lastWarning) >= time.Minute {
				fmt.Fprintln(os.Stderr, "状态缓存写入失败，将于下次刷新重试", e)
				lastWarning = now
			}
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
