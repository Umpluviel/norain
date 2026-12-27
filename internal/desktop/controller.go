// Package desktop owns the native window's isolated client and proxy jobs.
// UI adapters serialize commands. Services run independently until stopped.
package desktop

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"norain.local/norain/internal/app"
	"norain.local/norain/internal/nrp"
	"norain.local/norain/internal/routing"
)

const profileProtocol = "HY2 / Trojan 配置"

type input struct {
	OutboundInterface                                                                               string
	Scope, TTL, Queue                                                                               string
	Decision                                                                                        panelRow
	Selected                                                                                        memberRow
	MemberName, MemberNote                                                                          string
	systemProxy                                                                                     bool
	useBackup                                                                                       bool
	backupHome, backupExit, failAfter, recoverAfter                                                 string
	profileCA, profilePassword                                                                      string
	Home, Locator, Port, Endpoint, Listen, Allow, Protocol, Config                                  string
	Bind, Device, Member, InviteFile, InvitePort, Peer, Limit, Paths, Task, Grant, Page, ExitPolicy string
}
type view struct {
	Routing                                                  string
	Mine, Decisions                                          []panelRow
	MineHint, DecisionHint                                   string
	ManagedClient                                            bool
	Members                                                  []memberRow
	PairStatus                                               string
	MemberHint                                               string
	SystemProxy, ForwardOwned                                bool
	Tasks, Grants                                            []panelRow
	Mode, Summary                                            string
	Node, Forward, Carrier, Upload, Download, Detail, Notice string
	UpRate, DownRate                                         float64
	Owned                                                    bool
}

var protocols = []string{"NRP / TCP", "NRP / QUIC", "NRP / Auto", "NRP / QUIC + UDP", "HTTPS", "HTTP", "SOCKS5"}

func initial(home, config string) input {
	return input{Home: home, Port: "0", Endpoint: "S1", Listen: "1080", Protocol: protocols[0], Config: config}
}

type job struct {
	cancel  context.CancelFunc
	done    chan error
	address string
}

func (j *job) reap() error {
	if j.done != nil {
		select {
		case err := <-j.done:
			j.cancel()
			*j = job{}
			return err
		default:
		}
	}
	return nil
}
func (j *job) start(parent context.Context, serve func(context.Context, func(string)) error) error {
	if j.done != nil {
		return errors.New("ALREADY_RUNNING")
	}
	if parent == nil {
		parent = context.Background()
	}
	ctx, cancel := context.WithCancel(parent)
	done := make(chan error, 1)
	ready := make(chan string, 1)
	go func() { done <- serve(ctx, func(addr string) { ready <- addr }) }()
	j.cancel, j.done = cancel, done
	select {
	case addr := <-ready:
		j.address = addr
		return nil
	case err := <-done:
		cancel()
		*j = job{}
		if err == nil {
			return errors.New("NOT_RUNNING")
		}
		return err
	case <-time.After(12 * time.Second):
		cancel()
		return errors.New("CONTROL_TIMEOUT")
	}
}
func (j *job) stop() error {
	if j.done == nil {
		return nil
	}
	j.cancel()
	select {
	case err := <-j.done:
		*j = job{}
		if err == context.Canceled {
			return nil
		}
		return err
	case <-time.After(12 * time.Second):
		return errors.New("CONTROL_TIMEOUT")
	}
}

type controller struct {
	nodeInterface, runningInterface                      string
	runningSystemProxy                                   bool
	preview, runningProfile, runningPair, runningRouting *app.DesktopForwardPlan
	lifetime                                             context.Context
	node, forward, invite                                job
	home, notice, detail                                 string
	previous                                             counters
}

func (c *controller) close() error {
	return errors.Join(c.invite.stop(), c.forward.stop(), c.node.stop())
}
func (c *controller) owned() bool {
	return c.node.done != nil || c.forward.done != nil || c.invite.done != nil
}

func port(text string) (int, error) {
	n, e := strconv.ParseUint(text, 10, 16)
	if e != nil || strconv.FormatUint(n, 10) != text {
		return 0, errors.New("INVALID_PORT")
	}
	return int(n), nil
}
func (f input) forwardOptions() (map[string]string, error) {
	opts, err := f.applicationOptions()
	if err == nil && f.systemProxy {
		opts["--system-proxy"] = "true"
	}
	return opts, err
}
func (f input) applicationOptions() (map[string]string, error) {
	if f.OutboundInterface != "" && f.Protocol != protocols[0] {
		return nil, errors.New("BOUND_INTERFACE_REQUIRES_TCP")
	}
	if f.useBackup && (f.Protocol != protocols[0] || f.backupExit == "" || f.failAfter == "" || f.recoverAfter == "") {
		return nil, errors.New("INVALID_EXIT_PAIR")
	}
	if _, err := port(f.Listen); err != nil {
		return nil, err
	}
	if f.Protocol == profileProtocol {
		if f.Config == "" {
			return nil, errors.New("INVALID_PROXY_PROFILE")
		}
		opts := map[string]string{"--profile": f.Config, "--listen": net.JoinHostPort(nrp.Host, f.Listen)}
		if f.Home != "" {
			opts["--home"] = f.Home
		}
		if f.profileCA != "" {
			opts["--ca"] = f.profileCA
		}
		return opts, nil
	}
	if f.Allow == "" || f.Endpoint == "" {
		return nil, errors.New("MISSING_TARGET")
	}
	opts := map[string]string{"--home": f.Home, "--listen": net.JoinHostPort(nrp.Host, f.Listen), "--allow": f.Allow, "--endpoint": f.Endpoint, "--protocol": "nrp"}
	if f.OutboundInterface != "" {
		opts["--bind-interface"] = f.OutboundInterface
	}
	switch f.Protocol {
	case protocols[0]:
		opts["--transport"] = "tcp"
		if f.useBackup {
			opts["--on-failure"] = "backup"
			opts["--backup-exit"] = f.backupExit
			if f.backupHome != "" {
				opts["--backup-home"] = f.backupHome
			}
			opts["--fail-after"] = f.failAfter
			opts["--recover-after"] = f.recoverAfter
		}
	case protocols[1]:
		opts["--transport"] = "quic"
	case protocols[2]:
		opts["--transport"] = "auto"
	case protocols[3]:
		opts["--transport"] = "quic"
		opts["--udp"] = "true"
	case "HTTP", "HTTPS", "SOCKS5":
		opts["--protocol"] = strings.ToLower(f.Protocol)
	default:
		return nil, errors.New("UNSUPPORTED")
	}
	if f.Config != "" {
		opts["--config"] = f.Config
	}
	return opts, nil
}
func (c *controller) startNode(f input) error {
	p, err := port(f.Port)
	if err != nil {
		return err
	}
	n, err := app.DesktopClient(f.Home, "mesh")
	if err != nil {
		return err
	}
	if err = n.BindOutboundInterface(f.OutboundInterface); err != nil {
		return err
	}
	err = c.node.start(c.lifetime, func(ctx context.Context, ready func(string)) error {
		bind := nrp.Host
		if f.Bind == "0.0.0.0" {
			bind = f.Bind
		}
		return nrp.ServeHost(ctx, n, bind, p, func(a nrp.Address) { ready(net.JoinHostPort(a.Host, strconv.Itoa(a.Port))) })
	})
	if err == nil {
		c.nodeInterface = f.OutboundInterface
	}
	return err
}

// publicConnect authenticates an explicitly selected static exit without the
// reverse callback used by directory registration. It never grants access.
func (c *controller) publicConnect(f input, n *nrp.Node) (string, error) {
	a, err := validLocator(f.Locator)
	if err != nil || !routing.PublicTarget(net.JoinHostPort(a.Host, strconv.Itoa(a.Port))) || net.ParseIP(a.Host) == nil {
		return "", errors.New("PUBLIC_EXIT_ADDRESS_REQUIRED")
	}
	if f.Protocol != protocols[0] {
		return "", errors.New("BOUND_INTERFACE_REQUIRES_TCP")
	}
	if c.node.done != nil && c.nodeInterface != f.OutboundInterface {
		return "", errors.New("OUTBOUND_INTERFACE_CHANGED")
	}
	if err = n.BindOutboundInterface(f.OutboundInterface); err != nil {
		return "", err
	}
	conn, err := n.DialHost(a.Device, a.Host, a.Port)
	if err != nil {
		return "", err
	}
	state, source := conn.ConnectionState(), conn.NetConn().LocalAddr().String()
	conn.Close()
	if len(state.PeerCertificates) == 0 {
		return "", errors.New("IDENTITY_MISMATCH")
	}
	role, err := nrp.CertRole(state.PeerCertificates[0])
	if err != nil || role != "server" {
		return "", errors.New("IDENTITY_MISMATCH")
	}
	if _, err = n.AddStaticPeer(f.Locator); err != nil {
		return "", err
	}
	started := c.node.done == nil
	if started {
		if err = c.startNode(f); err != nil {
			return "", err
		}
	}
	x, err := nrp.NewExitClient(n, a.Device, "tcp")
	if err != nil {
		if started {
			_ = c.node.stop()
		}
		return "", err
	}
	defer x.Close()
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	caps, err := x.Capabilities(ctx)
	if err == nil && !caps.TCP {
		err = errors.New("EXIT_TCP_DISABLED")
	}
	if err != nil {
		if started {
			_ = c.node.stop()
		}
		return "", err
	}
	grant := "已授权，可预览并启动代理"
	if err = x.CheckTCPExit(ctx); err != nil {
		if err.Error() != "GRANT_REQUIRED" {
			if started {
				_ = c.node.stop()
			}
			return "", err
		}
		grant = "尚未授权，请到传输页申请 TCP 出口"
	}
	c.detail = "公网出口 " + f.Locator + "\nTLS 1.3 · 服务器身份已核验 · 来源 " + source + "\n" + grant
	return "公网连接成功 · " + interfaceLabel(f.OutboundInterface) + " · " + grant, nil
}
func validLocator(s string) (nrp.Address, error) {
	a, e := nrp.ParseAddress(s)
	if e != nil || strings.HasPrefix(s, "-") || strings.ContainsAny(s, "\r\n\t /\\") {
		return nrp.Address{}, errors.New("INVALID_ADDRESS")
	}
	return a, nil
}

func (c *controller) act(action string, f input) (string, error) {
	if c.node.done != nil && c.nodeInterface != f.OutboundInterface && (action == "connect" || action == "publicConnect" || action == "plan" || action == "proxy") {
		return "", errors.New("OUTBOUND_INTERFACE_CHANGED")
	}
	if action == "recoverProxy" {
		if c.forward.done != nil {
			return "", errors.New("SYSTEM_PROXY_BUSY")
		}
		_, err := app.Execute("C1", []string{"proxy", "recover", "--yes"})
		return "已检查系统代理，当前没有待恢复的 Norain 设置", err
	}
	if action == "disconnect" {
		if !c.owned() {
			return "", errors.New("NOT_OWNED")
		}
		return "本窗口的代理和节点已停止", c.close()
	}
	if action == "stopProxy" {
		if c.forward.done == nil {
			return "", errors.New("NOT_OWNED")
		}
		text := "本窗口的代理已停止"
		if c.runningSystemProxy {
			text += "，已完成系统代理恢复检查"
		}
		return text, c.forward.stop()
	}
	if action == "create" || action == "join" || action == "invite" || action == "host" || action == "cancelInvite" || strings.HasPrefix(action, "permissions:") || strings.HasPrefix(action, "members:") || strings.HasPrefix(action, "files:") {
		return c.panelAction(action, f)
	}
	module := "mesh"
	if action == "proxy" || action == "plan" {
		module = "proxy"
	}
	var n *nrp.Node
	var err error
	if f.Protocol != profileProtocol || module != "proxy" {
		n, err = app.DesktopClient(f.Home, module)
		if err != nil {
			return "", err
		}
	}
	switch action {
	case "publicConnect":
		return c.publicConnect(f, n)
	case "start":
		if err = c.startNode(f); err != nil {
			return "", err
		}
		return "节点已启动  " + n.Device + "   " + c.node.address, nil
	case "connect":
		a, err := validLocator(f.Locator)
		if err != nil {
			return "", err
		}
		// Existing user-managed clients may be inspected but not taken over.
		started := c.node.done == nil
		if started {
			if err = c.startNode(f); err != nil {
				return "", err
			}
		}
		if _, err = app.DesktopRPC(f.Home, "connect", f.Locator); err != nil {
			if started {
				_ = c.node.stop()
			}
			return "", err
		}
		return n.Device + " 已向 " + a.Device + " 注册", nil
	case "peers", "save", "remove":
		args := []string{"peer", "list"}
		if action != "peers" {
			id, _, _ := strings.Cut(f.Locator, "@")
			if !nrp.ValidDeviceID(id) || strings.HasPrefix(id, "-") {
				return "", errors.New("INVALID_ADDRESS")
			}
			args = []string{"peer", "remove", id}
			if action == "save" {
				if _, err := validLocator(f.Locator); err != nil {
					return "", err
				}
				args = []string{"peer", "add", f.Locator}
			}
		}
		res, err := app.Execute("C1", append(args, "--home", f.Home))
		if err != nil {
			return "", err
		}
		list, _ := res["peers"].([]nrp.Address)
		rows := []string{fmt.Sprintf("%s   ·   %d 个静态节点", n.Device, len(list))}
		for _, a := range list {
			rows = append(rows, a.Device+"@"+net.JoinHostPort(a.Host, strconv.Itoa(a.Port)))
		}
		c.detail = strings.Join(rows, "\n")
		return map[string]string{"peers": "已读取静态节点", "save": "静态节点已保存", "remove": "节点列表已更新"}[action], nil
	case "probe":
		id, _, _ := strings.Cut(f.Locator, "@")
		if !nrp.ValidDeviceID(id) {
			return "", errors.New("INVALID_ADDRESS")
		}
		start := time.Now()
		rep, err := app.DesktopRPC(f.Home, "probe", id)
		if err != nil {
			return "", err
		}
		return fmt.Sprintf("%s   %v   ·   %v   ·   状态请求 %d ms", id, rep["path"], rep["tls"], time.Since(start).Milliseconds()), nil
	case "proxy", "plan":
		if action == "plan" {
			c.preview = nil
		}
		opts, err := f.forwardOptions()
		if err != nil {
			return "", err
		}
		args := []string{"proxy", "forward", "--dry-run"}
		for _, key := range []string{"--home", "--config", "--protocol", "--transport", "--listen", "--endpoint", "--allow", "--profile", "--ca", "--on-failure", "--backup-exit", "--backup-home", "--fail-after", "--recover-after", "--bind-interface"} {
			if v := opts[key]; v != "" {
				args = append(args, key, v)
			}
		}
		if f.systemProxy {
			args = append(args, "--system-proxy")
		}
		if opts["--udp"] == "true" {
			args = append(args, "--udp")
		}
		if _, err = app.Execute("C1", args); err != nil {
			return "", err
		}
		plan, err := app.PlanDesktopForward(opts)
		if err != nil {
			return "", err
		}
		if action == "plan" {
			c.preview = plan
			mode := "仅应用代理"
			if f.systemProxy {
				mode = "将修改 Windows 系统代理"
			}
			return "校验通过   " + mode + "   ·   " + f.Protocol + "   ·   " + plan.Preview, nil
		}
		if !c.preview.Matches(plan) {
			return "", errors.New("PREVIEW_CHANGED")
		}
		// The displayed plan has its own counters. A later run needs a fresh preview.
		selected := c.preview
		c.preview = nil
		serve := selected.Serve
		if f.Protocol == profileProtocol {
			password := f.profilePassword
			serve = func(ctx context.Context, ready func(string)) error {
				return selected.ServeProfile(ctx, password, ready)
			}
		}
		if err = c.forward.start(c.lifetime, serve); err != nil {
			return "", err
		}
		c.runningInterface = f.OutboundInterface
		if f.Protocol == profileProtocol {
			c.runningProfile = selected
		} else {
			c.runningProfile = nil
		}
		c.runningPair = nil
		c.runningRouting = selected
		if f.useBackup {
			c.runningPair = selected
		}
		c.runningSystemProxy = f.systemProxy
		if c.runningSystemProxy {
			return "当前用户的 Windows 系统代理已启用   " + c.forward.address + "   ·   停止代理时恢复", nil
		}
		return "代理正在监听 " + c.forward.address + "   ·   未修改系统代理", nil
	}
	return "", errors.New("INVALID_ARGUMENT")
}

func message(err error) string {
	if os.IsNotExist(err) {
		return "请指定已签发的客户端身份目录，并检查配置文件路径"
	}
	code := strings.SplitN(strings.SplitN(err.Error(), "\n", 2)[0], ":", 2)[0]
	hint := map[string]string{
		"PUBLIC_EXIT_ADDRESS_REQUIRED":   "公网连接需填写 设备名@公网数字IP:端口；私网组网请使用组网注册",
		"OUTBOUND_INTERFACE_UNAVAILABLE": "所选网卡不存在、已离线或没有匹配地址，请断开后重新选择",
		"OUTBOUND_INTERFACE_AMBIGUOUS":   "所选网卡有多个可用来源地址，无法确定出站地址",
		"OUTBOUND_INTERFACE_CHANGED":     "节点正在使用另一网卡，请先断开，再选择网卡并重新连接",
		"BOUND_INTERFACE_REQUIRES_TCP":   "选择网卡时请使用 NRP / TCP；其他协议请切回默认选路",
		"BOUND_PEER_REQUIRES_NUMERIC_IP": "固定网卡的公网出口必须填写数字 IP，不能使用域名",
		"EXIT_TCP_DISABLED":              "服务器已认证，但尚未启用 TCP 出口策略",
		"APPLICATION_REQUIRED":           "请填写配置中已有的应用标签，再解释对应规则",
		"INVALID_CONFIG":                 "分流配置无效，请核对预设出口、应用 PID、规则和 DNS 地址",
		"INVALID_EXIT_PAIR":              "主备出口需要 NRP / TCP、不同的主备设备名和 1–3600 秒等待时间",
		"MEMBER_REMOVED":                 "该设备已移出，请刷新后重新邀请",
		"STALE_GENERATION":               "设备身份已变化，请重新选择并核对指纹",
		"INVALID_STATE":                  "当前成员状态不允许此操作，请刷新后重试",
		"SYSTEM_PROXY_UNCONFIRMED":       "Windows 未确认本次代理，已恢复设置。请取消系统代理选项，改用应用代理",
		"SYSTEM_PROXY_CONFLICT":          "已有系统代理或自动配置脚本，保留原设置。请取消系统代理选项后重试",
		"SYSTEM_PROXY_BUSY":              "请先停止正在管理系统代理的实例",
		"SYSTEM_PROXY_PENDING":           "检测到待恢复的系统代理设置，请先点“恢复系统代理”",
		"SYSTEM_PROXY_CHANGED":           "其他程序已修改系统代理，已保留更改。请核对 Windows 代理设置",
		"SYSTEM_PROXY_GUARD":             "代理恢复进程不可用，已停止启动或运行。请核对系统代理设置",
		"SYSTEM_PROXY_RECOVERY":          "无法确认已恢复。请点“恢复系统代理”并检查 Windows 设置",
		"INVALID_LEGACY_CONFIG":          "请选择 Norain 2.6 客户端的 cfg.toml，核对代理和分流字段",
		"LEGACY_NOT_FOUND":               "无法读取旧版客户端文件，请选择 cfg.toml",
		"INVALID_PROXY_PROFILE":          "请先迁移 2.6 配置或选择有效的新版代理配置",
		"CREDENTIAL_REQUIRED":            "请在设置中输入出口密码，密码只在本次启动使用",
		"CA_REQUIRED":                    "此配置要求验证自定义证书，请先在设置中选择 CA 文件",
		"INVALID_CA":                     "无法读取有效的 CA 证书，请重新选择",
		"INVALID_ADDRESS":                "请输入 设备名@主机:端口，例如 S1@127.0.0.1:39101",
		"INVALID_PORT":                   "端口范围为 0 至 65535，0 表示自动分配",
		"ALREADY_EXISTS":                 "目录、邀请文件或设备名已存在，请使用新名称",
		"INVITE_EXPIRED":                 "邀请已过期，请重新邀请",
		"INVALID_INVITE":                 "邀请已失效，请向网络所有者索取新邀请",
		"MISSING_TARGET":                 "请填写出口与允许的目标地址及端口",
		"DISK_FULL":                      "接收端空间不足，释放空间后请核对任务并继续",
		"ALREADY_RUNNING":                "本窗口已启动该服务，请先停止再修改设置",
		"NOT_OWNED":                      "本窗口没有启动该服务，外部服务不会被停止",
		"NOT_RUNNING":                    "请先启动客户端节点",
		"INVALID_ARGUMENT":               "请核对地址、协议与允许列表",
		"LOCAL_CONFLICT":                 "端口或身份目录已占用，请检查其他进程",
		"GRANT_REQUIRED":                 "请先向出口节点申请授权",
		"MODULE_DISABLED":                "对应模块已关闭，请检查模块配置",
		"IDENTITY_MISMATCH":              "请选择客户端身份并核对目标设备",
		"TARGET_UNAVAILABLE":             "目标节点不可达，请检查地址与服务状态",
		"POLICY_DENIED":                  "当前操作被策略拒绝",
		"PREVIEW_CHANGED":                "设置未预览或已变化，请重新预览再启动",
		"HOME_BUSY":                      "请先断开本窗口的服务，再切换身份目录",
	}[code]
	if hint != "" {
		return hint + "  ·  " + code
	}
	if len(code) > 48 || strings.Trim(code, "ABCDEFGHIJKLMNOPQRSTUVWXYZ_0123456789") != "" {
		return "操作失败，请核对客户端身份、权限与设置"
	}
	return "操作失败  ·  " + code
}

type counters struct {
	at             time.Time
	sent, received uint64
	instance       string
}

func rate(n float64) string {
	if n < 0 {
		return "—"
	}
	if n >= 1048576 {
		return fmt.Sprintf("%.2f MiB/s", n/1048576)
	}
	if n >= 1024 {
		return fmt.Sprintf("%.1f KiB/s", n/1024)
	}
	return fmt.Sprintf("%.0f B/s", n)
}
func (c *controller) update(action string, f input) view {
	inviting := c.invite.done != nil
	if err := errors.Join(c.node.reap(), c.forward.reap(), c.invite.reap()); err != nil {
		c.notice = message(err)
	} else if inviting && c.invite.done == nil {
		c.notice = "已签发设备身份，请在新设备上启动节点"
	}
	home, err := filepath.Abs(f.Home)
	if f.Home == "" || err != nil {
		home = ""
	}
	if c.home != home {
		if c.owned() {
			if action != "disconnect" && action != "stopProxy" {
				c.notice = message(errors.New("HOME_BUSY"))
				action = "refresh"
			}
			home = c.home
		} else {
			c.previous = counters{}
			c.home = home
			c.preview = nil
			c.detail = ""
			c.notice = ""
		}
	}
	f.Home = home
	standalone := action == "recoverProxy" || f.Protocol == profileProtocol && (action == "plan" || action == "proxy") || action == "stopProxy" || action == "disconnect"
	if action != "refresh" && (home != "" || standalone) && !strings.HasPrefix(action, "mode:") {
		c.notice, err = c.act(action, f)
		if err != nil {
			c.notice = message(err)
		}
	}
	v := view{Mode: "both", Summary: summary("both", nil), Node: "未选择客户端身份", Forward: "—", Carrier: "—", Notice: c.notice, Detail: c.detail, Owned: c.owned(), UpRate: -1, DownRate: -1, Upload: "—", Download: "—", Routing: "最近连接：暂无分流记录"}
	if c.forward.address == "" {
		c.runningRouting = nil
	}
	if r := c.runningRouting.RoutingSnapshot(); r != nil {
		exit := r.ActualExit
		if exit == "" {
			exit = "未确认"
		}
		v.Routing = fmt.Sprintf("最近 %s %s · %s · 出口 %s\nDNS %s · 规则 %s/%d", r.Application, r.Action, r.State, exit, r.DNS, r.Source, r.Rule)
	}
	v.ForwardOwned = c.forward.done != nil
	v.SystemProxy = v.ForwardOwned && c.runningSystemProxy
	if c.forward.done == nil {
		c.runningPair = nil
		c.runningSystemProxy = false
		c.runningProfile = nil
	}
	if c.runningProfile != nil {
		carrier, sent, received, active, last := c.runningProfile.ProfileStats()
		v.Forward = fmt.Sprintf("运行中   %s   ·   %d 会话", c.forward.address, active)
		v.Carrier = strings.ToUpper(carrier)
		if last != "" {
			v.Forward += "   " + last
		}
		v.Summary = fmt.Sprintf("应用代理    发 %d B    收 %d B", sent, received)
		c.updateRates(&v, sent, received)
	}
	if home == "" {
		return v
	}
	n, err := nrp.Load(home)
	if err != nil {
		if c.runningProfile != nil || f.Protocol == profileProtocol {
			v.Node = "独立应用代理 · 未加入设备网络"
			return v
		}
		v.Node = message(err)
		return v
	}
	role := "C1"
	if n.IsServer() {
		role = "S1"
	}
	if _, err = app.Execute(role, []string{"gui", "--dry-run", "--home", home}); err != nil {
		v.Node = message(err)
		return v
	}
	if f.Page == "permissions" {
		loadPermissions(&v, n, role, f)
	}
	if f.Page == "members" {
		v.Members, v.MemberHint = memberRows(n, c.node.done != nil)
	}
	if selected, ok := strings.CutPrefix(action, "mode:"); ok {
		if err = changeMode(home, selected); err != nil {
			v.Notice = "无法保存显示偏好"
		} else {
			v.Notice = "流量口径已保存"
		}
	}
	v.Mode = readMode(home)
	if c.runningProfile == nil {
		v.Summary = summary(v.Mode, nil)
	}
	rep, err := app.Execute(role, []string{"monitor", "overview", "--home", home})
	if err != nil {
		v.Node = message(err)
		return v
	}
	if c.runningProfile == nil {
		v.Summary = summary(v.Mode, rep["accounting"])
	}
	node, _ := rep["nrp"].(map[string]any)
	state := map[any]string{"stopped": "未启动", "unknown": "状态未知", "running": "运行中"}
	v.Node = n.Device + "   ·   " + state[node["state"]]
	if node["isolated"] == true {
		v.Node += "   ·   已隔离"
	}
	if f.Page == "files" {
		v.Tasks, v.Grants = panelRows(role, home)
	}
	if n.IsServer() {
		if c.node.done != nil {
			v.Node += "   ·   " + c.node.address
		} else {
			v.Node += "   ·   服务端只读"
		}
		return v
	}
	if node["state"] == "running" {
		if c.node.address != "" {
			v.Node += "   " + c.node.address
			v.Node += "\n出站 " + interfaceLabel(c.nodeInterface)
		} else {
			v.Node += "   ·   外部启动"
		}
		if r, e := app.DesktopRPC(home, "peers", ""); e == nil {
			var names []string
			list, _ := r["locators"].([]any)
			for _, raw := range list {
				a, _ := raw.(map[string]any)
				if id, _ := a["device"].(string); nrp.ValidDeviceID(id) {
					names = append(names, id)
				}
			}
			if len(names) > 0 {
				v.Node += "   ·   目录 " + strings.Join(names, ", ")
			}
		}
	}
	if c.runningProfile != nil {
		return v
	}
	var forward struct {
		State     string
		Active    *uint64
		Sent      *uint64 `json:"bytes_sent"`
		Received  *uint64 `json:"bytes_received"`
		LastError string  `json:"last_error"`
		Paths     []struct {
			Path, Transport string
			Active          uint64
		}
	}
	b, _ := json.Marshal(rep["forward"])
	_ = json.Unmarshal(b, &forward)
	v.Forward = state[forward.State]
	if forward.State == "running" {
		if c.forward.address != "" {
			v.Forward += "   " + c.forward.address
			v.Forward += " · " + interfaceLabel(c.runningInterface)
		} else {
			v.Forward += "   ·   外部启动"
		}
		if forward.Active != nil {
			v.Forward += fmt.Sprintf("   ·   %d 会话", *forward.Active)
		}
		if forward.LastError != "" {
			v.Forward += "   " + forward.LastError
		}
		for _, p := range forward.Paths {
			if p.Active > 0 {
				v.Carrier = strings.ToUpper(p.Path + " " + p.Transport)
			}
		}
	}
	if pair := c.runningPair.ExitSelection(); pair != nil {
		v.PairStatus, v.Carrier = pairDisplay(pair)
	}
	if forward.Sent != nil && forward.Received != nil && v.Mode != "exit" && c.forward.address != "" {
		c.updateRates(&v, *forward.Sent, *forward.Received)
	} else {
		c.previous = counters{}
	}
	return v
}
func (c *controller) updateRates(v *view, sent, received uint64) {
	now := counters{time.Now(), sent, received, c.forward.address}
	old := c.previous
	if age := now.at.Sub(old.at).Seconds(); age > 0.1 && age < 15 && old.instance == now.instance && now.sent >= old.sent && now.received >= old.received {
		v.UpRate = float64(now.sent-old.sent) / age
		v.DownRate = float64(now.received-old.received) / age
		v.Upload, v.Download = rate(v.UpRate), rate(v.DownRate)
	}
	c.previous = now
}

func pairDisplay(s *app.ExitSelection) (string, string) {
	state := map[string]string{"checking": "检查中", "primary": "主出口", "waiting": "等待切换", "backup": "备用出口", "recovering": "等待回切", "blocked": "已阻断"}[s.State]
	reason := strings.TrimPrefix(s.Reason, "BACKUP_")
	hint := map[string]string{"POLICY_DENIED": "策略拒绝", "GRANT_REQUIRED": "需要授权", "EXIT_OFFLINE": "出口离线", "EXIT_HANDSHAKE_FAILED": "无法确认连接或证书", "IDENTITY_MISMATCH": "身份不符", "LOCAL_NODE_UNAVAILABLE": "本机节点不可用", "CONTROL_UNAVAILABLE": "控制连接异常", "INCOMPATIBLE": "请升级出口程序"}[reason]
	if strings.HasPrefix(s.Reason, "BACKUP_") {
		hint = "备用端" + hint
	}
	label := strings.TrimSpace(state + " " + s.Selected)
	return fmt.Sprintf("新连接 · %s    已切换 %d 次\n%s", label, s.Switches, hint), label
}
