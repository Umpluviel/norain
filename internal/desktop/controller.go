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
)

type input struct{ Home, Locator, Port, Endpoint, Listen, Allow, Protocol, Config string }
type view struct {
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
		if errors.Is(err, context.Canceled) {
			return nil
		}
		return err
	case <-time.After(12 * time.Second):
		return errors.New("CONTROL_TIMEOUT")
	}
}

type controller struct {
	preview              *app.DesktopForwardPlan
	lifetime             context.Context
	node, forward        job
	home, notice, detail string
	previous             counters
}

func (c *controller) close() error {
	return errors.Join(c.forward.stop(), c.node.stop())
}
func (c *controller) owned() bool { return c.node.done != nil || c.forward.done != nil }

func port(text string) (int, error) {
	n, e := strconv.ParseUint(text, 10, 16)
	if e != nil || strconv.FormatUint(n, 10) != text {
		return 0, errors.New("INVALID_PORT")
	}
	return int(n), nil
}
func (f input) forwardOptions() (map[string]string, error) {
	if _, err := port(f.Listen); err != nil {
		return nil, err
	}
	if f.Allow == "" || f.Endpoint == "" {
		return nil, errors.New("MISSING_TARGET")
	}
	opts := map[string]string{"--home": f.Home, "--listen": net.JoinHostPort(nrp.Host, f.Listen), "--allow": f.Allow, "--endpoint": f.Endpoint, "--protocol": "nrp"}
	switch f.Protocol {
	case protocols[0]:
		opts["--transport"] = "tcp"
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
	return c.node.start(c.lifetime, func(ctx context.Context, ready func(string)) error {
		return nrp.ServeHost(ctx, n, nrp.Host, p, func(a nrp.Address) { ready(net.JoinHostPort(a.Host, strconv.Itoa(a.Port))) })
	})
}
func validLocator(s string) (nrp.Address, error) {
	a, e := nrp.ParseAddress(s)
	if e != nil || strings.HasPrefix(s, "-") || strings.ContainsAny(s, "\r\n\t /\\") {
		return nrp.Address{}, errors.New("INVALID_ADDRESS")
	}
	return a, nil
}

func (c *controller) act(action string, f input) (string, error) {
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
		return "本窗口的代理已停止", c.forward.stop()
	}
	module := "mesh"
	if action == "proxy" || action == "plan" {
		module = "proxy"
	}
	n, err := app.DesktopClient(f.Home, module)
	if err != nil {
		return "", err
	}
	switch action {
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
		for _, key := range []string{"--home", "--config", "--protocol", "--transport", "--listen", "--endpoint", "--allow"} {
			if v := opts[key]; v != "" {
				args = append(args, key, v)
			}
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
			return "校验通过   " + f.Protocol + "   ·   " + plan.Preview, nil
		}
		if !c.preview.Matches(plan) {
			return "", errors.New("PREVIEW_CHANGED")
		}
		// The displayed plan has its own counters. A later run needs a fresh preview.
		selected := c.preview
		c.preview = nil
		if err = c.forward.start(c.lifetime, selected.Serve); err != nil {
			return "", err
		}
		return "代理正在监听 " + c.forward.address + "   ·   未修改系统代理", nil
	}
	return "", errors.New("INVALID_ARGUMENT")
}

func message(err error) string {
	if os.IsNotExist(err) {
		return "请指定已签发的客户端身份目录，并检查配置文件路径"
	}
	code := strings.SplitN(err.Error(), ":", 2)[0]
	hint := map[string]string{
		"INVALID_ADDRESS":    "请输入 设备名@主机:端口，例如 S1@127.0.0.1:39101",
		"INVALID_PORT":       "端口范围为 0 至 65535，0 表示自动分配",
		"MISSING_TARGET":     "请填写出口与允许的目标地址及端口",
		"ALREADY_RUNNING":    "本窗口已启动该服务，请先停止再修改设置",
		"NOT_OWNED":          "本窗口没有启动该服务，外部服务不会被停止",
		"NOT_RUNNING":        "请先启动客户端节点",
		"INVALID_ARGUMENT":   "请核对地址、协议与允许列表",
		"LOCAL_CONFLICT":     "端口或身份目录已占用，请检查其他进程",
		"GRANT_REQUIRED":     "请先向出口节点申请授权",
		"MODULE_DISABLED":    "对应模块已关闭，请检查模块配置",
		"IDENTITY_MISMATCH":  "请选择客户端身份并核对目标设备",
		"TARGET_UNAVAILABLE": "目标节点不可达，请检查地址与服务状态",
		"POLICY_DENIED":      "当前操作被策略拒绝",
		"PREVIEW_CHANGED":    "设置未预览或已变化，请重新预览再启动",
		"HOME_BUSY":          "请先断开本窗口的服务，再切换身份目录",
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
	if err := errors.Join(c.node.reap(), c.forward.reap()); err != nil {
		c.notice = message(err)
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
	if action != "refresh" && home != "" && !strings.HasPrefix(action, "mode:") {
		c.notice, err = c.act(action, f)
		if err != nil {
			c.notice = message(err)
		}
	}
	v := view{Mode: "both", Summary: summary("both", nil), Node: "未选择客户端身份", Forward: "—", Carrier: "—", Notice: c.notice, Detail: c.detail, Owned: c.owned(), UpRate: -1, DownRate: -1, Upload: "—", Download: "—"}
	if home == "" {
		return v
	}
	n, err := nrp.Load(home)
	if err != nil {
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
	if selected, ok := strings.CutPrefix(action, "mode:"); ok {
		if err = changeMode(home, selected); err != nil {
			v.Notice = "无法保存显示偏好"
		} else {
			v.Notice = "流量口径已保存"
		}
	}
	v.Mode = readMode(home)
	v.Summary = summary(v.Mode, nil)
	rep, err := app.Execute(role, []string{"monitor", "overview", "--home", home})
	if err != nil {
		v.Node = message(err)
		return v
	}
	v.Summary = summary(v.Mode, rep["accounting"])
	node, _ := rep["nrp"].(map[string]any)
	state := map[any]string{"stopped": "未启动", "unknown": "状态未知", "running": "运行中"}
	v.Node = n.Device + "   ·   " + state[node["state"]]
	if node["isolated"] == true {
		v.Node += "   ·   已隔离"
	}
	if n.IsServer() {
		v.Node += "   ·   服务端只读"
		return v
	}
	if node["state"] == "running" {
		if c.node.address != "" {
			v.Node += "   " + c.node.address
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
	if forward.Sent != nil && forward.Received != nil && v.Mode != "exit" && c.forward.address != "" {
		now := counters{time.Now(), *forward.Sent, *forward.Received, c.forward.address}
		old := c.previous
		if age := now.at.Sub(old.at).Seconds(); age > 0.1 && age < 15 && old.instance == now.instance && now.sent >= old.sent && now.received >= old.received {
			v.UpRate = float64(now.sent-old.sent) / age
			v.DownRate = float64(now.received-old.received) / age
			v.Upload, v.Download = rate(v.UpRate), rate(v.DownRate)
		}
		c.previous = now
	} else {
		c.previous = counters{}
	}
	return v
}
