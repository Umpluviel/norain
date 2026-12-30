package main

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/subtle"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"norain.local/norain/internal/app"
	"norain.local/norain/internal/identity"
	"norain.local/norain/internal/instancelock"
	"norain.local/norain/internal/proxy"
)

type endpoint struct {
	Addr, Token      string
	PID              int    `json:",omitempty"`
	DesktopAPI       int    `json:",omitempty"`
	CoreVersion      string `json:",omitempty"`
	DesktopHost      bool   `json:",omitempty"`
	DesktopReconnect bool   `json:",omitempty"`
	PhysicalSockets  bool   `json:",omitempty"`
}
type admin struct {
	endpoint
	d      profile
	lock   *os.File
	srv    *http.Server
	active atomic.Pointer[app.Runtime]
	silent atomic.Bool
	stop   chan struct{}
	once   sync.Once
}

func (d profile) readEndpoint() (endpoint, error) {
	path := d.path("control.key")
	info, err := os.Lstat(path)
	if err != nil {
		return endpoint{}, err
	}
	if !info.Mode().IsRegular() || info.Size() > 4096 {
		return endpoint{}, errors.New("本机控制文件 control.key 类型或大小异常")
	}
	ep, err := identity.Read[endpoint](path)
	if errors.Is(err, os.ErrNotExist) {
		// The owner can retire the endpoint between Lstat and ReadFile.
		return endpoint{}, err
	}
	if err != nil || !ep.valid() {
		return endpoint{}, errors.New("本机控制文件 control.key 无效或无法读取")
	}
	return ep, nil
}

// Older cores do not acquire core.lock. Never send a token to a potentially
// reused port. Only a definite refusal establishes that a stale listener is gone.
func (d profile) legacyRunning() (bool, error) {
	last, err := d.readEndpoint()
	if errors.Is(err, os.ErrNotExist) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	c, err := net.DialTimeout("tcp4", last.Addr, time.Second)
	if errors.Is(err, connectionRefused) {
		return false, nil
	}
	if err != nil {
		return false, fmt.Errorf("无法确认旧节点已停止: %w", err)
	}
	c.Close()
	return true, nil
}

func (d profile) local() (*admin, error) {
	return d.openControl(false)
}

func (d profile) openControl(desktop bool) (*admin, error) {
	if _, child := d.parentProfile(); !child {
		if e := os.MkdirAll(string(d), 0700); e != nil {
			return nil, e
		}
	}
	lock, e := instancelock.Acquire(string(d))
	if e != nil {
		return nil, e
	}
	a := &admin{d: d, lock: lock, stop: make(chan struct{})}
	var l net.Listener
	e = d.locked(func() error {
		busy, err := d.legacyRunning()
		if err != nil {
			return err
		}
		if busy {
			return errors.New("该目录已有节点运行，使用 norain3 open 打开")
		}
		if err := d.checkParentLock(); err != nil {
			return err
		}
		if desktop {
			if err := d.initDesktop(); err != nil {
				return err
			}
		}
		l, err = net.Listen("tcp4", "127.0.0.1:0")
		if err != nil {
			return err
		}
		a.endpoint = endpoint{Addr: l.Addr().String(), Token: rand.Text() + rand.Text(), PID: os.Getpid(), DesktopHost: desktop, DesktopReconnect: true, DesktopAPI: desktopAPI, CoreVersion: version, PhysicalSockets: true}
		return identity.Write(d.path("control.key"), a.endpoint)
	})
	if e != nil {
		if l != nil {
			l.Close()
		}
		lock.Close()
		return nil, e
	}
	a.srv = &http.Server{Handler: a, ReadHeaderTimeout: 5 * time.Second, ReadTimeout: 15 * time.Second, IdleTimeout: 20 * time.Second}
	go a.srv.Serve(l)
	return a, nil
}
func (a *admin) close() {
	// Leave the listener reachable to legacy probes until our endpoint is
	// withdrawn. A Windows reader may temporarily deny FILE_SHARE_DELETE.
	// Check the token again on every retry. Never remove a replacement.
	for attempt := 0; ; attempt++ {
		current, err := a.d.readEndpoint()
		if err == nil && current != a.endpoint {
			break
		}
		if err == nil {
			err = os.Remove(a.d.path("control.key"))
		}
		if err == nil || os.IsNotExist(err) {
			break
		}
		if runtime.GOOS != "windows" || attempt >= 7 {
			fmt.Fprintln(os.Stderr, "未能清理本机控制文件，请在重新启动前核对节点状态")
			break
		}
		time.Sleep((5 * time.Millisecond) << attempt)
	}
	a.srv.Close()
	a.lock.Close()
}

// Poll metadata instead of opening control.key while the exiting core is
// deleting it. In particular, old Windows cores only try the removal once.
func (d profile) waitShutdown(ctx context.Context, ep endpoint) error {
	ticker := time.NewTicker(100 * time.Millisecond)
	defer ticker.Stop()
	for i := 1; ; i++ {
		select {
		case <-ctx.Done():
			return errors.New("等待原节点正常退出超时，请检查运行实例")
		case <-ticker.C:
		}
		if _, err := os.Lstat(d.path("control.key")); os.IsNotExist(err) {
			return nil
		}
		if i%10 != 0 {
			continue
		}
		current, err := d.readEndpoint()
		if os.IsNotExist(err) {
			return nil
		}
		if err == nil && current != ep {
			return errors.New("交接期间控制端点发生变化，请检查运行实例")
		}
	}
}
func (a endpoint) valid() bool {
	addr, e := netip.ParseAddrPort(a.Addr)
	return e == nil && addr.Port() != 0 && addr.Addr().String() == "127.0.0.1" && len(a.Token) > 32
}
func (d profile) desktop(args []string, attach bool) error {
	if runtime.GOOS != "windows" {
		return errors.New("此版本的桌面窗口仅支持 Windows。Linux 请使用 norain3 up")
	}
	exe, e := os.Executable()
	if e != nil {
		return e
	}
	dir, e := filepath.Abs(string(d))
	if e != nil {
		return e
	}
	if attach {
		args = []string{"-attach"}
	}
	return exec.Command(filepath.Join(filepath.Dir(exe), "Norain-Desktop.exe"), append([]string{"-dir", dir}, args...)...).Start()
}

// A normal launch may resume only an explicitly detached desktop core.
// A CLI-owned core stays independent, even with the same directory name.
func (d profile) silentOwner(parent context.Context) int {
	ep, e := d.readEndpoint()
	if e != nil || !ep.DesktopHost || ep.CoreVersion != version || ep.PID <= 0 {
		return 0
	}
	ctx, cancel := context.WithTimeout(parent, 3*time.Second)
	defer cancel()
	if _, _, e = d.verifiedAction(ctx, ep, ep.PID, "desktop-resume"); e != nil {
		return 0
	}
	return ep.PID
}
func (a *admin) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	if r.Host != a.Addr {
		http.NotFound(w, r)
		return
	}
	if (r.URL.Path != "/api" && r.URL.Path != "/mesh-tun") || r.Method != "POST" || subtle.ConstantTimeCompare([]byte(r.Header.Get("Authorization")), []byte("Bearer "+a.Token)) != 1 {
		http.Error(w, "forbidden", 403)
		return
	}
	if r.URL.Path == "/mesh-tun" {
		a.serveSharedPort(w, r)
		return
	}
	var q app.Request
	local := struct {
		*app.Request
		AuthorityArgs []string
		SHA256        string
	}{Request: &q}
	if e := json.NewDecoder(http.MaxBytesReader(w, r.Body, 1<<20)).Decode(&local); e != nil {
		http.Error(w, "invalid JSON", 400)
		return
	}
	rt := a.active.Load()
	var out app.Reply
	var err error
	switch q.Action {
	case "desktop-detach":
		if !a.DesktopHost {
			err = errors.New("不能接管独立节点")
			break
		}
		a.silent.Store(true)
		out.Message = "silent"
	case "desktop-resume":
		if !a.DesktopHost || !a.silent.Load() {
			err = errors.New("该节点不处于静默运行状态")
		}
	case "shutdown":
		out.Message = "正在正常停止节点"
		defer func() { _ = http.NewResponseController(w).Flush(); a.once.Do(func() { close(a.stop) }) }()
	case "startup":
		out.Message, err = a.d.startup(q.Name)
	case "access-review", "access-history":
		if rt == nil {
			err = errors.New("请先启动建网者节点")
			break
		}
		err = a.d.locked(func() error {
			current, e := a.d.read()
			if e != nil {
				return e
			}
			out.Message, e = rt.ExitAccess(current, q)
			return e
		})
	case "authority":
		var text strings.Builder
		err = a.d.authority(local.AuthorityArgs, &text)
		out.Message = text.String()
	case "explain":
		if q.Mode == "enhanced" {
			_, err = proxy.Enhanced(q.Rules, "PROXY")
			if err != nil {
				break
			}
		}
		out.Message, err = proxy.Explain(q.Name, q.Peer, q.Rules)
	case "join-preview":
		k, e := a.d.keys()
		if e != nil {
			err = e
			break
		}
		next, digest, e := a.d.checkInvitation(k, q.Folder, q.ID, local.SHA256)
		if e != nil {
			err = e
			break
		}
		raw, e := json.Marshal(map[string]any{"shared": next.Shared(), "sha256": digest})
		out.Message, err = string(raw), e
	case "create", "create-shared", "request", "invite", "join", "remove":
		err = a.d.registration(q.Action, func() error {
			action := q.Action
			args := []string{"-name", q.Name, "-id", q.ID, "-addr", q.Peer, "-file", q.Folder}
			if action == "create-shared" {
				action = "create"
				args = append(args, "-shared")
			} else if action == "join" && local.SHA256 != "" {
				args = append(args, "-sha256", local.SHA256)
			}
			if e := a.d.manage(action, args); e != nil {
				return e
			}
			path := a.d.path("network.nri")
			var fingerprint string
			switch q.Action {
			case "invite", "create-shared":
				// The signer may be an ordinary member. Give the invitee the
				// actual trust anchor from the committed revision, under lock.
				roster, e := a.d.read()
				if e != nil {
					return e
				}
				fingerprint = "建网者指纹 " + roster.Owner()
				if roster.Shared() {
					fingerprint = "全员共管网络指纹 " + roster.Owner()
				}
			default:
				k, e := a.d.keys()
				if e != nil {
					return e
				}
				if q.Action == "request" {
					path = a.d.path(k.Device.Name + ".request")
				}
				fingerprint = "设备指纹 " + k.Device.ID()
			}
			absolute, e := filepath.Abs(path)
			if e != nil {
				return e
			}
			out.Message = absolute + "\n" + fingerprint
			return nil
		})
	default:
		if rt == nil {
			if q.Action != "state" {
				err = errors.New("请先创建或加入网络")
			}
		} else {
			out, err = rt.Do(r.Context(), q)
		}
	}
	if err != nil {
		out.Error = err.Error()
	}
	w.Header().Set("Content-Type", "application/json")
	json.NewEncoder(w).Encode(out)
}
func (d profile) invoke(ctx context.Context, args []string) error {
	if len(args) > 1 && args[0] == "proxy" && args[1] == "access" {
		return d.exitAccess(ctx, args[2:], os.Stdout)
	}
	if len(args) > 1 && args[0] == "proxy" && slices.Contains([]string{"tls", "issue", "reissue", "revoke", "export"}, args[1]) {
		return d.publicCommand(ctx, args[1:], os.Stdout)
	}
	if len(args) > 1 && args[0] == "proxy" && args[1] == "app" {
		return d.appProxyCommand(ctx, args[2:], os.Stdout)
	}
	if len(args) > 1 && args[0] == "proxy" && args[1] == "explain" {
		f := flag.NewFlagSet("proxy explain", flag.ContinueOnError)
		target := f.String("target", "", "域名或 IP")
		ip := f.String("ip", "", "已知解析 IP")
		file := f.String("rules", "", "优先规则")
		if e := f.Parse(args[2:]); e != nil {
			return e
		}
		var rules []byte
		if *file != "" {
			b, e := os.ReadFile(*file)
			if e != nil {
				return e
			}
			rules = b
		}
		result, e := proxy.Explain(*target, *ip, string(rules))
		if e == nil {
			fmt.Println(result)
		}
		return e
	}
	ep, e := d.readEndpoint()
	if e != nil {
		return errors.New("请先使用同一配置目录运行 norain3 up 或 desktop")
	}
	if args[0] == "open" {
		return d.desktop(nil, true)
	}
	if len(args) < 2 {
		return errors.New(usage)
	}
	action := args[1]
	kind := args[0]
	if (kind == "file" && !slices.Contains([]string{"send", "list", "show", "accept", "reject", "pause", "resume", "cancel"}, action)) ||
		(kind == "proxy" && !slices.Contains([]string{"startup-proxy", "startup-provider", "resume-provider", "provide", "withdraw", "use", "rules", "stop", "list", "measure"}, action)) {
		return errors.New(usage)
	}
	q := app.Request{Action: action}
	f := flag.NewFlagSet(kind+" "+action, flag.ContinueOnError)
	if kind == "proxy" && action == "use" {
		f.BoolVar(&q.PauseSystemProxy, "pause-system-proxy", false, "暂停 Windows 手动代理，停止时恢复")
	}
	f.StringVar(&q.Name, "name", "", "出口显示名")
	f.StringVar(&q.Peer, "to", "", "接收成员")
	f.StringVar(&q.Peer, "exit", "", "出口成员")
	f.StringVar(&q.Interface, "iface", "", "物理网卡")
	f.StringVar(&q.Mode, "mode", "global", "auto / enhanced / global / include / exclude / custom")
	allow := f.String("allow", "", "成员名，逗号分隔")
	capture := f.String("capture", "", "只接管列出的 CIDR，不改系统 DNS")
	family := f.String("family", "", "代理地址族 auto（默认）/ both / 4 / 6")
	port := f.Uint("port", 1080, "网内端口")
	rules := f.String("rules", "", "规则文件")
	pub := f.String("public", "", "公网 TLS 配置 JSON 文件")
	if e = f.Parse(args[2:]); e != nil {
		return e
	}
	if *port == 0 || *port > 65535 {
		return errors.New("invalid port")
	}
	q.Port = uint16(*port)
	q.Family = *family
	if *allow != "" {
		q.Allow = strings.Split(*allow, ",")
	}
	if *capture != "" {
		q.Capture = strings.Split(*capture, ",")
	}
	if action == "rules" && *rules == "" {
		return errors.New("请用 -rules 指定规则文件，空文件表示清除规则")
	}
	if action == "use" && q.Mode == "enhanced" && *rules == "" {
		b, err := os.ReadFile(d.path("enhanced-rules.txt"))
		if err != nil && !errors.Is(err, os.ErrNotExist) {
			return err
		}
		q.Rules = string(b)
	}
	if *rules != "" {
		b, e := os.ReadFile(*rules)
		if e != nil {
			return e
		}
		q.Rules = string(b)
	}
	if *pub != "" {
		q.Public, e = identity.Read[proxy.Public](*pub)
		if e != nil {
			return e
		}
	}
	switch action {
	case "list", "show":
		q.Action = "state"
	case "send":
		for _, name := range f.Args() {
			path, e := filepath.Abs(name)
			if e != nil {
				return e
			}
			q.Paths = append(q.Paths, path)
		}
	case "accept", "reject", "pause", "resume", "cancel":
		q.ID = f.Arg(0)
		if action == "accept" && f.Arg(1) != "" {
			q.Folder, e = filepath.Abs(f.Arg(1))
			if e != nil {
				return e
			}
		}
	}
	b, _ := json.Marshal(q)
	req, _ := http.NewRequestWithContext(ctx, "POST", "http://"+ep.Addr+"/api", bytes.NewReader(b))
	req.Header.Set("Authorization", "Bearer "+ep.Token)
	cli := http.Client{Transport: &http.Transport{}, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	res, e := cli.Do(req)
	if e != nil {
		return e
	}
	defer res.Body.Close()
	if res.StatusCode != 200 {
		return errors.New(res.Status)
	}
	var result app.Reply
	if e = json.NewDecoder(io.LimitReader(res.Body, 64<<20)).Decode(&result); e != nil {
		return e
	}
	if result.Error != "" {
		return errors.New(result.Error)
	}
	if action == "shutdown" {
		wait, cancel := context.WithTimeout(ctx, 15*time.Second)
		defer cancel()
		if err := d.waitShutdown(wait, ep); err != nil {
			return err
		}
		fmt.Println("节点已停止")
		return nil
	}
	if action == "list" && result.State == nil {
		return errors.New("节点尚未加入网络")
	}
	if action == "show" {
		if result.State != nil {
			for _, j := range result.State.Jobs {
				if j.ID == f.Arg(0) {
					enc := json.NewEncoder(os.Stdout)
					enc.SetIndent("", "  ")
					return enc.Encode(j)
				}
			}
		}
		return errors.New("未找到文件任务")
	}
	if (action == "list" || action == "measure") && result.State != nil {
		enc := json.NewEncoder(os.Stdout)
		enc.SetIndent("", "  ")
		if kind == "file" {
			return enc.Encode(result.State.Jobs)
		}
		result.State.Jobs = nil
		return enc.Encode(result.State)
	}
	if result.Message != "" {
		fmt.Println(result.Message)
	} else {
		fmt.Println("OK")
	}
	return nil
}
