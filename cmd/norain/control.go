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
	"norain.local/norain/internal/app"
	"norain.local/norain/internal/identity"
	"norain.local/norain/internal/proxy"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

type endpoint struct{ Addr, Token string }
type admin struct {
	endpoint
	d      profile
	srv    *http.Server
	active atomic.Pointer[app.Runtime]
	stop   chan struct{}
	once   sync.Once
}

func (d profile) local() (*admin, error) {
	if e := os.MkdirAll(string(d), 0700); e != nil {
		return nil, e
	}
	l, e := net.Listen("tcp4", "127.0.0.1:0")
	if e != nil {
		return nil, e
	}
	a := &admin{d: d, stop: make(chan struct{}), endpoint: endpoint{l.Addr().String(), rand.Text() + rand.Text()}}
	e = d.locked(func() error {
		if last, e := identity.Read[endpoint](d.path("control.key")); e == nil && last.valid() {
			if c, e := net.DialTimeout("tcp", last.Addr, 500*time.Millisecond); e == nil {
				c.Close()
				return errors.New("该目录已有节点运行，使用 norain3 open 打开")
			}
		}
		return identity.Write(d.path("control.key"), a.endpoint)
	})
	if e != nil {
		l.Close()
		return nil, e
	}
	a.srv = &http.Server{Handler: a, ReadHeaderTimeout: 5 * time.Second, ReadTimeout: 15 * time.Second, IdleTimeout: 20 * time.Second}
	go a.srv.Serve(l)
	return a, nil
}
func (a *admin) close() { a.srv.Close(); os.Remove(a.d.path("control.key")) }
func (a endpoint) valid() bool {
	addr, e := netip.ParseAddrPort(a.Addr)
	return e == nil && addr.Addr().String() == "127.0.0.1" && len(a.Token) > 32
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
func (a *admin) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	if r.Host != a.Addr {
		http.NotFound(w, r)
		return
	}
	if r.URL.Path != "/api" || r.Method != "POST" || subtle.ConstantTimeCompare([]byte(r.Header.Get("Authorization")), []byte("Bearer "+a.Token)) != 1 {
		http.Error(w, "forbidden", 403)
		return
	}
	var q app.Request
	if e := json.NewDecoder(http.MaxBytesReader(w, r.Body, 1<<20)).Decode(&q); e != nil {
		http.Error(w, "invalid JSON", 400)
		return
	}
	rt := a.active.Load()
	var out app.Reply
	var err error
	switch q.Action {
	case "shutdown":
		out.Message = "正在正常停止节点"
		defer func() { _ = http.NewResponseController(w).Flush(); a.once.Do(func() { close(a.stop) }) }()
	case "startup":
		out.Message, err = a.d.startup(q.Name)
	case "explain":
		if q.Mode == "enhanced" {
			_, err = proxy.Enhanced(q.Rules, "PROXY")
			if err != nil {
				break
			}
		}
		out.Message, err = proxy.Explain(q.Name, q.Peer, q.Rules)
	case "create", "request", "invite", "join", "remove":
		err = a.d.locked(func() error {
			return a.d.manage(q.Action, []string{"-name", q.Name, "-id", q.ID, "-addr", q.Peer, "-file", q.Folder})
		})
		if err == nil {
			k, _ := a.d.keys()
			path := a.d.path("network.nri")
			if q.Action == "request" {
				path = a.d.path(k.Device.Name + ".request")
			}
			path, _ = filepath.Abs(path)
			out.Message = path + "\n设备指纹 " + k.Device.ID()
		}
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
	ep, e := identity.Read[endpoint](d.path("control.key"))
	if e != nil || !ep.valid() {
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
		(kind == "proxy" && !slices.Contains([]string{"provide", "withdraw", "use", "rules", "stop", "list", "measure", "issue", "revoke", "export"}, action)) {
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
	f.StringVar(&q.Label, "label", "", "独立公网授权名称")
	allow := f.String("allow", "", "成员名，逗号分隔")
	capture := f.String("capture", "", "只接管列出的 CIDR，不改系统 DNS")
	family := f.String("family", "", "代理地址族 auto（默认）/ both / 4 / 6")
	port := f.Uint("port", 1080, "网内端口")
	rules := f.String("rules", "", "规则文件")
	outFile := f.String("out", "", "导出的单节点订阅文件")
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
	case "export":
		if *outFile == "" {
			return errors.New("请用 -out 指定保存位置")
		}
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
		for i := 0; i < 150; i++ {
			cur, err := identity.Read[endpoint](d.path("control.key"))
			if os.IsNotExist(err) || err == nil && cur.Token != ep.Token {
				fmt.Println("节点已停止")
				return nil
			}
			time.Sleep(100 * time.Millisecond)
		}
		return errors.New("节点正在关闭，请稍后查看状态")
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
	if action == "export" {
		h, e := os.OpenFile(*outFile, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0600)
		if e != nil {
			return e
		}
		_, e = h.WriteString(result.Message)
		return errors.Join(e, h.Close())
	}
	if result.Message != "" {
		fmt.Println(result.Message)
	} else {
		fmt.Println("OK")
	}
	return nil
}
