package main

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"strconv"
	"strings"
	"time"

	"norain.local/norain/internal/app"
)

const appProxyHelp = `按应用分流  ·  norain3 [-network 名称] proxy app 子命令

  start -exit 成员名或指纹 [-port 0] [-startup] [-json]   通过本网络已授权出口启动本机代理
  status [-json]       查看本机端口、出口、启动偏好和就绪状态
  credentials [-json]  显示当前网络的用户名和密码，请勿分享
  startup on|off [-json]   设置本网络节点启动时是否恢复应用代理
  stop [-json]         停止当前网络的应用代理并关闭自动恢复，保留端口和凭据
  revoke [-json]       停止并撤销本网络的应用代理配置及凭据

各网络可同时在 127.0.0.1 监听不同端口。手动启动时端口 0 优先复用原端口或自动分配。
在应用中分别填写对应网络的代理地址和凭据，支持 SOCKS5 TCP 或 HTTP CONNECT。
此功能不接管系统 TUN、路由或 DNS。请选用支持代理端域名解析的应用。`

func (d profile) appProxyCommand(ctx context.Context, args []string, out io.Writer) error {
	if len(args) == 0 {
		return errors.New(appProxyHelp)
	}
	verb, args := args[0], args[1:]
	q := app.Request{Action: "app-" + verb}
	f := flag.NewFlagSet("proxy app "+verb, flag.ContinueOnError)
	asJSON := f.Bool("json", false, "以 JSON 输出")
	port := "0"
	switch verb {
	case "start":
		f.StringVar(&q.Peer, "exit", "", "已授权的出口成员名或指纹")
		f.StringVar(&port, "port", "0", "本机回环监听端口，0 为自动分配")
		f.BoolVar(&q.Startup, "startup", false, "节点启动时恢复应用代理")
	case "startup":
		if len(args) == 0 || (args[0] != "on" && args[0] != "off") {
			return errors.New("用法 proxy app startup on|off [-json]")
		}
		q.Startup, args = args[0] == "on", args[1:]
	case "status", "credentials", "stop", "revoke":
	default:
		return errors.New(appProxyHelp)
	}
	if err := f.Parse(args); err != nil {
		return err
	}
	if f.NArg() != 0 {
		return errors.New(appProxyHelp)
	}
	if verb == "start" {
		q.Peer = strings.TrimSpace(q.Peer)
		if q.Peer == "" {
			return errors.New("请用 -exit 指定本网络已授权的出口成员名或指纹")
		}
		n, err := strconv.ParseUint(port, 10, 16)
		if err != nil {
			return errors.New("本机代理端口须为 0 至 65535 的整数")
		}
		q.Port = uint16(n)
	}
	ep, err := d.readEndpoint()
	if err != nil {
		return errors.New("请先启动对应网络的节点，再管理应用代理")
	}
	ctx, cancel := context.WithTimeout(ctx, 12*time.Second)
	defer cancel()
	reply, _, err := d.verifiedReply(ctx, ep, ep.PID, q)
	if err != nil {
		return err
	}
	s := reply.AppProxy
	if s == nil {
		return errors.New("当前核心不支持按应用分流，请升级并重启对应节点")
	}
	if verb != "credentials" {
		s.User, s.Password = "", ""
	}
	if *asJSON {
		return json.NewEncoder(out).Encode(s)
	}
	if !s.Configured {
		_, err = fmt.Fprintln(out, "当前网络未配置应用代理")
	} else {
		_, err = fmt.Fprintf(out, "本机 %s  出口 %s  运行=%t  就绪=%t  随节点启动=%t\n", s.Address, s.Exit, s.Running, s.Ready, s.Startup)
	}
	if err == nil && s.Error != "" {
		_, err = fmt.Fprintln(out, s.Error)
	}
	if err == nil && verb == "credentials" {
		_, err = fmt.Fprintf(out, "用户名 %s\n密码 %s\n", s.User, s.Password)
	}
	return err
}
