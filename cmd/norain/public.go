package main

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"strings"
	"time"

	"norain.local/norain/internal/app"
	"norain.local/norain/internal/proxy"
)

const tlsUsage = "用法 norain3 proxy tls issue -bind 本机IP [-host 域名或IP] [-public-ip 公网IP] -agree-tos | renew | status [-json]"

func parseTLS(args []string) (app.Request, bool, error) {
	var q app.Request
	if len(args) == 0 {
		return q, false, errors.New(tlsUsage)
	}
	q.Action = "tls-" + args[0]
	f := flag.NewFlagSet("proxy tls "+args[0], flag.ContinueOnError)
	var asJSON bool
	var port, https uint
	switch args[0] {
	case "issue":
		o := new(proxy.TLSOptions)
		q.TLS = o
		f.StringVar(&o.Bind, "bind", "", "本机物理网卡的 IP")
		f.StringVar(&o.Host, "host", "", "域名或 IP，留空时按公网 IP 生成公共域名")
		f.StringVar(&o.PublicIP, "public-ip", "", "自动域名所用公网 IP")
		f.StringVar(&o.Challenge, "challenge", "http-01", "http-01、tls-alpn-01 或 dns-01")
		f.StringVar(&o.DNSHook, "dns-hook", "", "用于 DNS 验证的本机程序绝对路径")
		f.StringVar(&o.Email, "email", "", "证书联系邮箱")
		f.StringVar(&o.Directory, "directory", "", "ACME 目录 HTTPS URL")
		f.UintVar(&port, "port", 1443, "TLS 代理端口")
		f.UintVar(&https, "https", 8443, "HTTPS 订阅端口")
		f.BoolVar(&o.AgreeTOS, "agree-tos", false, "已阅读并接受所选证书颁发机构的服务条款")
	case "status":
		f.BoolVar(&asJSON, "json", false, "以 JSON 输出")
	case "renew":
	default:
		return q, false, errors.New(tlsUsage)
	}
	if err := f.Parse(args[1:]); err != nil {
		return q, false, err
	}
	if f.NArg() != 0 {
		return q, false, errors.New(tlsUsage)
	}
	if o := q.TLS; o != nil {
		if !o.AgreeTOS {
			return q, false, errors.New("请先阅读并接受证书颁发机构的服务条款，确认后加 -agree-tos")
		}
		if o.Bind == "" {
			return q, false, errors.New("请用 -bind 指定本机物理网卡的 IP")
		}
		if port == 0 || port > 65535 || https == 0 || https > 65535 || port == https {
			return q, false, errors.New("请用 -port 和 -https 指定两个不同的有效端口")
		}
		o.Port, o.HTTPS = uint16(port), uint16(https)
	}
	return q, asJSON, nil
}

func (d profile) publicCommand(ctx context.Context, args []string, out io.Writer) error {
	var q app.Request
	var asJSON bool
	var path string
	if args[0] == "tls" {
		var err error
		q, asJSON, err = parseTLS(args[1:])
		if err != nil {
			return err
		}
	} else {
		q.Action = args[0]
		f := flag.NewFlagSet("proxy "+q.Action, flag.ContinueOnError)
		f.StringVar(&q.Label, "label", "", "公网订阅名称")
		if q.Action == "export" {
			f.StringVar(&q.Peer, "exit", "", "网内出口")
			f.StringVar(&path, "out", "", "完整订阅文件的保存位置")
		}
		if err := f.Parse(args[1:]); err != nil {
			return err
		}
		if f.NArg() != 0 {
			return fmt.Errorf("proxy %s 参数无效", q.Action)
		}
		if q.Action == "export" {
			if (q.Label == "") == (q.Peer == "") || path == "" {
				return errors.New("请在 -exit 和 -label 中任选一项，并用 -out 指定新的保存位置")
			}
		} else if strings.TrimSpace(q.Label) == "" {
			return errors.New("请用 -label 指定公网订阅名称")
		}
	}
	ep, err := d.readEndpoint()
	if err != nil {
		return errors.New("请先使用同一配置目录运行 norain3 up 或 desktop")
	}
	ctx, cancel := context.WithTimeout(ctx, 20*time.Second)
	defer cancel()
	reply, _, err := d.verifiedReply(ctx, ep, ep.PID, q)
	if err != nil {
		return err
	}
	switch q.Action {
	case "tls-status":
		s := reply.TLS
		if s == nil {
			return errors.New("当前核心不支持证书状态，请升级")
		}
		if asJSON {
			return json.NewEncoder(out).Encode(s)
		}
		if s.Host == "" && !s.Managed && !s.Renewing && s.LastError == "" {
			_, err = fmt.Fprintln(out, "尚未配置公网 TLS 证书")
			return err
		}
		when := func(t time.Time) string {
			if t.IsZero() {
				return "无"
			}
			return t.Local().Format(time.RFC3339)
		}
		_, err = fmt.Fprintf(out, "主机 %s    代理端口 %d    订阅端口 %d\n入口启用 %t    自动管理 %t    签发中 %t\n证书到期 %s    剩余 %d 天\n上次尝试 %s    下次续签 %s\n最近结果 %s    错误 %s\n", s.Host, s.Port, s.HTTPS, s.Active, s.Managed, s.Renewing, when(s.NotAfter), s.DaysLeft, when(s.LastAttempt), when(s.NextRenewal), s.LastResult, s.LastError)
	case "export":
		if reply.Message == "" {
			return errors.New("未收到有效订阅")
		}
		file, e := os.OpenFile(path, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0600)
		if e != nil {
			return e
		}
		_, e = file.WriteString(reply.Message)
		if e = errors.Join(e, file.Close()); e != nil {
			_ = os.Remove(path)
			return e
		}
	default:
		if reply.Message == "" {
			reply.Message = "OK"
		}
		_, err = fmt.Fprintln(out, reply.Message)
	}
	return err
}
