package main

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"time"

	"norain.local/norain/internal/app"
	"norain.local/norain/internal/proxy"
)

const exitAccessHelp = `出口审批  ·  norain3 proxy access 子命令

  grant|revoke -id 完整成员指纹 [-provider 出口设备指纹] -out 申请文件
      共管成员须指定其他出口设备。具有 exit 委派的普通成员仅可向建网者出口申请。
  review -file 申请文件 [-json]                已启动且按成员授权的出口设备本机核对变更
  review -file 申请文件 -approve 审批摘要       本机批准并重启出口，现有代理连接将中断
  history                                      查看该出口最近 32 次审批

申请文件不含出口口令。提交申请本身不会开通、撤销或启动出口。审批前请核对完整成员指纹。`

func (d profile) exitAccess(ctx context.Context, args []string, out io.Writer) error {
	if len(args) == 0 {
		return errors.New(exitAccessHelp)
	}
	f := flag.NewFlagSet("proxy access", flag.ContinueOnError)
	f.SetOutput(io.Discard)
	var target, provider, dest, file, approve string
	var asJSON bool
	action := args[0]
	switch action {
	case "grant", "revoke":
		f.StringVar(&target, "id", "", "成员指纹")
		f.StringVar(&provider, "provider", "", "审批出口设备完整指纹")
		f.StringVar(&dest, "out", "", "申请文件")
	case "review":
		f.StringVar(&file, "file", "", "申请文件")
		f.StringVar(&approve, "approve", "", "审批摘要")
		f.BoolVar(&asJSON, "json", false, "以 JSON 返回")
	case "history":
	default:
		return errors.New(exitAccessHelp)
	}
	if err := f.Parse(args[1:]); err != nil || f.NArg() != 0 {
		return errors.New(exitAccessHelp)
	}
	if action == "grant" || action == "revoke" {
		if target == "" || dest == "" {
			return errors.New(exitAccessHelp)
		}
		r, err := d.read()
		if err != nil {
			return err
		}
		k, err := d.keys()
		if err != nil {
			return err
		}
		req, err := proxy.SignExitAccess(k, r, action, target, provider)
		if err != nil {
			return err
		}
		h, err := os.OpenFile(dest, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0600)
		if err != nil {
			return err
		}
		err = json.NewEncoder(h).Encode(req)
		if e := errors.Join(err, h.Close()); e != nil {
			return e
		}
		fmt.Fprintln(out, "已签名，尚未生效。请在 30 分钟内将申请文件交给指定的出口设备本机审批。\n出口设备", req.Provider)
		return nil
	}
	q := app.Request{Action: "access-" + action, ID: approve}
	if action == "review" {
		if file == "" {
			return errors.New(exitAccessHelp)
		}
		info, err := os.Lstat(file)
		if err != nil || !info.Mode().IsRegular() || info.Size() > 8192 {
			return errors.New("请选择有效的签名申请文件")
		}
		h, err := os.Open(file)
		if err != nil {
			return err
		}
		defer h.Close()
		if opened, e := h.Stat(); e != nil || !os.SameFile(info, opened) {
			return errors.New("申请文件已变化")
		}
		raw, err := io.ReadAll(io.LimitReader(h, 8193))
		if err != nil || len(raw) > 8192 {
			return errors.New("申请文件读取失败")
		}
		q.Rules = string(raw)
	}
	ep, err := d.readEndpoint()
	if err != nil || ep.CoreVersion != version {
		return errors.New("请在出口设备本机启动同版本的节点与已注册出口")
	}
	ctx, cancel := context.WithTimeout(ctx, 12*time.Second)
	defer cancel()
	reply, _, err := d.verifiedReply(ctx, ep, ep.PID, q)
	if err != nil {
		return err
	}
	if asJSON || action == "history" {
		fmt.Fprintln(out, reply.Message)
		return nil
	}
	var v proxy.AccessReview
	if err := json.Unmarshal([]byte(reply.Message), &v); err != nil || v.Digest == "" {
		return errors.New("无法核对审批结果")
	}
	fmt.Fprintf(out, "本机出口 %s   成员表 v%d   操作 %s\n出口设备 %s\n申请人 %s  %s\n目标 %s  %s\n", v.ExitName, v.Version, v.Action, v.Provider, v.ActorName, v.Actor, v.TargetName, v.Target)
	if approve != "" {
		fmt.Fprintln(out, "已批准并重启本机出口。")
	} else {
		fmt.Fprintln(out, "尚未生效。批准会中断本机出口的现有连接。核对无误后追加 -approve", v.Digest)
	}
	return nil
}
