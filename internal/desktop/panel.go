package desktop

import (
	"context"
	"errors"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"time"

	"norain.local/norain/internal/app"
	access "norain.local/norain/internal/control"
	"norain.local/norain/internal/nrp"
	"norain.local/norain/internal/transfer"
)

type panelRow struct{ ID, Label string }

func panelRows(role, home string) (tasks, grants []panelRow) {
	if r, e := app.Execute(role, []string{"transfer", "status", "--home", home}); e == nil {
		list, _ := r["tasks"].([]transfer.TaskState)
		for _, t := range list {
			state := map[string]string{"running": "传输中", "paused": "已暂停", "failed": "失败", "committing": "校验中", "unknown": "待核对", "completed": "已完成", "pending": "排队", "cancelled": "已取消"}[t.Status]
			if t.Status == "pending" {
				switch t.Error {
				case "GRANT_REQUIRED":
					state = "等待授权"
				case "CHANNEL_FAILED", "TARGET_UNAVAILABLE":
					state = "等待设备"
				}
			} else if t.Error != "" {
				state += " " + t.Error
			}
			arrow := "→"
			if t.Direction == "get" {
				arrow = "←"
			}
			tasks = append(tasks, panelRow{t.ID, fmt.Sprintf("%s    %s %s    %d / %d B    %s", state, arrow, t.Peer, t.VerifiedBytes, t.TotalBytes, t.RemoteRel)})
		}
	}
	inbox, e := app.Execute(role, []string{"transfer", "inbox", "--live", "--home", home})
	if e != nil {
		inbox, _ = app.Execute(role, []string{"transfer", "inbox", "--home", home})
	}
	active, _ := inbox["incoming"].([]any)
	for _, raw := range active {
		t, _ := raw.(map[string]any)
		tasks = append(tasks, panelRow{"", fmt.Sprintf("接收中    ← %v    %.0f / %.0f B    %v", t["peer"], t["verified_bytes"], t["total_bytes"], t["remote_rel"])})
	}
	receipts, _ := inbox["receipts"].([]transfer.TransferReceipt)
	for _, r := range receipts {
		if r.Status == "completed" {
			tasks = append(tasks, panelRow{"", fmt.Sprintf("已接收    ← %s    %d B    %s", r.Actor, r.VerifiedBytes, r.TargetRel)})
		}
	}
	if r, e := app.Execute(role, []string{"client", "requests", "--home", home}); e == nil {
		list, _ := r["grants"].([]any)
		for _, raw := range list {
			g, _ := raw.(map[string]any)
			id, _ := g["id"].(string)
			if action, _ := g["action"].(string); id == "" || access.IsManagement(action) {
				continue
			}
			grants = append(grants, panelRow{id, fmt.Sprintf("%v   %v → %v   %v   %v 秒", g["status"], g["actor"], g["target"], g["action"], g["ttl_seconds"])})
		}
	}
	return
}

func (c *controller) panelAction(action string, f input) (string, error) {
	invalid := errors.New("INVALID_ARGUMENT")
	if action == "cancelInvite" {
		return "已停止等待加入", c.invite.stop()
	}
	if action == "create" || action == "join" {
		if c.owned() {
			return "", errors.New("HOME_BUSY")
		}
		if action == "create" {
			if _, e := app.Execute("S1", []string{"network", "create", f.Device, "--home", f.Home, "--yes"}); e != nil {
				return "", e
			}
			_, e := app.Execute("S1", []string{"module", "enable", "gui", "--home", f.Home})
			return "已建网。填写监听端口，启动建网节点后可邀请其他设备。", e
		}
		r, e := app.Execute("C1", []string{"network", "join", "--input", f.InviteFile, "--home", f.Home, "--yes"})
		if e != nil {
			return "", e
		}
		c.detail = fmt.Sprintf("已加入   ·   %v\n%v", r["device"], r["server"])
		return "已加入。点击启动节点，服务会自动登记。代理和文件访问需另行申请。", nil
	}
	n, e := nrp.Load(f.Home)
	if e != nil {
		return "", e
	}
	role := "C1"
	if n.IsServer() {
		role = "S1"
	}
	call := func(args ...string) (app.Result, error) { return app.Execute(role, append(args, "--home", f.Home)) }
	if _, e = call("gui", "--dry-run"); e != nil {
		return "", e
	}
	if verb, ok := strings.CutPrefix(action, "permissions:"); ok {
		return permissionAction(n, verb, f, call)
	}
	issue := nrp.Invite
	if strings.HasPrefix(action, "members:") {
		m := f.Selected
		if n.IsClient() != m.Delegated || m.ID == "" || len(m.FP) != 64 {
			return "", invalid
		}
		if m.Delegated {
			args := []string{"network", "manage", n.Coordinator, "members"}
			switch action {
			case "members:save":
				args = append(args, "rename", m.ID, "--name", f.MemberName)
			case "members:remove":
				args = append(args, "remove", m.ID)
			default:
				return "", invalid
			}
			_, err := call(append(args, "--fingerprint", m.FP, "--yes")...)
			return "已在建网端更新成员 " + m.ID, err
		}
		switch action {
		case "members:save":
			if f.MemberName == "" {
				return "", invalid
			}
			args := []string{"network", "annotate", m.ID, "--fingerprint", m.FP, "--yes", "--name", f.MemberName}
			if f.MemberNote == "" {
				args = append(args, "--clear-note")
			} else {
				args = append(args, "--note", f.MemberNote)
			}
			_, err := call(args...)
			return "已保存显示名和备注，设备 ID 保持不变", err
		case "members:remove":
			_, err := call("network", "remove", m.ID, "--fingerprint", m.FP, "--yes")
			return "已移出 " + m.ID + "，旧身份无法再接入", err
		case "members:reinvite":
			rows, err := n.Members()
			if err != nil {
				return "", err
			}
			if !slices.ContainsFunc(rows, func(r nrp.IssuedDevice) bool {
				return r.Device == m.ID && r.Fingerprint == m.FP && r.RemovedAt != nil && r.ReplacedBy == ""
			}) {
				return "", errors.New("STALE_GENERATION")
			}
			issue = nrp.Reinvite
			action, f.Member = "invite", m.ID
		default:
			return "", invalid
		}
	}
	if action == "host" || action == "invite" {
		if !n.IsServer() || (f.Bind != "0.0.0.0" && f.Bind != nrp.Host) {
			return "", invalid
		}
		if _, e = os.Stat(filepath.Join(f.Home, "authority", "ca.json")); e != nil {
			return "", e
		}
		if action == "host" {
			p, e := port(f.Port)
			if e != nil {
				return "", e
			}
			var policy nrp.TCPPolicy
			if f.ExitPolicy != "" {
				policy, e = nrp.LoadTCPPolicy(f.ExitPolicy)
				if e != nil {
					return "", e
				}
			}
			e = c.node.start(c.lifetime, func(ctx context.Context, ready func(string)) error {
				return nrp.ServeHostTCP(ctx, n, f.Bind, p, func(a nrp.Address) { ready(net.JoinHostPort(a.Host, strconv.Itoa(a.Port))) }, policy)
			})
			return "建网节点已启动  " + c.node.address, e
		}
		if c.node.done == nil {
			return "", errors.New("NOT_RUNNING")
		}
		_, p, _ := net.SplitHostPort(c.node.address)
		a, e := validLocator(f.Locator)
		if e != nil || a.Device != n.Device || strconv.Itoa(a.Port) != p || f.InviteFile == "" {
			return "", errors.New("INVALID_ADDRESS")
		}
		ip, e := port(f.InvitePort)
		if e != nil || ip == 0 {
			return "", invalid
		}
		e = c.invite.start(c.lifetime, func(ctx context.Context, ready func(string)) error {
			_, e := issue(ctx, n, f.Member, net.JoinHostPort(f.Bind, f.InvitePort), f.Locator, 10*time.Minute, func(data []byte) error {
				file, err := os.OpenFile(f.InviteFile, os.O_CREATE|os.O_WRONLY|os.O_EXCL, 0600)
				if os.IsExist(err) {
					return errors.New("ALREADY_EXISTS")
				}
				if err != nil {
					return err
				}
				_, err = file.Write(data)
				if err = errors.Join(err, file.Close()); err != nil {
					return err
				}
				ready(f.Member)
				return nil
			})
			if ctx.Err() != nil {
				return context.Canceled
			}
			return e
		})
		return "邀请文件已生成，10 分钟内仅可使用一次。请通过可信渠道传给 " + f.Member, e
	}
	verb := strings.TrimPrefix(action, "files:")
	switch verb {
	case "queue":
		if f.Paths == "" || !nrp.ValidDeviceID(f.Peer) {
			return "", invalid
		}
		args := append([]string{"transfer", "queue", f.Peer}, strings.Split(f.Paths, "\n")...)
		if f.Limit != "" {
			args = append(args, "--limit-mbps", f.Limit)
		}
		r, e := call(args...)
		return fmt.Sprintf("已加入 %v 项。若显示等待授权，请申请写入，对方同意后自动发送。", r["count"]), e
	case "pause", "resume", "cancel", "query":
		if f.Task == "" {
			return "", invalid
		}
		_, e = call("transfer", verb, f.Task)
		return "已处理任务  " + f.Task, e
	case "approve", "deny", "revoke":
		if f.Grant == "" {
			return "", invalid
		}
		_, e = call("client", verb, f.Grant)
		return "权限已更新", e
	default:
		if !slices.Contains([]string{"file_write", "file_read", "tcp_connect", "udp_connect"}, verb) || !nrp.ValidDeviceID(f.Peer) {
			return "", invalid
		}
		_, e = call("client", f.Peer, "request", verb, "--ttl", "3600")
		return "已申请 " + verb + "，请对方在权限列表中核对后批准。", e
	}
}
