package main

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"strings"
	"time"

	"norain.local/norain/internal/identity"
)

const authorityHelp = `网络管理权限  ·  norain3 network authority 子命令

  list [-json]             查看成员指纹、权限、期限、操作记录和当前成员表版本
  delegate -id <成员指纹> -scopes invite,remove,leave,exit [-ttl 24h] [-redelegate]
  revoke   -id <成员指纹>   撤销管理授权
  invite   -id <申请指纹> -file <申请文件>  按指纹邀请新成员
  remove   -id <成员指纹>   按指纹移除成员
  transfer -id <成员指纹>   移交建网权，原建网者降为普通成员
  dissolve -id <本人指纹>   单主网络仅建网者可操作，共管网络任一在网成员均可操作
  import   -file <新版成员表> -id <新版建网者或共管网络指纹>  已有成员离线导入签名变更

除 list 外，操作默认只预览，执行需追加 -version <当前版本> -apply。
首次变更管理权限前请升级全部节点到 3.3.1 或更高版本。请独立核对完整指纹。
全员共管仅可在建网时选择。无法委派、收回单项权限或转移建网权。
可选权限有 invite 邀请、remove 移除、leave 确认退网、exit 管理已同意托管的出口。
权限默认有效 24 小时，-ttl 0 表示长期。invite 和 import 可加 -sha256 <文件摘要>。
转移将交换双方虚拟 IP 并清除原委派。请先确认对方保管好私钥，再将新版 network.nri 交给对方。`

type authorityMember struct {
	ID         string   `json:"id"`
	Name       string   `json:"name"`
	IP         string   `json:"ip"`
	Issuer     string   `json:"issuer"`
	Scopes     []string `json:"scopes"`
	Expires    string   `json:"expires"`
	Redelegate bool     `json:"redelegate"`
	Active     bool     `json:"active"`
}

type authorityEvent struct {
	Version    uint64   `json:"version"`
	Action     string   `json:"action"`
	Actor      string   `json:"actor"`
	Target     string   `json:"target"`
	Scopes     []string `json:"scopes"`
	Expires    string   `json:"expires"`
	At         string   `json:"at"`
	Redelegate bool     `json:"redelegate"`
}

type authorityReport struct {
	Shared   bool              `json:"shared"`
	OwnerID  string            `json:"owner_id"`
	DeviceID string            `json:"device_id"`
	Version  uint64            `json:"version"`
	State    string            `json:"state"`
	Members  []authorityMember `json:"members"`
	Audit    []authorityEvent  `json:"audit"`
}

func authorityStatus(r identity.Roster, id string) authorityReport {
	report := authorityReport{
		Shared: r.Shared(), OwnerID: r.Owner(), DeviceID: id, Version: r.Version, State: "member",
		Members: []authorityMember{}, Audit: []authorityEvent{},
	}
	if r.Dissolved() {
		report.State = "dissolved"
	} else if _, ok := r.Find(id); !ok {
		report.State = "revoked"
	} else if !report.Shared && id == r.Owner() {
		report.State = "owner"
	}
	grants := r.Delegations()
	now := time.Now()
	for _, m := range r.Members {
		member := authorityMember{ID: m.ID(), Name: m.Name, IP: m.IP.String(), Scopes: []string{}}
		if report.Shared {
			member.Active = true
			member.Scopes = []string{"invite", "remove", "leave", "exit"}
		} else if g, ok := grants[member.ID]; ok {
			member.Issuer, member.Scopes = g.Actor, g.Scopes
			member.Redelegate, member.Expires = g.Redelegate, authorityTime(g.Expires)
			member.Active = g.Expires.IsZero() || now.Before(g.Expires)
		}
		report.Members = append(report.Members, member)
	}
	for _, event := range r.Audit() {
		report.Audit = append(report.Audit, authorityEvent{
			Version: event.Version, Action: event.Action, Actor: event.Actor, Target: event.Target,
			Scopes: append([]string{}, event.Scopes...), Expires: authorityTime(event.Expires),
			At: authorityTime(event.At), Redelegate: event.Redelegate,
		})
	}
	return report
}

func authorityTime(t time.Time) string {
	if t.IsZero() {
		return ""
	}
	return t.UTC().Format(time.RFC3339)
}

func (d profile) authority(args []string, out io.Writer) error {
	if len(args) == 0 {
		return errors.New(authorityHelp)
	}
	if args[0] != "list" {
		return d.authorityChange(args, out)
	}
	f := flag.NewFlagSet("network authority list", flag.ContinueOnError)
	f.SetOutput(io.Discard)
	asJSON := f.Bool("json", false, "输出 JSON")
	if err := f.Parse(args[1:]); err != nil {
		return err
	}
	if f.NArg() != 0 {
		return errors.New(authorityHelp)
	}
	k, err := d.keys()
	if err != nil {
		return err
	}
	r, err := d.read()
	if err != nil {
		return err
	}
	report := authorityStatus(r, k.Device.ID())
	if *asJSON {
		return json.NewEncoder(out).Encode(report)
	}
	label := "建网者"
	if report.Shared {
		label = "全员共管  网络指纹"
	}
	fmt.Fprintf(out, "%s %s  本机 %s  版本 %d  状态 %s\n", label, report.OwnerID, report.DeviceID, report.Version, report.State)
	for _, m := range report.Members {
		fmt.Fprintf(out, "%s  %s  %s", m.Name, m.IP, m.ID)
		if report.Shared {
			fmt.Fprint(out, "  可邀请、移除他人、确认退网、管理已托管出口和解散网络")
		} else if m.Issuer != "" {
			fmt.Fprintf(out, "  授权人 %s  权限 %s  到期 %s  有效 %t  可再委派 %t", m.Issuer, strings.Join(m.Scopes, ","), expiryText(m.Expires), m.Active, m.Redelegate)
		}
		fmt.Fprintln(out)
	}
	for _, event := range report.Audit {
		fmt.Fprintf(out, "v%d  %s  %s  %s → %s", event.Version, event.At, event.Action, event.Actor, event.Target)
		if event.Action == "delegate" {
			fmt.Fprintf(out, "  权限 %s  到期 %s  可再委派 %t", strings.Join(event.Scopes, ","), expiryText(event.Expires), event.Redelegate)
		}
		fmt.Fprintln(out)
	}
	return nil
}

func expiryText(expires string) string {
	if expires == "" {
		return "长期"
	}
	return expires
}

type authorityChange struct {
	action, id, scopes, file, digest string
	version                          uint64
	ttl                              time.Duration
	redelegate, apply                bool
}

func (d profile) authorityChange(args []string, out io.Writer) error {
	q := authorityChange{action: args[0]}
	f := flag.NewFlagSet("network authority "+q.action, flag.ContinueOnError)
	f.SetOutput(io.Discard)
	f.StringVar(&q.id, "id", "", "完整目标指纹")
	f.Uint64Var(&q.version, "version", 0, "当前成员表版本")
	f.BoolVar(&q.apply, "apply", false, "执行操作")
	switch q.action {
	case "delegate":
		f.StringVar(&q.scopes, "scopes", "", "管理权限")
		f.DurationVar(&q.ttl, "ttl", 24*time.Hour, "有效时间")
		f.BoolVar(&q.redelegate, "redelegate", false, "允许再委派")
	case "import", "invite":
		f.StringVar(&q.file, "file", "", "申请文件或签名成员表")
		f.StringVar(&q.digest, "sha256", "", "文件摘要")
	case "transfer", "revoke", "remove", "dissolve":
	default:
		return errors.New(authorityHelp)
	}
	if err := f.Parse(args[1:]); err != nil {
		return err
	}
	if f.NArg() != 0 {
		return errors.New(authorityHelp)
	}
	if _, err := hex.DecodeString(q.id); err != nil || len(q.id) != 64 {
		return errors.New("请核对并提供完整的 64 位设备指纹")
	}
	q.id = strings.ToLower(q.id)
	if q.apply && q.version == 0 {
		return errors.New("请先查看 network authority list 并指定当前 -version")
	}
	if !q.apply {
		return q.execute(d, out)
	}
	// Re-read both the signer and roster under the same lock that commits
	// the change. A confirmed device name alone is never an authorization.
	return d.locked(func() error {
		ep, err := d.readEndpoint()
		if err != nil && !os.IsNotExist(err) {
			return err
		}
		if err == nil && ep.CoreVersion != version {
			if live, err := d.legacyRunning(); err != nil || live {
				return errors.New("请先停止旧核心或升级到与命令行相同的版本")
			}
		}
		return q.execute(d, out)
	})
}

func (q authorityChange) execute(d profile, out io.Writer) error {
	k, err := d.keys()
	if err != nil {
		return err
	}
	r, err := d.read()
	if err != nil {
		return err
	}
	if q.version != 0 && q.version != r.Version {
		return fmt.Errorf("成员表已更新到 v%d，请刷新后重新核对", r.Version)
	}
	if r.Dissolved() {
		return errors.New("网络已解散")
	}
	self, ok := r.Find(k.Device.ID())
	if !ok || self.Name != k.Device.Name || !bytes.Equal(self.WireKey, k.Device.WireKey) {
		return errors.New("本机不在有效成员表中，重新加入请导入新版邀请")
	}
	next, plan, err := q.successor(r, k)
	if err != nil {
		return err
	}
	if !q.apply {
		fmt.Fprintf(out, "预览  v%d → v%d  %s\n目标指纹 %s\n", r.Version, next.Version, plan, q.id)
		return nil
	}
	if err := d.save(next); err != nil {
		return err
	}
	fmt.Fprintf(out, "已保存 v%d  %s\n%s\n", next.Version, plan, d.path("network.nri"))
	if q.action == "invite" {
		fmt.Fprintln(out, "入网核对指纹", next.Owner())
	}
	return nil
}

func (q *authorityChange) readInput(dest any) error {
	if q.file == "" {
		return errors.New("请用 -file 指定文件")
	}
	if info, err := os.Lstat(q.file); err != nil || !info.Mode().IsRegular() {
		return errors.New("请输入可读取的普通文件")
	}
	f, err := os.Open(q.file)
	if err != nil {
		return err
	}
	defer f.Close()
	const limit = 2 << 20
	if info, err := f.Stat(); err != nil || !info.Mode().IsRegular() || info.Size() > limit {
		return errors.New("请输入不超过 2 MiB 的普通文件")
	}
	raw, err := io.ReadAll(io.LimitReader(f, limit+1))
	if err != nil || len(raw) > limit {
		return errors.New("无法读取申请或成员表")
	}
	digest := fmt.Sprintf("%x", sha256.Sum256(raw))
	if q.digest != "" && !strings.EqualFold(q.digest, digest) {
		return errors.New("文件摘要已改变，请重新核对")
	}
	q.digest = digest
	if err := json.Unmarshal(raw, dest); err != nil {
		return errors.New("申请文件或签名成员表格式无效")
	}
	return nil
}

// Verify and hash the same bytes before preview or commit. A later commit
// reloads the file and compares it with the digest of the confirmed preview.
func (d profile) checkInvitation(k identity.Keys, path, id, expected string) (identity.Roster, string, error) {
	var r identity.Roster
	if err := k.Device.CheckCurrent(); err != nil {
		return r, "", err
	}
	q := authorityChange{file: path, digest: expected}
	if err := q.readInput(&r); err != nil {
		return r, "", err
	}
	if err := r.VerifyInvitation(id); err != nil {
		return r, "", err
	}
	me, ok := r.Find(k.Device.ID())
	if !ok || me.Name != k.Device.Name || !bytes.Equal(me.WireKey, k.Device.WireKey) {
		return r, "", errors.New("此邀请未授权本机")
	}
	if previous, e := d.read(); e == nil {
		if err := r.VerifySuccessor(previous); err != nil {
			if !previous.Shared() || !r.Shared() {
				return r, "", err
			}
			// Two issuers can independently approve this guest's request.
			// The second invitation cannot discard the first approval.
			merged, mergeErr := previous.MergeInvitations(r)
			if mergeErr != nil {
				return r, "", mergeErr
			}
			r = merged
		}
	} else if !os.IsNotExist(e) {
		return r, "", e
	}
	return r, q.digest, nil
}

func (q authorityChange) successor(r identity.Roster, k identity.Keys) (identity.Roster, string, error) {
	var next identity.Roster
	var plan string
	var err error
	target, ok := r.Find(q.id)
	if r.Shared() && (q.action == "delegate" || q.action == "revoke" || q.action == "transfer") {
		return next, "", errors.New("全员共管网络不支持委派、撤销单项管理权限或转移建网权")
	}
	if q.action == "dissolve" && q.id != k.Device.ID() {
		return next, "", errors.New("解散操作需要核对本机完整设备指纹")
	}
	if q.action != "import" && q.action != "invite" && !ok {
		return next, "", errors.New("当前成员表没有该指纹")
	}
	switch q.action {
	case "delegate":
		if q.ttl < 0 || q.scopes == "" {
			return next, "", errors.New("请指定有效权限范围和非负的有效期")
		}
		var expiry time.Time
		if q.ttl > 0 {
			expiry = time.Now().Add(q.ttl)
		}
		scopes := strings.Split(q.scopes, ",")
		for i, v := range scopes {
			scopes[i] = strings.TrimSpace(v)
		}
		next, err = r.Grant(k, q.id, scopes, expiry, q.redelegate)
		plan = fmt.Sprintf("委派给 %s  权限 %s  到期 %s  可再委派 %t", target.Name, strings.Join(scopes, ","), expiryText(authorityTime(expiry)), q.redelegate)
	case "revoke":
		next, err = r.Revoke(k, q.id)
		plan = "撤销 " + target.Name + " 的权限及下级委派"
	case "transfer":
		next, err = r.Transfer(k, q.id)
		plan = "移交给 " + target.Name + "，交换双方虚拟 IP，本机降为普通成员，清除原委派"
	case "dissolve":
		if !r.Shared() && q.id != r.Owner() {
			return next, "", errors.New("此网络仅建网者可以解散")
		}
		next, err = r.Dissolve(k)
		plan = "解散网络，成员收到此签名记录后停止使用，无法撤销"
	case "remove":
		next, err = r.Remove(k, target.Name)
		plan = "移除成员 " + target.Name
	case "invite":
		var req identity.Request
		if err := q.readInput(&req); err != nil {
			return next, "", err
		}
		if req.Device.ID() != q.id {
			return next, "", errors.New("申请设备指纹不匹配")
		}
		next, err = r.Invite(k, req)
		plan = "邀请 " + req.Device.Name + "，请将新版签名成员表交给该设备"
	case "import":
		if err := q.readInput(&next); err != nil {
			return next, "", err
		}
		if next.Owner() != q.id {
			return next, "", errors.New("新签名成员表的建网者或共管网络指纹不匹配")
		}
		plan = "导入签名成员表"
		if err := next.VerifySuccessor(r); err != nil {
			if !r.Shared() || !next.Shared() {
				return next, "", err
			}
			merged, mergeErr := r.MergeInvitations(next)
			if mergeErr != nil {
				return next, "", mergeErr
			}
			plan = fmt.Sprintf("合并共管邀请，保留双方签名，成员数 %d → %d。请核对合并后的虚拟 IP", len(r.Members), len(merged.Members))
			next = merged
		}
		if next.Dissolved() {
			plan += "，网络将永久解散"
		} else if _, present := next.Find(k.Device.ID()); !present {
			plan += "，本机成员资格将失效"
		} else if next.Owner() != r.Owner() {
			plan += "，建网者将变更"
		}
	default:
		return next, "", errors.New(authorityHelp)
	}
	return next, plan, err
}
