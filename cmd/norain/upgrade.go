package main

import (
	"bytes"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"runtime"
	"strings"
	"time"

	"norain.local/norain/internal/app"
	"norain.local/norain/internal/identity"
	"norain.local/norain/internal/instancelock"
	"norain.local/norain/internal/network"
	"norain.local/norain/internal/network/tunnel"
	"norain.local/norain/internal/proxy"
	"norain.local/norain/internal/transfer"
)

// Only publish explicitly selected public fields. In particular, never include
// raw decoder errors, which can contain credentials, paths or user rules.
type upgradeReport struct {
	endpoint        endpoint
	liveState       *app.Snapshot
	refreshed       time.Time
	Program         string `json:"program"`
	CoreVersion     string `json:"core_version,omitempty"`
	ProfileFormat   int    `json:"profile_format"`
	ProtocolMin     int    `json:"protocol_min"`
	ProtocolMax     int    `json:"protocol_max"`
	DesktopAPI      int    `json:"desktop_api"`
	LiveCheck       bool   `json:"live_check"`
	DeferredHistory bool   `json:"history_deferred,omitempty"`
	PolicySHA256    string `json:"policy_sha256,omitempty"`
	PID             int    `json:"pid"`
	PeersOnline     int    `json:"peers_online"`
	ExitReady       bool   `json:"exit_ready"`
	Jobs            int    `json:"jobs"`
	System          bool   `json:"system"`
	ProxyActive     bool   `json:"proxy_active"`
	ProviderActive  bool   `json:"provider_active"`
	Verification    string `json:"verification,omitempty"`
	OfflineCheck    bool   `json:"offline_check"`
	State           string `json:"state"`
	Dissolved       bool   `json:"dissolved,omitempty"`
	Shared          bool   `json:"shared,omitempty"`
	DeviceID        string `json:"device_id,omitempty"`
	OwnerID         string `json:"owner_id,omitempty"`
	IP              string `json:"ip,omitempty"`
	RosterVersion   uint64 `json:"roster_version,omitempty"`
	Error           string `json:"error,omitempty"`
}

func (d profile) upgrade(args []string, out io.Writer) error {
	if len(args) == 0 {
		return errors.New(upgradeHelp)
	}
	switch args[0] {
	case "latest":
		return latestCommand(args[1:], out)
	case "cleanup":
		f := flag.NewFlagSet("upgrade cleanup", flag.ContinueOnError)
		var p policyMigration
		f.StringVar(&p.restore, "restore-policy", "", "安装事务中的代理策略")
		f.StringVar(&p.digest, "policy-sha256", "", "受保护的策略摘要")
		if err := f.Parse(args[1:]); err != nil {
			return err
		}
		if f.NArg() != 0 || p.restore == "" || !p.valid(1) {
			return errors.New(upgradeHelp)
		}
		return d.cleanupPolicy(p)
	case "stop":
		f := flag.NewFlagSet("upgrade stop", flag.ContinueOnError)
		pid := f.Int("pid", 0, "已核实的进程 ID")
		if err := f.Parse(args[1:]); err != nil {
			return err
		}
		if f.NArg() != 0 {
			return errors.New(upgradeHelp)
		}
		return d.stopVerified(*pid)
	case "fetch", "verify":
		return packageCommand(args, out)
	case "check", "health", "snapshot":
	default:
		return errors.New(upgradeHelp)
	}
	f := flag.NewFlagSet("upgrade "+args[0], flag.ContinueOnError)
	var dest string
	var pid int
	var timeout time.Duration
	var live bool
	var install bool
	var migration policyMigration
	switch args[0] {
	case "check":
		f.BoolVar(&live, "live", false, "只检查磁盘配置，允许正在运行")
	case "snapshot":
		f.StringVar(&dest, "out", "", "私有配置副本目录")
	case "health":
		live = true
		f.BoolVar(&install, "install", false, "安装器检查子网络是否已停机")
		f.StringVar(&migration.save, "save-policy", "", "安装器专用，暂存旧版内存中的代理策略")
		f.StringVar(&migration.restore, "restore-policy", "", "安装器专用，核对并恢复原代理策略")
		f.StringVar(&migration.digest, "policy-sha256", "", "受保护的原代理策略摘要")
		f.IntVar(&pid, "pid", 0, "预期核心 PID")
		f.DurationVar(&timeout, "timeout", 12*time.Second, "本地健康检查超时")
	}
	offline := f.Bool("offline", false, "检查核心锁和写入锁")
	empty := f.Bool("allow-empty", false, "允许尚未初始化设备的目录")
	asJSON := f.Bool("json", false, "输出 JSON")
	if err := f.Parse(args[1:]); err != nil {
		return err
	}
	if f.NArg() != 0 || live && *offline || pid < 0 || args[0] == "health" && (timeout <= 0 || timeout > 2*time.Minute || !migration.valid(pid)) {
		return errors.New(upgradeHelp)
	}
	report := upgradeReport{Program: version, OfflineCheck: *offline, LiveCheck: live, State: "unknown",
		ProfileFormat: profileFormat, DesktopAPI: desktopAPI,
		ProtocolMin: network.MinimumProtocolVersion, ProtocolMax: network.ProtocolVersion}
	var err error
	if args[0] == "health" {
		if install {
			err = d.checkChildren()
		}
		if err == nil {
			err = d.health(&report, pid, timeout, migration)
		}
	} else {
		err = d.inspect(&report, *empty || args[0] == "snapshot")
		if err == nil {
			err = d.checkChildren()
		}
		if err == nil && args[0] == "snapshot" {
			err = d.snapshotProfile(dest, report)
		}
	}
	if err != nil {
		report.Error = err.Error()
	}
	if *asJSON {
		if encErr := json.NewEncoder(out).Encode(report); encErr != nil {
			return encErr
		}
	} else if err == nil {
		if args[0] == "health" {
			fmt.Fprintf(out, "本机核心 pid=%d  可达成员=%d  出口就绪=%t  文件任务=%d  验证=%s\n", report.PID, report.PeersOnline, report.ExitReady, report.Jobs, report.Verification)
		}
		if args[0] == "snapshot" {
			fmt.Fprintln(out, "已创建私有恢复点，请勿共享其中的密钥。")
		}
		fmt.Fprintf(out, "Norain %s  本地配置检查通过  状态=%s  离线锁检查=%t\n", version, report.State, *offline)
		fmt.Fprintf(out, "控制协议 %d–%d  桌面接口 %d  配置格式 %d\n", report.ProtocolMin, report.ProtocolMax, report.DesktopAPI, report.ProfileFormat)
		if report.DeferredHistory {
			fmt.Fprintln(out, "旧版正在运行，文件任务的磁盘记录将在正常停机后验证。")
		}
		if report.DeviceID != "" {
			fmt.Fprintln(out, "设备指纹", report.DeviceID)
		}
		if report.Shared {
			fmt.Fprintf(out, "全员共管  网络指纹 %s  成员表 v%d  已解散=%t\n", report.OwnerID, report.RosterVersion, report.Dissolved)
		} else if report.Dissolved {
			fmt.Fprintf(out, "网络已解散，保留建网者指纹 %s 和签名解散记录 v%d。\n", report.OwnerID, report.RosterVersion)
		} else if report.State == "revoked" {
			fmt.Fprintf(out, "已退出或被移除，保留建网者指纹 %s 和签名成员表 v%d，重新加入需要新版邀请。\n", report.OwnerID, report.RosterVersion)
		} else if report.OwnerID != "" {
			fmt.Fprintf(out, "建网者指纹 %s  成员表 v%d  虚拟地址 %s\n", report.OwnerID, report.RosterVersion, report.IP)
		}
	}
	return err
}

// The roster must already have passed d.read. Absence alone can also mean
// someone copied a different network's roster into this profile. Require the
// exact local checkpoint or signed history proving a committed departure.
func (d profile) verifiedDeparture(deviceID string, r identity.Roster) bool {
	if _, present := r.Find(deviceID); present {
		return false
	}
	m, err := d.markFor(r)
	return err == nil && m.Device == deviceID && (m.matches(r) ||
		r.ProvesDeparture(deviceID, m.Owner, m.Version, m.Signature, m.Managed))
}

func (d profile) inspect(report *upgradeReport, allowEmpty bool) error {
	dir := string(d)
	if info, err := os.Stat(dir); err != nil || !info.IsDir() {
		if os.IsNotExist(err) && allowEmpty {
			if _, e := os.Lstat(dir); os.IsNotExist(e) {
				report.State = "empty"
				return nil
			}
		}
		return errors.New("配置目录不存在或无法访问，请核对 -dir")
	}
	if report.OfflineCheck {
		busy, err := instancelock.Busy(dir)
		if err != nil || busy {
			return errors.New("核心锁被占用或无法检查，请先正常退出节点并等待升级结束")
		}
		if err := instancelock.CheckWriter(dir); err != nil {
			return errors.New("配置写入锁被占用或无法检查，请先确认其他操作已完成")
		}
	}
	present := map[string]bool{}
	for _, name := range append(profileFilesToSave(), "control.key") {
		info, err := os.Lstat(d.path(name))
		if os.IsNotExist(err) {
			continue
		}
		if err != nil || !info.Mode().IsRegular() {
			return fmt.Errorf("%s 无法检查或不是普通文件", name)
		}
		present[name] = true
	}
	if !report.LiveCheck {
		if active, err := d.legacyRunning(); err != nil || active {
			return errors.New("检测到运行中的控制端口或无法核实 control.key，请先正常退出节点并检查配置目录")
		}
	}
	if err := d.inspectSettings(present); err != nil {
		return err
	}
	if !present["device.key"] {
		if err := d.canInitialize(); err != nil {
			return err
		}
		if !allowEmpty {
			return errors.New("未找到设备身份，请核对原配置目录")
		}
		report.State = "empty"
		return nil
	}
	k, err := d.keys()
	if err != nil {
		return errors.New("无法验证 device.key，请恢复原设备密钥")
	}
	if err := k.Device.CheckCurrent(); err != nil {
		return err
	}
	report.DeviceID = k.Device.ID()
	if !present["network.nri"] {
		m, markErr := d.mark()
		if markErr != nil || m.Version != 0 || (m.Next != nil && m.Device != report.DeviceID) || present["provider.key"] || present["acme.key"] || present["app-proxy.key"] || present["transfers.json"] || present["proxy-settings.json"] {
			return errors.New("已有网络相关数据但缺少 network.nri，请恢复最新签名成员表")
		}
		report.State = "pending"
		return nil
	}
	r, err := d.read()
	if err != nil {
		return errors.New("network.nri 验签或 membership.guard 版本校验失败，请核对原身份和最新成员表")
	}
	me, member := r.Find(report.DeviceID)
	if !member && !d.verifiedDeparture(report.DeviceID, r) {
		return errors.New("本机不在签名成员表中，缺少匹配的退网版本记录，请核对原身份和最新签名成员表")
	}
	if member && (!bytes.Equal(me.WireKey, k.Device.WireKey) || me.Name != k.Device.Name) {
		return errors.New("设备密钥或名称与签名成员表不一致")
	}
	if err := proxy.ValidateProvider(dir, r); err != nil {
		return errors.New("provider.key 无法验证，请核对出口授权配置与最新成员表")
	}
	// On Windows even a FILE_SHARE_DELETE reader can block 3.0.0/1's
	// rename and fail an active transfer. During legacy handoff, use the
	// authenticated jobs API and defer disk validation to the locked copy.
	if runtime.GOOS == "windows" && report.LiveCheck && present["control.key"] {
		ep, err := d.readEndpoint()
		report.DeferredHistory = err == nil && ep.CoreVersion == ""
	}
	if !report.DeferredHistory && transfer.ValidateHistoryVersion(dir, r.Version) != nil {
		return errors.New("transfers.json 传输记录无效或引用了更新的成员表")
	}
	report.RosterVersion, report.OwnerID = r.Version, r.Owner()
	report.Shared = r.Shared()
	if !member {
		report.State, report.IP = "revoked", ""
		report.Dissolved = r.Dissolved()
		return nil
	}
	report.IP = me.IP.String()
	report.State = "member"
	if !report.Shared && report.OwnerID == report.DeviceID {
		report.State = "owner"
	}
	return nil
}

func (d profile) inspectSettings(present map[string]bool) error {
	if present["app-proxy.key"] && app.ValidateAppProxy(string(d)) != nil {
		return errors.New("app-proxy.key 应用代理配置无效或无法读取")
	}
	if present["acme.key"] && proxy.ValidateTLS(string(d)) != nil {
		return errors.New("acme.key 证书配置无效或无法读取")
	}
	if err := app.ValidateProxyPreference(string(d)); err != nil {
		return errors.New("proxy-settings.json 代理设置无效或无法读取")
	}
	if present["desktop-reconnect"] {
		b, err := os.ReadFile(d.path("desktop-reconnect"))
		if err != nil || (string(b) != "on" && string(b) != "off") {
			return errors.New("desktop-reconnect 重连设置无效")
		}
	}
	if present["tun-name.txt"] {
		b, err := os.ReadFile(d.path("tun-name.txt"))
		if err != nil || tunnel.ValidateName(strings.TrimSpace(string(b))) != nil {
			return errors.New("tun-name.txt 虚拟网卡名称无效")
		}
	}
	if present["enhanced-rules.txt"] {
		b, err := os.ReadFile(d.path("enhanced-rules.txt"))
		if err != nil {
			return errors.New("enhanced-rules.txt 无法读取")
		}
		if _, err := proxy.Enhanced(string(b), "PROXY"); err != nil {
			return errors.New("enhanced-rules.txt 增强分流规则无效")
		}
	}
	return nil
}
