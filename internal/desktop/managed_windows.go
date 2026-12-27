package desktop

import (
	"bytes"
	"context"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"math"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"syscall"
	"time"

	"golang.org/x/sys/windows"
)

type managedPanel struct {
	managedBusy                                                    bool
	managedAt                                                      time.Time
	managedLast                                                    managedView
	managedState                                                   *control
	managedLink, managedCert, managedMaintenance, managedOperation *control
}
type managedProbe struct {
	Task            string
	MaintenanceTask string
	Paused          bool
	Adapter         bool
	Route           bool
}
type managedView struct {
	State, Link, Certificate, Maintenance string
	Operation                             string
	CanConnect, CanDisconnect             bool
}
type maintenanceRecord struct {
	Status   string    `json:"status"`
	Reason   string    `json:"reason"`
	Checked  time.Time `json:"checked_at_utc"`
	Firewall struct {
		Source string `json:"source_cidr"`
	} `json:"firewall"`
}

func managedBase() string   { return filepath.Join(os.Getenv("LOCALAPPDATA"), "Norain3", "dev8") }
func managedSecure() string { return filepath.Join(os.Getenv("ProgramFiles"), "Norain3-dev8") }

func managedSummary(base string, p managedProbe, reachable bool, probeErr error, now time.Time) managedView {
	v := managedView{State: "未部署", Link: "当前电脑尚未配置 Norain 独立虚拟组网。", Certificate: "设备证书不可用", Maintenance: "自动维护尚未配置"}
	if _, err := os.Stat(filepath.Join(base, "managed.json")); err != nil {
		return v
	}
	v.Link = "Windows  10.203.48.2  →  S1  10.203.48.1\n公网 QUIC · WLAN · 专用网卡 norain-vnet8"
	v.State = "已断开"
	disabled := false
	if _, err := os.Stat(filepath.Join(base, "DISABLED")); err == nil {
		disabled = true
	}
	switch {
	case disabled:
		v.State = "已手动停用"
	case probeErr != nil:
		v.State = "状态读取失败"
	case p.Paused:
		v.State = "已暂停连接"
	case p.Adapter && p.Route && reachable:
		v.State = "已连接 · 虚拟链路可达"
	case p.Task == "Running":
		v.State = "连接中 · 等待虚拟链路"
	case p.Adapter || p.Route:
		v.State = "连接异常 · 请断开后重试"
	}
	v.CanConnect = false // enabled only after a current certificate is parsed below
	v.CanDisconnect = !disabled && probeErr == nil && (p.Adapter || p.Route || p.Task == "Running")
	if probeErr != nil {
		v.Link += "\n无法读取专用网卡或任务状态，请刷新重试。"
	}
	raw, err := os.ReadFile(filepath.Join(base, "VirtualClient", "device.crt"))
	if err == nil {
		block, _ := pem.Decode(raw)
		if block != nil {
			cert, err := x509.ParseCertificate(block.Bytes)
			if err == nil {
				v.CanConnect = !disabled && probeErr == nil && !p.Adapter && p.Task != "Running" && p.Task != "Disabled" && p.Task != ""
				remaining := int(math.Ceil(cert.NotAfter.Sub(now).Hours() / 24))
				state := fmt.Sprintf("剩余 %d 天", remaining)
				if !now.Before(cert.NotAfter) {
					state = "已过期"
					v.CanConnect = false
				} else if now.Before(cert.NotBefore) {
					state = "尚未生效"
					v.CanConnect = false
				}
				v.Certificate = fmt.Sprintf("设备 C1 · %s\n生效  %s\n到期  %s\n每张 180 天 · 剩余 30 天自动续签", state, cert.NotBefore.Local().Format("2006-01-02 15:04 MST"), cert.NotAfter.Local().Format("2006-01-02 15:04 MST"))
			}
		}
	}
	var m maintenanceRecord
	data, err := os.ReadFile(filepath.Join(base, "maintenance-status.json"))
	if err == nil && json.Unmarshal(bytes.TrimPrefix(data, []byte{0xef, 0xbb, 0xbf}), &m) == nil && !m.Checked.IsZero() {
		label := "正常"
		if m.Status != "active" {
			label = "需要处理"
		} else if now.Sub(m.Checked) > 12*time.Minute || m.Checked.After(now.Add(time.Minute)) {
			label = "状态已过时"
		}
		if p.MaintenanceTask == "Disabled" || p.MaintenanceTask == "" {
			label = "维护任务未启用"
		}
		if disabled {
			label = "已停用"
		}
		v.Maintenance = fmt.Sprintf("自动维护 · %s\n最近检查  %s\nWindows 任务  %s\n每 5 分钟检查 · 登录后运行\nUDP 来源  %s", label, m.Checked.Local().Format("01-02 15:04:05 MST"), p.MaintenanceTask, m.Firewall.Source)
		if m.Reason != "" {
			v.Maintenance += "\n" + m.Reason
		}
	} else {
		v.Maintenance = "自动维护 · 状态记录不可用\n请检查本机维护任务。"
	}
	return v
}

// All privileged operations target the installed fixed-pair helper. Neither
// editable form fields nor managed.json supply executable paths or arguments.
func managedControl(action string, hwnd uintptr) error {
	if action != "connect" && action != "disconnect" {
		return fmt.Errorf("无效操作")
	}
	script := filepath.Join(managedSecure(), "virtual-control.ps1")
	if _, err := os.Stat(script); err != nil {
		return fmt.Errorf("组网控制组件未安装，请使用新版桌面包更新部署")
	}
	ps := filepath.Join(os.Getenv("SystemRoot"), "System32", "WindowsPowerShell", "v1.0", "powershell.exe")
	args := `-NoProfile -WindowStyle Hidden -File "` + script + `" -Action ` + action
	return windows.ShellExecute(windows.Handle(hwnd), wide("runas"), wide(ps), wide(args), wide(managedSecure()), 0)
}

func readManaged(ctx context.Context) managedView {
	base := managedBase()
	if _, err := os.Stat(filepath.Join(base, "managed.json")); err != nil {
		return managedSummary(base, managedProbe{}, false, nil, time.Now())
	}
	script := `[Console]::OutputEncoding=[Text.UTF8Encoding]::new($false); $ErrorActionPreference='Stop';
 $t=Get-ScheduledTask -TaskName 'Norain3-dev8-VirtualNetwork' -ErrorAction SilentlyContinue;
 $m=Get-ScheduledTask -TaskName 'Norain3-dev8-CertificateRefresh' -ErrorAction SilentlyContinue;
 $a=Get-NetAdapter -Name 'norain-vnet8' -ErrorAction SilentlyContinue;
 $ip=@(Get-NetIPAddress -InterfaceAlias 'norain-vnet8' -AddressFamily IPv4 -ErrorAction SilentlyContinue | Where-Object IPAddress -eq '10.203.48.2');
 $r=@(Get-NetRoute -DestinationPrefix '10.203.48.0/30' -ErrorAction SilentlyContinue | Where-Object {$_.InterfaceIndex -eq $a.ifIndex -and $_.NextHop -eq '0.0.0.0'});
 @{Task=[string]$t.State;MaintenanceTask=[string]$m.State;Paused=(Test-Path -LiteralPath (Join-Path $env:ProgramFiles 'Norain3-dev8\VIRTUAL_PAUSED'));Adapter=($a.Status -eq 'Up' -and $ip.Count -gt 0);Route=($r.Count -gt 0)} | ConvertTo-Json -Compress`
	cmd := exec.CommandContext(ctx, filepath.Join(os.Getenv("SystemRoot"), "System32", "WindowsPowerShell", "v1.0", "powershell.exe"), "-NoProfile", "-NonInteractive", "-Command", script)
	cmd.SysProcAttr = &syscall.SysProcAttr{HideWindow: true}
	raw, err := cmd.Output()
	var p managedProbe
	if err == nil {
		err = json.Unmarshal(raw, &p)
	}
	reachable := false
	if err == nil && p.Adapter && p.Route && !p.Paused {
		d := net.Dialer{Timeout: 1500 * time.Millisecond, LocalAddr: &net.TCPAddr{IP: net.ParseIP("10.203.48.2")}}
		c, e := d.DialContext(ctx, "tcp", "10.203.48.1:22")
		if e == nil {
			reachable = true
			c.Close()
		}
	}
	v := managedSummary(base, p, reachable, err, time.Now())
	var op struct {
		State, Message string
		Checked        time.Time `json:"checked_at_utc"`
	}
	if data, e := os.ReadFile(filepath.Join(managedSecure(), "virtual-control-status.json")); e == nil && json.Unmarshal(bytes.TrimPrefix(data, []byte{0xef, 0xbb, 0xbf}), &op) == nil {
		v.Operation = "最近操作 · " + op.Checked.Local().Format("15:04:05") + "\n" + op.Message
		if op.State == "running" && time.Since(op.Checked) < time.Minute {
			v.CanConnect = false
			v.CanDisconnect = false
		}
	}
	return v
}

func (ui *widgets) buildManaged() {
	ui.beginGroup()
	w := ui.w
	w.section("独立虚拟组网", 28, 202, 421)
	ui.managedState = w.label("正在读取连接状态…", 28, 239, 421, 48)
	ui.managedState.color = materialPrimary
	ui.managedLink = w.label("", 28, 293, 421, 94)
	ui.actions["virtualConnect"] = w.button("连接虚拟网络", 28, 402, 202, func() { ui.virtualAction("connect") })
	ui.actions["virtualDisconnect"] = w.button("断开虚拟网络", 246, 402, 203, func() { ui.virtualAction("disconnect") })
	ui.actions["virtualRefresh"] = w.button("刷新状态", 28, 453, 421, func() { ui.refreshManaged(true) })
	ui.managedOperation = w.label("断开仅暂停组网，证书自动维护继续运行。\n网卡操作需要 Windows 管理员确认。", 28, 510, 421, 66)
	w.section("设备证书与自动维护", 504, 202, 428)
	ui.managedCert = w.label("正在读取证书…", 504, 239, 428, 122)
	ui.managedMaintenance = w.label("正在读取维护记录…", 504, 377, 428, 168)
	ui.endGroup("network")
}
func (ui *widgets) showManaged(v managedView) {
	ui.managedLast = v
	if ui.page == "network" {
		ui.nodeHeading.set("虚拟组网")
		ui.node.set(v.State)
	}
	ui.managedState.set(v.State)
	ui.managedLink.set(v.Link)
	ui.managedCert.set(v.Certificate)
	ui.managedMaintenance.set(v.Maintenance)
	ui.actions["virtualConnect"].enable(v.CanConnect)
	ui.actions["virtualDisconnect"].enable(v.CanDisconnect)
	if v.Operation != "" {
		ui.managedOperation.set(v.Operation)
	}
}
func (ui *widgets) refreshManaged(force bool) {
	if ui.w.hidden || ui.closing || ui.managedBusy || !force && time.Since(ui.managedAt) < 10*time.Second {
		return
	}
	ui.managedBusy = true
	ui.managedAt = time.Now()
	go func() {
		ctx, cancel := context.WithTimeout(ui.core.lifetime, 18*time.Second)
		defer cancel()
		v := readManaged(ctx)
		ui.w.post(func() {
			ui.managedBusy = false
			if !ui.closing {
				ui.showManaged(v)
			}
		})
	}()
}
func (ui *widgets) virtualAction(action string) {
	if ui.w.hidden || ui.closing {
		return
	}
	err := managedControl(action, ui.w.hwnd)
	if err != nil {
		ui.managedOperation.set("操作未完成：" + err.Error())
		return
	}
	ui.managedOperation.set("已请求" + map[string]string{"connect": "连接", "disconnect": "断开"}[action] + "，正在等待系统确认和任务完成。\n状态会自动刷新；取消 UAC 时连接保持原状。")
	ui.managedAt = time.Time{}
	ui.refreshManaged(true)
}
