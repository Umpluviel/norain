//go:build windows && norain_settings

package main

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"golang.org/x/sys/windows"
	"norain.local/norain/internal/platform"
	"norain.local/norain/internal/version"
)

func main() {
	login := len(os.Args) == 2 && os.Args[1] == "--login"
	if err := settingsMain(login); err != nil {
		// Login never prompts for more permissions or missing configuration.
		if !login {
			windows.MessageBox(0, wide(err.Error()), wide("Norain · 启动设置"), windows.MB_ICONERROR)
		}
		os.Exit(1)
	}
}

func installed(dir string) ([]string, error) {
	var m struct {
		platform.Manifest
		SetupVersion string `json:"setup_version"`
	}
	if err := loginJSON(filepath.Join(dir, "install-manifest.json"), &m); err != nil {
		return nil, err
	}
	// A standalone CLI install shares the directory but does not own settings.
	if m.SetupVersion != version.Current || m.Dir != dir || len(m.Binaries) == 0 {
		return nil, errors.New("请先用同版本安装器安装 Norain")
	}
	for i, b := range m.Binaries {
		if !slices.Contains(consolePrograms, b) || slices.Contains(m.Binaries[:i], b) {
			return nil, errors.New("安装记录包含未知或重复的程序")
		}
		info, err := os.Lstat(filepath.Join(dir, b))
		if err != nil || !info.Mode().IsRegular() || info.Size() == 0 {
			return nil, fmt.Errorf("组件 %s 缺失或无效，请用同版本安装器修复", b)
		}
	}
	return m.Binaries, nil
}

func settingsMain(login bool) error {
	if !login && len(os.Args) != 1 {
		return errors.New("请双击启动设置程序")
	}
	dir, err := platform.DefaultInstallDir()
	if err != nil {
		return err
	}
	exe, err := os.Executable()
	if err != nil || !filepath.IsAbs(dir) || !strings.EqualFold(exe, filepath.Join(dir, settingsName)) {
		return errors.New("请使用当前用户安装目录中的启动设置程序")
	}
	bins, err := installed(dir)
	if err != nil {
		return err
	}
	current, err := readStartup(dir)
	if err != nil {
		return err
	}
	if login {
		if current != settingsName {
			return errors.New("未启用登录计划")
		}
		return onLogin(dir, bins)
	}
	var p loginPlan
	var warning string
	if current == settingsName || current == "" {
		p, err = readPlan(dir)
		if err != nil {
			if current == settingsName || !os.IsNotExist(err) {
				warning = "上一次设置无法读取。可以关闭登录自启，或重新配置。"
			}
			p = loginPlan{}
		}
	} else {
		p.Binary = current
	}
	if !slices.Contains(bins, p.Binary) {
		if p.Binary != "" {
			warning = "所选组件已移除，请重新选择并保存。"
		}
		p = loginPlan{Binary: bins[0]}
		for _, b := range bins {
			if b != "norain-server.exe" {
				p.Binary = b
				break
			}
		}
	}
	if p.Port == "" {
		p.Port = "1080"
	}
	if p.Bind == "" {
		p.Bind = "127.0.0.1"
	}
	return settingsWindow(dir, bins, current, p, warning)
}

type loginResult struct {
	Time    string
	Message string
}

func resultPath(dir string) string { return filepath.Join(filepath.Dir(dir), "login-result.json") }

func onLogin(dir string, bins []string) (result error) {
	defer func() {
		note := "已处理登录任务"
		if result != nil {
			note = result.Error()
		}
		_ = writeJSON(resultPath(dir), loginResult{time.Now().Format("01-02 15:04"), note})
	}()
	p, err := readPlan(dir)
	if err != nil {
		return errors.New("登录计划无法读取，请重新保存启动设置")
	}
	if !slices.Contains(bins, p.Binary) {
		return errors.New("计划中的组件未安装")
	}
	return launchLogin(dir, p)
}

func writeJSON(path string, value any) error {
	data, err := json.MarshalIndent(value, "", "  ")
	if err != nil {
		return err
	}
	return writeSettingsData(path, data)
}

func writeSettingsData(path string, data []byte) error {
	if len(data) > 64<<10 {
		return errors.New("设置过长")
	}
	fi, err := os.Lstat(path)
	if err != nil && !os.IsNotExist(err) {
		return err
	}
	if fi != nil && !fi.Mode().IsRegular() {
		return errors.New("不覆盖链接或特殊文件")
	}
	f, err := os.CreateTemp(filepath.Dir(path), ".login-*")
	if err != nil {
		return err
	}
	defer os.Remove(f.Name())
	_, err = f.Write(data)
	if err == nil {
		err = f.Sync()
	}
	if e := f.Close(); err == nil {
		err = e
	}
	if err != nil {
		return err
	}
	return os.Rename(f.Name(), path)
}

// Keep the old file intact until the login item is committed. Publish and
// restore only to vacant paths so a concurrent replacement is never overwritten.
func commitLoginPlan(path string, plan loginPlan, commit func() error) error {
	data, err := json.MarshalIndent(plan, "", "  ")
	if err != nil {
		return err
	}
	stage, err := os.MkdirTemp(filepath.Dir(path), ".login-plan-*")
	if err != nil {
		return err
	}
	defer os.Remove(stage)
	next, old := filepath.Join(stage, "new"), filepath.Join(stage, "old")
	if err := writeSettingsData(next, data); err != nil {
		return err
	}
	defer os.Remove(next)
	info, err := os.Lstat(path)
	if err != nil && !os.IsNotExist(err) {
		return err
	}
	if info != nil {
		if !info.Mode().IsRegular() {
			return errors.New("不覆盖链接或特殊文件")
		}
		if err := os.Rename(path, old); err != nil {
			return err
		}
	}
	restore := func(cause error) error {
		if info != nil {
			if err := os.Link(old, path); err != nil {
				return errors.Join(cause, fmt.Errorf("旧计划保留在 %s：%w", old, err))
			}
			return errors.Join(cause, os.Remove(old))
		}
		return cause
	}
	if err := os.Link(next, path); err != nil {
		return restore(err)
	}
	if err := commit(); err != nil {
		conflict := func() error {
			if info != nil {
				return errors.Join(err, fmt.Errorf("已保留外部变动，旧计划位于 %s", old))
			}
			return errors.Join(err, errors.New("已保留外部变动"))
		}
		a, e1 := os.Lstat(next)
		before, statErr := os.Lstat(path)
		if e1 != nil || statErr != nil || !os.SameFile(a, before) {
			return conflict()
		}
		// Check the file we actually moved, including edits through the hard link.
		current := filepath.Join(stage, "current")
		if moveErr := os.Rename(path, current); moveErr != nil {
			return errors.Join(err, fmt.Errorf("计划已移除或无法回退，请检查 %s：%w", stage, moveErr))
		}
		b, e2 := os.Lstat(current)
		if e2 == nil && os.SameFile(a, b) && b.Size() == int64(len(data)) {
			if got, e := os.ReadFile(current); e == nil && bytes.Equal(got, data) {
				return restore(errors.Join(err, os.Remove(current)))
			}
		}
		if e := os.Link(current, path); e != nil {
			return errors.Join(err, fmt.Errorf("外部变动保留在 %s：%w", current, e))
		}
		return errors.Join(conflict(), os.Remove(current))
	}
	if info != nil {
		return os.Remove(old)
	}
	return nil
}

func saveStartup(dir, expected string, enabled bool, p loginPlan) (string, error) {
	if enabled {
		if _, err := consoleCommand(dir, settingsName); err != nil {
			return expected, err
		}
	}
	lock := filepath.Join(dir, ".norain-setup.lock")
	if err := os.Mkdir(lock, 0700); err != nil {
		return expected, errors.New("安装目录正在使用，请稍后再保存")
	}
	defer os.Remove(lock)
	now, err := readStartup(dir)
	if err != nil {
		return expected, err
	}
	if now != expected {
		return expected, errors.New("登录项已改变，请关闭窗口后重新打开")
	}
	if !enabled {
		return "", updateStartup(dir, "")
	}
	bins, err := installed(dir)
	if err != nil {
		return expected, err
	}
	if !slices.Contains(bins, p.Binary) {
		return expected, errors.New("所选组件已移除，请返回安装器确认")
	}
	if err := validateLogin(p); err != nil {
		return expected, err
	}
	if now == settingsName {
		return settingsName, writeJSON(loginFile(dir), p)
	}
	if err := commitLoginPlan(loginFile(dir), p, func() error {
		return updateStartup(dir, settingsName)
	}); err != nil {
		return expected, err
	}
	return settingsName, nil
}

func settingsWindow(dir string, bins []string, current string, p loginPlan, warning string) error {
	return showWindow("Norain   启动设置", version.Current+"     ·     当前用户登录后生效，不改变正在运行的程序", 588, func(w *window) {
		enabled := w.check("登录 Windows 时自动启动 Norain", 28, 96, 330)
		enabled.tick(current != "")
		quiet := w.check("静默启动，不打开控制台", 360, 96, 232)
		quiet.tick(p.Quiet)
		var radios []*control
		for i, b := range consolePrograms {
			c := w.add("BUTTON", []string{"客户端", "服务端", "双角色版（客户端）"}[i], 0x10004, 0, 28+182*i, 136, 180, 26, w.body)
			c.tick(b == p.Binary)
			c.onClick = func() {
				p.Binary = b
				for j, r := range radios {
					r.tick(j == i)
				}
			}
			radios = append(radios, c)
		}
		w.section("登录后执行", 28, 183, 564)
		proxy := w.check("自动开启本机 HTTP CONNECT 代理", 28, 214, 345)
		proxy.tick(p.Proxy)
		w.label("端口", 406, 218, 48, 24)
		port := w.edit(p.Port, 463, 211, 129, false)
		w.label("允许的目标", 28, 259, 108, 23)
		allow := w.edit(p.Allow, 142, 255, 450, false)
		w.label("只监听 127.0.0.1，允许单个目标，如 example.org:443。", 142, 291, 450, 24)
		mesh := w.check("自动启动客户端并连接组网", 28, 328, 320)
		mesh.tick(p.Mesh)
		w.label("本机 IP", 352, 331, 68, 24)
		bind := w.edit(p.Bind, 423, 325, 169, false)
		w.label("服务端地址", 28, 375, 106, 24)
		peer := w.edit(p.Peer, 142, 370, 450, false)
		w.label("填写设备 ID 和地址，如 S1@127.0.0.1:4567。", 142, 407, 450, 24)
		w.label("节点目录", 28, 449, 108, 24)
		home := w.edit(p.Home, 142, 444, 450, false)
		w.label("组网必填已有客户端身份目录。仅代理或仅打开控制台时可留空。", 28, 481, 564, 25)
		status := w.label("未勾选代理和组网时，默认只打开控制台。", 28, 520, 315, 60)
		var last loginResult
		if loginJSON(resultPath(dir), &last) == nil {
			status.set("上次任务 " + last.Time + "   " + last.Message)
			w.button("详情", 350, 526, 72, func() {
				windows.MessageBox(windows.HWND(w.hwnd), wide(last.Time+"\n\n"+last.Message), wide("上次登录任务"), windows.MB_OK)
			})
		}
		if warning != "" {
			status.set(warning)
		}
		sync := func() {
			on := enabled.checked()
			for i, b := range consolePrograms {
				radios[i].enable(on && slices.Contains(bins, b))
			}
			proxy.enable(on)
			mesh.enable(on)
			home.enable(on)
			quiet.enable(on && (proxy.checked() || mesh.checked()))
			if !proxy.checked() && !mesh.checked() {
				quiet.tick(false)
			}
			port.enable(on && proxy.checked())
			allow.enable(on && proxy.checked())
			peer.enable(on && mesh.checked())
			bind.enable(on && mesh.checked())
		}
		enabled.onClick = sync
		proxy.onClick = sync
		mesh.onClick = sync
		sync()
		w.button("保存", 430, 526, 80, func() {
			next := loginPlan{Binary: p.Binary, Quiet: quiet.checked(), Proxy: proxy.checked(), Mesh: mesh.checked(),
				Home: strings.TrimSpace(home.text())}
			if next.Proxy {
				next.Port = strings.TrimSpace(port.text())
				next.Allow = strings.TrimSpace(allow.text())
			}
			if next.Mesh {
				next.Peer = strings.TrimSpace(peer.text())
				next.Bind = strings.TrimSpace(bind.text())
			}
			on := enabled.checked()
			if on && (next.Mesh || next.Proxy) {
				if err := validateLogin(next); err != nil {
					w.error(err.Error())
					return
				}
				lines := []string{"确定在下次登录时执行以下操作？", "", next.Binary}
				if next.Proxy {
					lines = append(lines, fmt.Sprintf("本机代理  127.0.0.1:%s  →  %s", next.Port, next.Allow))
				}
				if next.Mesh {
					lines = append(lines, fmt.Sprintf("组网  %s  →  %s", next.Bind, next.Peer))
				}
				if next.Quiet {
					lines = append(lines, "静默运行，不打开控制台")
				} else {
					lines = append(lines, "同时打开本机控制台")
				}
				if !w.ask(strings.Join(lines, "\n")) {
					return
				}
			}
			target, err := saveStartup(dir, current, on, next)
			if err != nil {
				w.error(err.Error())
				return
			}
			current = target
			if on {
				status.set("设置已保存，下次登录时生效。")
			} else {
				status.set("已关闭此安装器的登录自启。")
			}
		})
		w.button("关闭", 518, 526, 74, w.close)
	})
}
