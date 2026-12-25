//go:build norain_settings && windows

package main

import (
	"context"
	"encoding/json"
	"errors"
	"maps"
	"net"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"syscall"
	"time"
	"unicode"

	"golang.org/x/sys/windows"
	"norain.local/norain/internal/nrp"
)

func loginPort(s string) bool {
	n, err := strconv.ParseUint(s, 10, 16)
	return err == nil && n != 0 && strconv.FormatUint(n, 10) == s
}

var loginHostLabel = regexp.MustCompile("^[a-zA-Z0-9]([a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?$")

func loginProxyTarget(addr, listenPort string) bool {
	host, port, err := net.SplitHostPort(addr)
	if err != nil || !loginPort(port) || net.JoinHostPort(host, port) != addr {
		return false
	}
	if ip, err := netip.ParseAddr(host); err == nil {
		return ip.Zone() == "" && (ip.IsGlobalUnicast() || ip.IsLoopback()) &&
			!(ip.IsLoopback() && port == listenPort)
	}
	if len(host) > 253 || strings.Trim(host, "0123456789.") == "" ||
		(strings.EqualFold(host, "localhost") && port == listenPort) {
		return false
	}
	for _, label := range strings.Split(host, ".") {
		if !loginHostLabel.MatchString(label) {
			return false
		}
	}
	return true
}

func loginIP(s string) netip.Addr {
	if s == "localhost" {
		s = nrp.Host
	}
	ip, err := netip.ParseAddr(s)
	if err != nil || ip.Zone() != "" || ip.Is4In6() || !(ip.IsLoopback() || ip.IsPrivate()) {
		return netip.Addr{}
	}
	return ip
}

func loginHome(p loginPlan) (string, error) {
	if p.Home != "" || !p.Proxy || p.Mesh {
		return p.Home, nil
	}
	base, err := os.UserCacheDir()
	if err != nil {
		return "", err
	}
	return filepath.Join(base, "Norain", "proxy"), nil
}

func loginJSON(path string, dst any) error {
	info, err := os.Lstat(path)
	if err != nil {
		return err
	}
	if !info.Mode().IsRegular() || info.Size() > 64<<10 {
		return errors.New("配置文件类型或大小无效")
	}
	data, err := os.ReadFile(path)
	if err != nil {
		return err
	}
	return json.Unmarshal(data, dst)
}

func validateLogin(p loginPlan) error {
	if !slices.Contains(consolePrograms, p.Binary) {
		return errors.New("请选择已安装的 Norain 程序")
	}
	if p.Quiet && !p.Proxy && !p.Mesh {
		return errors.New("静默登录至少需要勾选代理或组网")
	}
	if p.Mesh && (p.Binary == "norain-server.exe" || p.Home == "") {
		return errors.New("组网连接需要客户端或二合一程序，并指定已有客户端身份的 Home")
	}
	if p.Proxy && (!loginPort(p.Port) || !loginProxyTarget(p.Allow, p.Port)) {
		return errors.New("请输入 1–65535 的监听端口及单个目标 HOST:PORT，不能使用凭据、通配符或代理自身")
	}
	home, err := loginHome(p)
	if err != nil {
		return err
	}
	if home != "" {
		if !filepath.IsAbs(home) || len(filepath.VolumeName(home)) != 2 ||
			strings.IndexFunc(home, unicode.IsControl) >= 0 || strings.ContainsAny(home[2:], ":\"") {
			return errors.New("Home 必须是本机绝对目录")
		}
		info, err := os.Lstat(home)
		if !(p.Home == "" && os.IsNotExist(err)) && (err != nil || !info.IsDir() || info.Mode()&os.ModeSymlink != 0) {
			return errors.New("Home 必须是已有的非链接目录")
		}
	}
	modules := map[string]bool{"gui": p.Binary != "norain-server.exe", "proxy": true, "mesh": true}
	if home != "" {
		// Match loadModuleStates: only saved keys override the role defaults.
		var saved map[string]bool
		if err := loginJSON(filepath.Join(home, "modules.json"), &saved); err != nil && !os.IsNotExist(err) {
			return errors.New("无法读取 Home 中的模块配置")
		}
		maps.Copy(modules, saved)
	}
	if !p.Quiet && !modules["gui"] {
		return errors.New("GUI 模块未启用（服务端默认关闭）。请选择已启用 GUI 的 Home，或对代理勾选静默登录")
	}
	if p.Proxy && !modules["proxy"] || p.Mesh && !modules["mesh"] {
		return errors.New("Home 中已停用所选的代理或组网模块")
	}
	if !p.Mesh {
		return nil
	}
	var id nrp.Identity
	if loginJSON(filepath.Join(home, "identity.json"), &id) != nil || !nrp.ValidDeviceID(id.Device) || len(id.Network) != 32 {
		return errors.New("Home 中缺少有效的 identity.json")
	}
	role := strings.ToLower(strings.TrimSpace(id.Role))
	if role == "" {
		role = nrp.InferDeviceRole(id.Device)
	}
	if role != "client" {
		return errors.New("只有客户端身份可执行组网连接")
	}
	// Only inspect file metadata here. The original CLI verifies the identity
	// and certificates under the current user's account at startup.
	for _, file := range []string{"ca.crt", "device.crt", "device.key"} {
		fi, err := os.Lstat(filepath.Join(home, file))
		if err != nil || !fi.Mode().IsRegular() || fi.Size() == 0 {
			return errors.New("Home 中的节点身份文件不完整")
		}
	}
	if p.Bind == "" {
		p.Bind = nrp.Host
	}
	bind := loginIP(p.Bind)
	device, addr, ok := strings.Cut(p.Peer, "@")
	host, port, err := net.SplitHostPort(addr)
	peer := loginIP(host)
	if !ok || err != nil || !nrp.ValidDeviceID(device) || device == id.Device || !loginPort(port) || net.JoinHostPort(host, port) != addr ||
		!bind.IsValid() || !peer.IsValid() || bind.IsLoopback() != peer.IsLoopback() || bind.BitLen() != peer.BitLen() {
		return errors.New("对端格式为 设备ID@IP:端口。绑定与对端必须同为回环或同为局域网私有单播地址，且地址族一致")
	}
	return nil
}

// The CLI owns the node lock and publishes a fresh runtime file only after
// binding its listener. Never connect using a stale file or another node's
// existing runtime address.
func launchLogin(dir string, p loginPlan) error {
	if err := validateLogin(p); err != nil {
		return err
	}
	exe := filepath.Join(dir, p.Binary)
	fi, err := os.Lstat(exe)
	if !filepath.IsAbs(dir) || err != nil || !fi.Mode().IsRegular() {
		return errors.New("找不到已安装的 Norain 程序")
	}
	home, err := loginHome(p)
	if err != nil {
		return err
	}
	command := func(ctx context.Context, args ...string) *exec.Cmd {
		if home != "" {
			args = append(args, "--home", home)
		}
		cmd := exec.CommandContext(ctx, exe, args...)
		cmd.Dir = dir
		cmd.SysProcAttr = &syscall.SysProcAttr{CreationFlags: windows.CREATE_NO_WINDOW}
		return cmd
	}
	var result error
	if p.Proxy {
		listen := net.JoinHostPort(nrp.Host, p.Port)
		cmd := command(context.Background(), "proxy", "serve", "--protocol", "http", "--listen", listen, "--allow", p.Allow)
		_, err := waitLoginService(cmd, filepath.Join(home, "proxy-runtime.json"), listen)
		if err != nil {
			result = errors.Join(result, errors.New("本地代理未启动："+err.Error()))
		}
	}
	if p.Mesh {
		if p.Bind == "" {
			p.Bind = nrp.Host
		}
		bind := loginIP(p.Bind).String()
		cmd := command(context.Background(), "start", "--host", bind)
		done, err := waitLoginService(cmd, filepath.Join(home, "runtime.json"), bind)
		if err == nil {
			ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
			if command(ctx, "status").Run() != nil {
				err = errors.New("无法确认客户端节点状态")
			} else {
				select {
				case <-done:
					err = errors.New("本次启动的节点已退出")
				default:
					// Keep localhost on loopback even if the system resolver was customized.
					peer := strings.Replace(p.Peer, "@localhost:", "@"+nrp.Host+":", 1)
					if command(ctx, "connect", peer).Run() != nil {
						err = errors.New("客户端已启动，连接对端失败，请检查对端服务及身份")
					}
				}
			}
			cancel()
		}
		if err != nil {
			result = errors.Join(result, errors.New("组网未完成："+err.Error()))
		}
	}
	if !p.Quiet {
		cmd := command(context.Background(), "gui")
		if err := cmd.Start(); err != nil {
			result = errors.Join(result, errors.New("无法打开本地 GUI"))
		} else {
			go cmd.Wait()
		}
	}
	return result
}

func waitLoginService(cmd *exec.Cmd, path, expected string) (<-chan struct{}, error) {
	proxy := filepath.Base(path) == "proxy-runtime.json"
	old, err := os.Lstat(path)
	if err != nil && !os.IsNotExist(err) {
		return nil, err
	}
	if old != nil {
		if !old.Mode().IsRegular() {
			return nil, errors.New("运行记录不是普通文件")
		}
		// Proxy workers refresh their record every 500 ms. Avoid replacing an
		// active worker's record when the user switches the listening port.
		if proxy && time.Since(old.ModTime()) < 3*time.Second {
			return nil, errors.New("该目录已有活动的代理记录")
		}
	}
	if err := cmd.Start(); err != nil {
		return nil, err
	}
	done := make(chan struct{})
	go func() { _ = cmd.Wait(); close(done) }()
	timeout := time.NewTimer(10 * time.Second)
	defer timeout.Stop()
	tick := time.NewTicker(150 * time.Millisecond)
	defer tick.Stop()
	for {
		select {
		case <-done:
			return nil, errors.New("进程提前退出，请检查是否已运行、端口占用及配置")
		case <-timeout.C:
			return nil, errors.New("等待就绪超时，请检查本机进程")
		case <-tick.C:
			fi, err := os.Lstat(path)
			if err != nil || (old != nil && os.SameFile(old, fi)) {
				continue
			}
			var state struct {
				Host, Listen string
				Port         int
			}
			if loginJSON(path, &state) == nil &&
				((proxy && state.Listen == expected) || (!proxy && state.Host == expected && state.Port > 0 && state.Port <= 65535)) {
				return done, nil
			}
		}
	}
}
