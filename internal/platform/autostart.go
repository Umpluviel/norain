package platform

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
)

type AutostartStore interface {
	Get(name string) (string, bool, error)
	Set(name, commandLine string) error
	Delete(name string) error
	Backend() string
}

type AutostartOptions struct {
	BinaryName string // "norain", "norain-server" or "norains"
	BinaryPath string // optional; defaults to <DefaultInstallDir>/<binary> or os.Executable()
	HomeDir    string // optional --home argument passed to `start`
	DryRun     bool
	Store      AutostartStore // nil uses OS default (HKCU Run on Windows, systemd --user on Linux)
}

type AutostartResult struct {
	Action  string `json:"action"`
	Name    string `json:"name"`
	Enabled bool   `json:"enabled"`
	Command string `json:"command,omitempty"`
	Backend string `json:"backend"`
	Applied bool   `json:"applied"`
	Note    string `json:"note"`
}

func autostartName(binaryName string) string {
	low := strings.TrimSuffix(strings.ToLower(binaryName), ".exe")
	if low == "norains" || low == "norain-all" {
		return "NorainAll"
	}
	if strings.Contains(low, "server") {
		return "NorainServer"
	}
	return "NorainClient"
}

func resolveAutostartBinary(opt AutostartOptions) (string, error) {
	if opt.BinaryPath != "" {
		return filepath.Abs(opt.BinaryPath)
	}
	if dir, err := DefaultInstallDir(); err == nil {
		cand := filepath.Join(dir, binaryFilename(opt.BinaryName))
		if _, err := os.Stat(cand); err == nil {
			return filepath.Abs(cand)
		}
	}
	exe, err := os.Executable()
	if err != nil {
		return "", err
	}
	return filepath.Abs(exe)
}

func buildAutostartCommand(binPath, homeDir string) string {
	if homeDir != "" {
		absHome, err := filepath.Abs(homeDir)
		if err == nil {
			homeDir = absHome
		}
		return fmt.Sprintf(`"%s" start --home "%s"`, binPath, homeDir)
	}
	return fmt.Sprintf(`"%s" start`, binPath)
}

func EnableAutostart(opt AutostartOptions) (AutostartResult, error) {
	if opt.BinaryName == "" {
		return AutostartResult{}, errors.New("INVALID_ARGUMENT")
	}
	store := opt.Store
	if store == nil {
		store = defaultAutostartStore()
	}
	binPath, err := resolveAutostartBinary(opt)
	if err != nil {
		return AutostartResult{}, err
	}
	name := autostartName(opt.BinaryName)
	cmdLine := buildAutostartCommand(binPath, opt.HomeDir)

	res := AutostartResult{
		Action:  "autostart_enable",
		Name:    name,
		Enabled: true,
		Command: cmdLine,
		Backend: store.Backend(),
		Applied: !opt.DryRun,
		Note:    "已注册当前用户开机自启动",
	}
	if opt.DryRun {
		_, curEnabled, _ := store.Get(name)
		res.Enabled = curEnabled
		res.Note = "干跑预览，未写入开机自启配置"
		return res, nil
	}
	if err := store.Set(name, cmdLine); err != nil {
		return AutostartResult{}, err
	}
	return res, nil
}

func DisableAutostart(opt AutostartOptions) (AutostartResult, error) {
	if opt.BinaryName == "" {
		return AutostartResult{}, errors.New("INVALID_ARGUMENT")
	}
	store := opt.Store
	if store == nil {
		store = defaultAutostartStore()
	}
	name := autostartName(opt.BinaryName)
	curCmd, curEnabled, err := store.Get(name)
	if err != nil {
		return AutostartResult{}, err
	}
	res := AutostartResult{
		Action:  "autostart_disable",
		Name:    name,
		Enabled: false,
		Command: curCmd,
		Backend: store.Backend(),
		Applied: !opt.DryRun && curEnabled,
		Note:    "已移除当前用户开机自启动项",
	}
	if !curEnabled {
		res.Note = "当前未注册开机自启动项，无需更改"
		return res, nil
	}
	if opt.DryRun {
		res.Enabled = curEnabled
		res.Note = "干跑预览，未删除开机自启配置"
		return res, nil
	}
	if err := store.Delete(name); err != nil {
		return AutostartResult{}, err
	}
	return res, nil
}

func AutostartStatus(opt AutostartOptions) (AutostartResult, error) {
	if opt.BinaryName == "" {
		return AutostartResult{}, errors.New("INVALID_ARGUMENT")
	}
	store := opt.Store
	if store == nil {
		store = defaultAutostartStore()
	}
	name := autostartName(opt.BinaryName)
	cmdLine, enabled, err := store.Get(name)
	if err != nil {
		return AutostartResult{}, err
	}
	return AutostartResult{
		Action:  "autostart_status",
		Name:    name,
		Enabled: enabled,
		Command: cmdLine,
		Backend: store.Backend(),
		Applied: false,
	}, nil
}
