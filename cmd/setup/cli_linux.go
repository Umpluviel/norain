//go:build norain_setup && linux

package main

import (
	"errors"
	"fmt"
	"os"
	"slices"
)

const linuxSetupHelp = `Norain 用户安装器

用法
  norain-setup [--yes] [--no-path] [--autostart | --no-autostart]
  norain-setup --uninstall [--yes]

默认将 norain、norain-server 和 norains 安装到 ~/.local/bin，无需 sudo。
首次安装按需配置用户 PATH，默认关闭登录自启。再次安装保留已有设置。

  --yes            免确认执行
  --no-path        不添加 PATH，移除本安装器管理的 PATH 项
  --autostart      登录图形桌面后只打开 Norain 控制台
  --no-autostart   关闭本安装器配置的控制台自启
  --uninstall      卸载全部已登记组件并清理受管设置
  --help, -h       显示帮助并退出`

// Linux exposes settings through this CLI, without a separate GUI binary.
func addSettings(files map[string][]byte) {}

func desiredStartup(before state, want options) (string, error) {
	if len(want.selected) == 0 || !want.startup {
		return "", nil
	}
	if before.startupErr != nil {
		return "", before.startupErr
	}
	if before.startup != "" && slices.Contains(want.selected, before.startup) {
		return before.startup, nil
	}
	if !slices.Contains(want.selected, "norain") {
		return "", errors.New("启用桌面控制台自启需要安装 norain")
	}
	return "norain", nil
}

func runSetup(dir string, args []string) error {
	var yes, noPath, enableStartup, disableStartup, uninstall bool
	for _, arg := range args {
		switch arg {
		case "--help", "-h":
			notify(linuxSetupHelp, false)
			return nil
		case "--yes":
			yes = true
		case "--no-path":
			noPath = true
		case "--autostart":
			enableStartup = true
		case "--no-autostart":
			disableStartup = true
		case "--uninstall":
			uninstall = true
		default:
			return fmt.Errorf("无法识别参数 %q，请用 --help 查看用法", arg)
		}
	}
	if enableStartup && disableStartup {
		return errors.New("--autostart 和 --no-autostart 不能同时指定")
	}
	if uninstall && (noPath || enableStartup || disableStartup) {
		return errors.New("--uninstall 只能搭配 --yes 使用，或单独执行")
	}

	st, err := inspect(dir)
	if err != nil {
		return err
	}
	if st.startupErr != nil {
		if enableStartup || disableStartup {
			return st.startupErr
		}
		fmt.Fprintln(os.Stderr, "无法确认现有的桌面自启配置，将保留原设置。")
	}
	var opt options
	action := "uninstall"
	if !uninstall {
		action = "install"
		opt = options{
			selected: components,
			path:     !noPath && (len(st.Binaries) == 0 || st.PathAdded || st.pathPresent),
			startup:  enableStartup || (!disableStartup && st.startup != ""),
		}
		if !yes {
			fmt.Fprintln(os.Stderr, "安装组件  norain、norain-server、norains")
			if opt.startup {
				fmt.Fprintln(os.Stderr, "登录图形桌面后将自动打开 Norain 控制台。")
			}
		}
	} else if len(st.Binaries) == 0 {
		notify("未找到已登记的 Norain 组件，无需卸载。", false)
		return nil
	}
	if !yes && !confirm(action, dir) {
		notify("已取消，未作更改。", false)
		return nil
	}
	if err := apply(st, opt, func(percent int, msg string) {
		fmt.Fprintf(os.Stderr, "%3d%%  %s\n", percent, msg)
	}); err != nil {
		return err
	}
	if uninstall {
		notify("100%  Norain 卸载完成。", false)
	} else {
		notify("100%  Norain 安装完成。", false)
	}
	if (st.PathAdded && !opt.path) || (opt.path && !st.pathPresent) {
		notify("用户 PATH 的更改将在新终端或下次登录时生效。", false)
	}
	return nil
}
