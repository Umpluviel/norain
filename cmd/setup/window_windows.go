//go:build norain_setup && windows

package main

import (
	"bytes"
	"errors"
	"fmt"
	"os/exec"
	"os/user"
	"path/filepath"
	"slices"
	"strings"

	"norain.local/norain/internal/version"
)

func runSetup(dir string, args []string) error {
	if len(args) != 0 {
		return errors.New("请直接打开安装程序，在窗口中选择安装或卸载")
	}
	st, err := inspect(dir)
	if err != nil {
		return err
	}
	account := "当前用户"
	if u, err := user.Current(); err == nil && u.Username != "" {
		account += "  " + u.Username
	}
	return showWindow(title, "Windows  amd64     ·     "+account, 532, func(w *window) {
		w.section("安装位置", 28, 96, 564)
		w.edit(dir, 28, 122, 564, true)
		w.section("安装组件", 28, 170, 564)
		titles := map[string]string{
			"norain.exe":        "客户端和桌面",
			"norain-server.exe": "服务端",
			"norains.exe":       "双角色版",
		}
		boxes := make([]*control, len(components))
		for i, name := range components {
			x := 28 + 190*i
			boxes[i] = w.check(titles[name], x, 196, 184)
			w.label(name, x+22, 224, 162, 22)
		}
		w.section("当前用户设置", 28, 260, 564)
		pathBox := w.check("", 28, 286, 564)
		startBox := w.check("登录 Windows 时自动启动 Norain", 28, 316, 564)
		hint := w.label("", 28, 346, 564, 42)
		status := w.label("", 28, 394, 498, 40)
		percent := w.label("", 540, 394, 52, 22)
		bar := w.progress(28, 436, 564)

		var install, uninstall, settings, closeButton *control
		var installed bool
		selection := func() []string {
			var names []string
			for i, box := range boxes {
				if box.checked() {
					names = append(names, components[i])
				}
			}
			return names
		}
		enable := func(ready bool) {
			for _, box := range boxes {
				box.enable(ready)
			}
			pathBox.enable(ready && (!st.pathPresent || st.PathAdded))
			startBox.enable(ready && st.startupErr == nil)
			settings.enable(ready && installed && st.SetupVersion == version.Current)
			uninstall.enable(ready && installed)
			install.enable(ready && len(selection()) > 0)
			closeButton.enable(!w.busy)
		}
		showHint := func(names []string) {
			switch {
			case st.startupErr != nil:
				hint.set("无法管理现有登录项，已保留原设置。")
			case st.startup == settingsName:
				hint.set("登录时按“启动设置”中保存的选项运行。")
			case len(names) == 1 && names[0] == "norain-server.exe":
				hint.set("服务端默认不开启图形界面。请先取消勾选自启，安装后再打开“启动设置”。")
			default:
				hint.set("默认只打开控制台。安装后可在“启动设置”中调整。")
			}
		}
		refresh := func(keepSelection bool) {
			installed = len(st.Binaries) > 0
			if !keepSelection {
				for i, box := range boxes {
					box.tick(!installed || slices.Contains(st.Binaries, components[i]))
				}
				pathBox.tick(!installed || st.pathPresent || st.PathAdded)
			}
			pathBox.set("将安装目录加入用户 PATH")
			if st.pathPresent && !st.PathAdded {
				pathBox.tick(true)
				pathBox.set("安装目录已在用户 PATH 中，保留现有设置")
			}
			startBox.tick(st.startup != "")
			showHint(selection())
			install.set("安装")
			if installed {
				install.set("应用更改")
				if upgradeFiles(st.SetupVersion) != nil {
					install.set("升级")
					hint.set("将校验并升级已登记的 " + st.SetupVersion + " 组件。更改失败时自动回退。")
				}
			}
			enable(true)
		}
		showSelection := func() {
			names := selection()
			n := len(names)
			showHint(names)
			install.enable(n > 0 && !w.busy)
			bar.percent(0)
			percent.set("")
			switch {
			case n == 0 && installed:
				status.set("如需移除所有组件，请单击“卸载全部”。")
			case n == 0:
				status.set("请至少选择一个组件。")
			case installed:
				status.set("取消勾选已安装的组件，将在应用更改时移除该组件。")
			default:
				status.set(fmt.Sprintf("已选择 %d 个组件，准备安装。", n))
			}
		}
		for _, box := range append(boxes, pathBox, startBox) {
			box.onClick = showSelection
		}

		// The worker owns a snapshot. Only posted callbacks touch the window.
		run := func(openSettings bool, opt options) {
			if w.busy {
				return
			}
			w.busy = true
			enable(false)
			bar.percent(0)
			percent.set("")
			status.set("正在准备更改…")
			if openSettings {
				status.set("请在“启动设置”中完成调整，关闭该窗口后将自动刷新。")
			}
			before := st
			go func() {
				var actionErr error
				if openSettings {
					path := filepath.Join(dir, settingsName)
					data, err := readRegular(path, int64(len(settingsImage)))
					if err != nil || !bytes.Equal(data, settingsImage) {
						actionErr = errors.New("启动设置程序缺失或已被修改，请先核对安装文件")
					} else {
						actionErr = exec.Command(path).Run()
					}
				} else {
					actionErr = apply(before, opt, func(p int, msg string) {
						w.post(func() {
							status.set(msg)
							bar.percent(p)
							percent.set(fmt.Sprintf("%d%%", p))
						})
					})
				}
				after, readErr := inspect(dir)
				w.post(func() {
					w.busy = false
					if readErr != nil {
						enable(false)
						status.set("无法重新读取安装状态。请关闭窗口，检查后再打开安装程序。")
						w.error(errors.Join(actionErr, readErr).Error())
						return
					}
					st = after
					refresh(openSettings)
					if actionErr == nil && !openSettings {
						bar.percent(100)
						percent.set("100%")
					}
					switch {
					case actionErr != nil:
						status.set("操作未完成。已重新读取当前安装状态。")
						w.error(actionErr.Error())
					case openSettings:
						status.set("已刷新登录启动设置。")
					case len(opt.selected) == 0:
						status.set("已卸载全部组件。")
					default:
						status.set("安装已完成。请新开终端，或单击“启动设置”调整登录行为。")
					}
				})
			}()
		}
		settings = w.button("启动设置", 28, 468, 114, func() {
			run(true, options{})
		})
		uninstall = w.button("卸载全部", 152, 468, 114, func() {
			if w.ask("确定卸载此目录中的全部 Norain 组件？\n\n" + dir) {
				run(false, options{})
			}
		})
		install = w.button("安装", 346, 468, 130, func() {
			selected := selection()
			if len(selected) == 0 {
				return
			}
			var removed []string
			for _, name := range components {
				if slices.Contains(st.Binaries, name) && !slices.Contains(selected, name) {
					removed = append(removed, titles[name]+"（"+name+"）")
				}
			}
			if len(removed) > 0 && !w.ask("应用更改将移除以下组件，确定继续？\n\n"+strings.Join(removed, "\n")) {
				return
			}
			run(false, options{selected: selected, path: pathBox.checked(), startup: startBox.checked()})
		})
		closeButton = w.button("关闭", 486, 468, 106, w.close)
		refresh(false)
		showSelection()
	})
}
