//go:build windows && norain_setup

package main

import (
	_ "embed"
	"errors"
	"slices"
)

//go:embed settings.bin
var settingsImage []byte

func addSettings(files map[string][]byte) { files[settingsName] = settingsImage }

func desiredStartup(before state, want options) (string, error) {
	if !want.startup || len(want.selected) == 0 {
		return "", nil
	}
	if before.startupErr != nil {
		return "", before.startupErr
	}
	if before.startup == settingsName {
		p, err := readPlan(before.Dir)
		if err != nil || !slices.Contains(want.selected, p.Binary) {
			return "", errors.New("启动设置所用的组件不可用。请先取消登录自启，或在启动设置中更换组件")
		}
		return settingsName, nil
	}
	if slices.Contains(want.selected, before.startup) {
		return before.startup, nil
	}
	for _, b := range want.selected {
		if b != "norain-server.exe" {
			return b, nil
		}
	}
	return "", errors.New("服务端默认关闭 GUI。请先取消自启，安装后在启动设置中选择后台代理或已启用 GUI 的目录")
}
