//go:build !windows

package main

import "errors"

func (d profile) startup(op string) (string, error) {
	return "", errors.New("登录自启动仅支持 Windows 桌面端")
}
