//go:build !windows

package proxy

import "errors"

func PauseManualProxy() (func() error, error) {
	return nil, errors.New("暂停系统代理仅支持 Windows")
}
