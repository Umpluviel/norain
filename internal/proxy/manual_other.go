//go:build !windows

package proxy

import "errors"

func RecoverManualProxy(string) error { return nil }
func PauseManualProxy(string) (func() error, error) {
	return nil, errors.New("暂停系统代理仅支持 Windows")
}
