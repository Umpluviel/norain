package app

import (
	"errors"
	"net"
	"norain.local/norain/internal/config"
)

var verifyProcess func(net.Conn, int, string) bool

func loadProcessGuard(v config.Values) (func(net.Conn) bool, error) {
	pid, _ := v["policy.application_pid"].(int64)
	if pid == 0 {
		return nil, nil
	}
	app, _ := v["policy.application"].(string)
	if app == "" || pid <= 1 || pid > 4194304 || verifyProcess == nil {
		return nil, errors.New("INVALID_SETTINGS")
	}
	return func(c net.Conn) bool { return verifyProcess(c, int(pid), app) }, nil
}
