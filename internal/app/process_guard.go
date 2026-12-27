package app

import (
	"errors"
	"net"
	"norain.local/norain/internal/config"
	"norain.local/norain/internal/routing"
)

var verifyProcess func(net.Conn, int, string) bool

func loadProcessPolicies(v config.Values) (func(net.Conn) (*routing.Policy, error), error) {
	processes, err := v.Processes()
	if err != nil || len(processes) == 0 {
		return nil, err
	}
	if verifyProcess == nil {
		return nil, errors.New("INVALID_SETTINGS")
	}
	policies := make([]routing.Policy, len(processes))
	for i, process := range processes {
		policies[i], err = v.RoutePolicy(process.Label)
		if err != nil {
			return nil, err
		}
	}
	return func(c net.Conn) (*routing.Policy, error) {
		for i, process := range processes {
			if verifyProcess(c, process.PID, process.Executable) {
				return &policies[i], nil
			}
		}
		return nil, routing.ErrBlocked
	}, nil
}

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
