package config

import (
	"strconv"
	"strings"

	"norain.local/norain/internal/routing"
)

// Process routes are bound to explicitly named local clients. They are
// never learned from a SOCKS field, HTTP header, or network peer.
type Process struct {
	Label      string
	PID        int
	Executable string
}

func (v Values) Processes() ([]Process, error) {
	lines, _ := v["policy.processes"].([]string)
	if len(lines) == 0 {
		return nil, nil
	}
	invalid := Invalid{"policy.processes", "请填写不同的应用标签、PID 和可执行文件名。不能同时设置单应用限制"}
	if len(lines) > 16 || v["policy.application"] != "" || v["policy.application_pid"] != int64(0) {
		return nil, invalid
	}
	seen := map[int]bool{}
	labels := map[string]bool{}
	var out []Process
	for _, s := range lines {
		f := strings.SplitN(s, " ", 3)
		if len(f) != 3 || !deviceIDPattern.MatchString(f[0]) || labels[f[0]] || f[2] == "" || len(f[2]) > 255 || strings.TrimSpace(f[2]) != f[2] || strings.ContainsAny(s, "/\\:\r\n\t\x00") || f[2] == "." || f[2] == ".." {
			return nil, invalid
		}
		pid, e := strconv.Atoi(f[1])
		if e != nil || pid < 2 || pid > 4194304 || seen[pid] || strconv.Itoa(pid) != f[1] {
			return nil, invalid
		}
		seen[pid], labels[f[0]] = true, true
		out = append(out, Process{f[0], pid, f[2]})
	}
	for _, r := range v["policy.routes"].([]string) {
		fields := strings.Fields(r)
		if len(fields) == 5 && !labels[strings.TrimPrefix(fields[4], "app:")] {
			return nil, invalid
		}
	}
	return out, nil
}

func (v Values) RoutePolicy(app string) (routing.Policy, error) {
	p, err := routing.Compile(v["policy.routes"].([]string), v["policy.datasets"].([]string), app)
	if err != nil {
		return p, err
	}
	mode, _ := v["policy.preset"].(string)
	exit, _ := v["policy.exit"].(string)
	if mode == "" || mode == "rules" {
		if exit != "" {
			return routing.Policy{}, Invalid{"policy.exit", "仅在启用分流预设时指定默认出口"}
		}
		return p, nil
	}
	return p.WithPreset(mode, exit)
}
