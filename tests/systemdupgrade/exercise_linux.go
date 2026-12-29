//go:build linux && systemdguest

package main

import (
	"bytes"
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"syscall"
	"time"
)

const unit = "norain3.service"

// The guest has only a loopback device. Compare route keys and flags,
// excluding kernel reference and usage counters that vary with traffic.
func routeState() []string {
	var paths []string
	for _, name := range []string{"route", "ipv6_route", "if_inet6"} {
		raw, e := os.ReadFile("/proc/net/" + name)
		if os.IsNotExist(e) && name != "route" {
			continue
		}
		must(e)
		for line := range strings.SplitSeq(string(raw), "\n") {
			f := strings.Fields(line)
			if len(f) == 0 {
				continue
			}
			switch name {
			case "route":
				require(len(f) >= 8, "unexpected IPv4 route format")
				f = append(f[:4], f[6:]...)
			case "ipv6_route":
				require(len(f) >= 10, "unexpected IPv6 route format")
				f = append(f[:6], f[8:]...)
			}
			paths = append(paths, name+" "+strings.Join(f, " "))
		}
	}
	slices.Sort(paths)
	return paths
}

// A real ExecStartPre fails only for the replacement executable. Restart=on-failure
// schedules a second attempt. Successful rollback must cancel that attempt before
// restarting the original binary in the original service cgroup.
func gate(bin string) {
	if _, err := os.Stat("/tmp/reject-new"); err == nil {
		sum := sha256.Sum256(read(bin))
		if bytes.Equal(sum[:], read("/expected")) {
			write("/tmp/rejected", "candidate")
			os.Exit(42)
		}
	}
	if _, err := os.Stat("/tmp/reject-all"); err == nil {
		os.Exit(43)
	}
	os.Exit(0)
}

type manager string

func (m manager) path() string { return "/etc/systemd/" + string(m) + "/" + unit }
func (m manager) args(args ...string) []string {
	if m == "user" {
		return append([]string{"--user"}, args...)
	}
	return args
}
func (m manager) command(args ...string) string { return m.run(ctl, m.args(args...)...) }
func (m manager) exec(bin string, args ...string) *exec.Cmd {
	cmd := exec.Command(bin, args...)
	if m == "user" {
		cmd.SysProcAttr = &syscall.SysProcAttr{Credential: &syscall.Credential{Uid: 1000, Gid: 1000}}
		cmd.Env = append(os.Environ(), "USER=guest", "LOGNAME=guest", "XDG_RUNTIME_DIR=/run/user/1000")
		if bin == ctl {
			cmd.Env = append(cmd.Env, "HOME=/home/guest")
		}
	}
	return cmd
}
func (m manager) run(bin string, args ...string) string {
	out, e := m.exec(bin, args...).CombinedOutput()
	if e != nil {
		panic(fmt.Sprintf("%s %v: %s %v", bin, args, out, e))
	}
	return strings.TrimSpace(string(out))
}
func (m manager) prop(what string) string {
	return m.command("show", "--value", "--property="+what, unit)
}
func (m manager) switchUnit(contents string) {
	write(m.path(), contents)
	m.command("daemon-reload")
}
func (m manager) opposite() manager {
	if m == "user" {
		return "system"
	}
	return "user"
}

func (m manager) expectFailure(needle, bin string, args ...string) string {
	out, e := m.exec(bin, args...).CombinedOutput()
	require(e != nil && strings.Contains(string(out), needle), fmt.Sprintf("expected %q failure from %s %v: %s %v", needle, bin, args, out, e))
	return string(out)
}

func commandlines() map[string][]string {
	procs, e := os.ReadDir("/proc")
	must(e)
	result := map[string][]string{}
	for _, proc := range procs {
		if _, e := strconv.Atoi(proc.Name()); e != nil {
			continue
		}
		data, e := os.ReadFile("/proc/" + proc.Name() + "/cmdline")
		if e != nil {
			continue
		}
		args := strings.Split(strings.TrimSuffix(string(data), "\x00"), "\x00")
		if strings.HasSuffix(args[0], "/norain3") && slices.Contains(args, "up") {
			result[proc.Name()] = args
		}
	}
	return result
}

type scenario struct {
	manager
	home, dir, profile, bin, otherPID, unitText string
	original, roster, key                       []byte
	argv                                        []string
}

func (s *scenario) result(version, target, verification, rollback string) int64 {
	paths, err := filepath.Glob(s.dir + "/norain-upgrade-*.json")
	must(err)
	var elapsed int64
	for _, name := range paths {
		var r struct {
			From, Target, Verification, Rollback string
			Duration                             int64 `json:"duration_ms"`
		}
		must(json.Unmarshal(read(name), &r))
		require(r.Rollback != "incomplete", "unresolved rollback")
		if r.From == version && r.Target == target && r.Verification == verification && r.Rollback == rollback {
			require(elapsed == 0 && r.Duration > 0, "ambiguous or empty result")
			elapsed = r.Duration
		}
	}
	require(elapsed > 0, "missing upgrade report for "+verification)
	return elapsed
}

func (s *scenario) verify(which string) string {
	var state struct {
		IP      string
		Version int
		At      time.Time
	}
	stop := time.Now().Add(20 * time.Second)
	for {
		raw, e := os.ReadFile(s.profile + "/status.json")
		if e == nil && json.Unmarshal(raw, &state) == nil && time.Since(state.At) < 5*time.Second {
			break
		}
		if time.Now().After(stop) {
			panic("no recent status.json: " + s.command("show", "-p", "Result,SubState,MainPID,ExecMainStatus", unit))
		}
		time.Sleep(100 * time.Millisecond)
	}
	require(state.IP == "10.66.0.1" && state.Version == 1, "incorrect identity or IP")
	pid := s.prop("MainPID")
	lines := commandlines()
	require(len(lines) == 1 && slices.Equal(lines[pid], s.argv), fmt.Sprintf("unexpected processes: expected PID %s %v, got %v", pid, s.argv, lines))
	link, e := os.Readlink("/proc/" + pid + "/exe")
	must(e)
	require(link == s.bin && s.prop("ActiveState") == "active" && s.prop("SubState") == "running", "service inactive or stale")
	group := s.prop("ControlGroup")
	require(strings.Contains(string(read("/proc/"+pid+"/cgroup")), ":"+group+"\n") && strings.HasSuffix(group, "/"+unit), "service cgroup mismatch")
	require((s.manager == "user") == strings.Contains(group, "/user@1000.service/"), "wrong manager")
	expectedUID := 0
	if s.manager == "user" {
		expectedUID = 1000
	}
	info, e := os.Stat("/proc/" + pid)
	must(e)
	require(int(info.Sys().(*syscall.Stat_t).Uid) == expectedUID, "wrong service UID")
	require(s.prop("FragmentPath") == s.path() && string(read(s.path())) == s.unitText, "unit file changed")
	require(s.prop("NRestarts") == "0" && s.prop("NeedDaemonReload") == "no", "pending auto-restart or reload")
	require(s.opposite().prop("MainPID") == s.otherPID, "other manager's service changed")
	require(bytes.Equal(read(s.profile+"/device.key"), s.key) && bytes.Equal(read(s.profile+"/network.nri"), s.roster), "identity or roster changed")
	require(strings.TrimSpace(string(read(s.dir+"/norain.profile"))) == s.profile, "profile changed")
	current := sha256.Sum256(read(s.bin))
	if which == "candidate" {
		require(bytes.Equal(current[:], read("/expected")), "candidate binary mismatch")
	} else {
		require(bytes.Equal(current[:], s.original), "old binary changed")
	}
	stages, e := filepath.Glob(s.dir + "/.install-*")
	must(e)
	require(len(stages) == 0, "unresolved transaction")
	return pid
}

func exercise(m manager, version string) {
	fmt.Println("BEGIN", m, version)
	before := routeState()
	base := "/root/"
	if m == "user" {
		base = "/home/guest/"
	}
	s := scenario{manager: m, home: base + string(m) + "-" + version}
	s.dir = s.home + "/app"
	s.profile = s.home + "/custom-profile"
	s.bin = s.dir + "/norain3"
	s.argv = []string{s.bin, "up", "-loopback", "-family", "4", "-listen", "127.0.0.1:40662"}
	must(os.MkdirAll(s.home, 0700))
	if m == "user" {
		must(os.Chown(s.home, 1000, 1000))
	}
	must(os.Setenv("HOME", s.home))
	m.run("/"+version, "--yes", "--dir", s.dir, "--profile", s.profile, "--path=false")
	require(m.run(s.bin, "version") == "Norain "+version, "baseline version mismatch")
	m.run(s.bin, "network", "create", "-name", "Owner", "-addr", "127.0.0.1:40662")
	original := sha256.Sum256(read(s.bin))
	s.original = original[:]
	s.roster = read(s.profile + "/network.nri")
	s.key = read(s.profile + "/device.key")
	other := m.opposite()
	other.switchUnit("[Unit]\nDefaultDependencies=no\n[Service]\nExecStart=/init sentinel\nStandardOutput=null\nStandardError=null\n")
	other.command("start", unit)
	s.otherPID = other.prop("MainPID")
	require(s.otherPID != "" && s.otherPID != "0", "other manager did not start sentinel")
	s.unitText = "[Unit]\nDescription=Norain test\nDefaultDependencies=no\nStartLimitIntervalSec=0\n[Service]\nType=simple\nRestart=on-failure\nRestartSec=90\nWorkingDirectory=" + s.home + "\nStandardOutput=null\nStandardError=null\nExecStartPre=/init gate " + s.bin + "\nExecStart=" + strings.Join(s.argv, " ") + "\n"
	m.switchUnit(s.unitText)
	args := []string{"--yes", "--dir", s.dir, "--path=false"}
	write("/tmp/reject-all", "queue")
	m.expectFailure("", ctl, m.args("start", unit)...)
	must(os.Remove("/tmp/reject-all"))
	require(m.prop("SubState") == "auto-restart" && m.prop("MainPID") == "0", "service did not queue an automatic restart")
	out := m.expectFailure("等待重启", "/candidate", args...)
	require(!strings.Contains(out, "55%") && m.prop("SubState") == "auto-restart", "installer interfered with queued service")
	fmt.Println("PREFLIGHT", m, version, "queued restart refused, unmodified")
	m.command("stop", unit)
	m.command("start", unit)
	pid := s.verify("old")
	fmt.Println("BASELINE", m, version, "pid", pid, "cgroup", m.prop("ControlGroup"), "unrelated_pid", s.otherPID)
	write("/tmp/reject-new", "fail")
	t := time.Now()
	out = m.expectFailure("99%", "/candidate", args...)
	require(strings.Contains(out, "90%") && strings.Contains(out, "95%") && string(read("/tmp/rejected")) == "candidate", "fault injection missed candidate")
	must(os.Remove("/tmp/reject-new"))
	must(os.Remove("/tmp/rejected"))
	restored := s.verify("old")
	require(restored != pid, "rollback did not restart old service")
	require(slices.Equal(before, routeState()), "routes changed during rollback")
	fmt.Println("ROLLBACK", m, version, "old PID", pid, "restored PID", restored, "elapsed", time.Since(t).Round(time.Millisecond))
	t = time.Now()
	out = m.run("/candidate", args...)
	require(strings.Contains(out, "100%") && strings.Contains(out, "90%"), "live installation incomplete")
	next := s.verify("candidate")
	require(next != restored, "new service process not found")
	require(slices.Equal(before, routeState()), "routes changed during upgrade")
	target := strings.TrimPrefix(m.run(s.bin, "version"), "Norain ")
	fmt.Println("HANDOFF", m, version, "Norain", target, "PID", next, "elapsed", time.Since(t).Round(time.Millisecond))
	fmt.Println("REPORT", m, version, "rollback_ms", s.result(version, target, "failed", "restored"), "handoff_ms", s.result(version, target, "ready", "none"))
	m.command("stop", unit)
	require(len(commandlines()) == 0 && m.prop("ActiveState") == "inactive", "core did not stop normally")
	require(other.prop("MainPID") == s.otherPID, "unrelated same-name service was stopped")
	fmt.Println("ISOLATION", m, version, "loopback route keys and unrelated service unchanged")
	other.command("stop", unit)
	must(os.Remove(m.path()))
	must(os.Remove(other.path()))
	m.command("daemon-reload")
	other.command("daemon-reload")
}
