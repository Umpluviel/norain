package upgrade

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"time"

	"golang.org/x/sys/unix"
	"norain.local/norain/internal/command"
)

var errOwner = errors.New("无法确认节点、配置和安装目录归属，未接管进程")

// Input can come from an interrupted installation. Only flags understood by
// the 3.0.x up command are eligible for replay, never a command or shell text.
func (l launch) validate() error {
	if l.Cwd != "" && (!filepath.IsAbs(l.Cwd) || filepath.Clean(l.Cwd) != l.Cwd || strings.ContainsAny(l.Cwd, "\x00\r\n")) {
		return errOwner
	}
	tick, digest, service := strings.Cut(l.Start, ":")
	if _, err := strconv.ParseUint(tick, 10, 64); err != nil || l.PID <= 1 || service != (l.Service != "") {
		return errOwner
	}
	if service {
		if l.Service != "user" && l.Service != "system" {
			return errOwner
		}
		if _, err := hex.DecodeString(digest); err != nil || len(digest) != 64 {
			return errOwner
		}
	}
	f := flag.NewFlagSet("up", flag.ContinueOnError)
	f.SetOutput(io.Discard)
	f.Bool("tun", false, "")
	f.Bool("loopback", false, "")
	for _, opt := range []string{"family", "listen", "udp", "relay", "stun", "public-ip", "tun-name", "ping"} {
		f.String(opt, "", "")
	}
	if err := f.Parse(l.Args); err != nil || f.NArg() != 0 {
		return errors.New("无法保留全部启动参数，已取消自动交接")
	}
	return nil
}

// 3.0.0/1 did not publish a PID. Match control.key to a listening socket
// in this network namespace and then to an open descriptor of the process.
// Do not send credentials to a port that could have been reused.
func (o Options) listener(proc string) (string, int, error) {
	file := filepath.Join(o.Profile, "control.key")
	info, err := os.Lstat(file)
	if os.IsNotExist(err) {
		return "", 0, nil
	}
	if err != nil || !info.Mode().IsRegular() || info.Size() > 4096 {
		return "", 0, errOwner
	}
	data, err := os.ReadFile(file)
	var ep struct {
		Addr string
		PID  int
	}
	if err != nil || json.Unmarshal(data, &ep) != nil {
		return "", 0, errOwner
	}
	addr, err := netip.ParseAddrPort(ep.Addr)
	if err != nil || addr.Addr().String() != "127.0.0.1" || addr.Port() == 0 || ep.PID < 0 {
		return "", 0, errOwner
	}
	tcp, err := os.ReadFile(filepath.Join(proc, "net/tcp"))
	if err != nil {
		return "", 0, err
	}
	local := fmt.Sprintf("0100007F:%04X", addr.Port())
	var socket string
	for line := range strings.SplitSeq(string(tcp), "\n") {
		fields := strings.Fields(line)
		if len(fields) < 10 || fields[1] != local || fields[3] != "0A" {
			continue
		}
		if socket != "" || fields[7] != strconv.Itoa(os.Geteuid()) || fields[9] == "0" {
			return "", 0, errOwner
		}
		socket = "socket:[" + fields[9] + "]"
	}
	return socket, ep.PID, nil
}

func holdsSocket(dir, socket string) bool {
	fds, err := os.ReadDir(filepath.Join(dir, "fd"))
	if err != nil || socket == "" {
		return false
	}
	for _, fd := range fds {
		if dst, err := os.Readlink(filepath.Join(dir, "fd", fd.Name())); err == nil && dst == socket {
			return true
		}
	}
	return false
}

// The final ')' terminates comm, which can itself contain spaces or ')'.
func startTime(dir string) (string, error) {
	data, err := os.ReadFile(filepath.Join(dir, "stat"))
	if err != nil {
		return "", err
	}
	end := strings.LastIndexByte(string(data), ')')
	fields := strings.Fields(string(data[end+1:]))
	if end < 0 || len(fields) < 20 || fields[0] == "Z" {
		return "", errOwner
	}
	return fields[19], nil // field 22, after comm (field 2)
}

func (o Options) running() (*launch, error) { return o.inspectProcesses("/proc") }

func (o Options) inspectProcesses(proc string) (*launch, error) {
	bin := filepath.Join(o.Dir, "norain3")
	installedBin, err := os.Lstat(bin)
	if os.IsNotExist(err) && !o.Existing {
		return nil, nil
	}
	if err != nil || !installedBin.Mode().IsRegular() {
		return nil, errOwner
	}
	socket, hint, err := o.listener(proc)
	if err != nil {
		return nil, err
	}
	procs, err := os.ReadDir(proc)
	if err != nil {
		return nil, err
	}
	var found *launch
	for _, p := range procs {
		pid, err := strconv.Atoi(p.Name())
		if err != nil || !p.IsDir() {
			continue
		}
		dir := filepath.Join(proc, p.Name())
		exe := filepath.Join(dir, "exe")
		info, err := os.Stat(exe)
		if err != nil || !os.SameFile(info, installedBin) {
			continue
		}
		data, err := os.ReadFile(filepath.Join(dir, "cmdline"))
		if err != nil {
			return nil, errOwner
		}
		argv := strings.Split(strings.TrimSuffix(string(data), "\x00"), "\x00")
		if len(argv) < 2 {
			continue
		}
		f := flag.NewFlagSet("norain3", flag.ContinueOnError)
		f.SetOutput(io.Discard)
		profile := f.String("dir", o.Profile, "")
		network := f.String("network", "default", "")
		if f.Parse(argv[1:]) != nil {
			if slices.Contains(argv[1:], "up") {
				return nil, errOwner
			}
			continue
		}
		if f.Arg(0) != "up" {
			continue
		}
		if *network != "default" {
			return nil, errOwner
		}
		cwd, err := os.Readlink(filepath.Join(dir, "cwd"))
		if err != nil || !filepath.IsAbs(cwd) {
			return nil, errOwner
		}
		cwdInfo, err := os.Stat(cwd)
		if err != nil || !cwdInfo.IsDir() {
			return nil, errOwner
		}
		if !filepath.IsAbs(*profile) {
			*profile = filepath.Join(cwd, *profile)
		}
		if filepath.Clean(*profile) != o.Profile {
			// A separate profile using these executables also forbids a switch.
			return nil, errOwner
		}
		path, err := os.Readlink(exe)
		if err != nil || path != bin || found != nil || hint != 0 && hint != pid || !holdsSocket(dir, socket) {
			return nil, errOwner
		}
		status, err := os.ReadFile(filepath.Join(dir, "status"))
		if err != nil {
			return nil, errOwner
		}
		_, uids, ok := strings.Cut(string(status), "\nUid:")
		uids, _, _ = strings.Cut(uids, "\n")
		if !ok || len(strings.Fields(uids)) != 4 {
			return nil, errOwner
		}
		for _, uid := range strings.Fields(uids) {
			if uid != strconv.Itoa(os.Geteuid()) {
				return nil, errOwner
			}
		}
		tick, err := startTime(dir)
		if err != nil {
			return nil, err
		}
		found = &launch{PID: pid, Start: tick, Cwd: cwd, Args: f.Args()[1:]}
		scope, err := serviceScope(dir)
		if err != nil {
			return nil, err
		}
		if scope != "" {
			digest, err := o.unitIdentity(scope, pid)
			if err != nil {
				return nil, err
			}
			found.Service, found.Start = scope, tick+":"+digest
		}
		if err := found.validate(); err != nil {
			return nil, err
		}
	}
	if found == nil && socket != "" {
		return nil, errOwner
	}
	return found, nil
}

// Scope must designate precisely norain3.service. Never control the user's
// whole session, a parent service, another instance or another unit.
func serviceScope(dir string) (string, error) {
	raw, err := os.ReadFile(filepath.Join(dir, "cgroup"))
	if os.IsNotExist(err) {
		if _, e := os.Stat("/run/systemd/system"); os.IsNotExist(e) {
			return "", nil
		}
	}
	if err != nil {
		return "", errOwner
	}
	for line := range strings.SplitSeq(string(raw), "\n") {
		cols := strings.SplitN(line, ":", 3)
		if len(cols) != 3 || cols[1] != "" && !strings.Contains(cols[1], "name=systemd") {
			continue
		}
		unit := filepath.Base(cols[2])
		if unit == "norain3.service" {
			if strings.Contains(cols[2], "/user@"+strconv.Itoa(os.Geteuid())+".service/") {
				return "user", nil
			}
			if strings.HasPrefix(cols[2], "/system.slice/") {
				return "system", nil
			}
			return "", errOwner
		}
		// A nested cgroup under a supervisor is still service-managed. It
		// must not be treated as an independent process that can be signaled.
		parent := strings.Replace(cols[2], "/user@"+strconv.Itoa(os.Geteuid())+".service/", "/", 1)
		if strings.HasSuffix(unit, ".service") || strings.Contains(parent, ".service/") {
			return "", errOwner
		}
	}
	return "", nil
}

func systemctl(scope string, args ...string) (string, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 25*time.Second)
	defer cancel()
	if scope == "user" {
		args = append([]string{"--user"}, args...)
	}
	cmd := exec.CommandContext(ctx, "/usr/bin/systemctl", append(args, "norain3.service")...)
	cmd.Env = []string{"LC_ALL=C", "XDG_RUNTIME_DIR=/run/user/" + strconv.Itoa(os.Geteuid())}
	out, err := cmd.Output()
	if err != nil && len(args) > 0 && slices.Contains(args, "show") && strings.Contains("\n"+string(out)+"\n", "\nLoadState=not-found\n") {
		return "LoadState=not-found\n", nil
	}
	if err != nil {
		return "", fmt.Errorf("无法管理 %s 级 norain3.service: %w", scope, err)
	}
	return string(out), nil
}

func (o Options) unitIdentity(scope string, pid int) (string, error) {
	out, err := systemctl(scope, "show", "--property=MainPID,User,FragmentPath,ExecStart,NeedDaemonReload,LoadState")
	if err != nil {
		return "", err
	}
	return o.verifyUnit(out, pid)
}

func (o Options) verifyUnit(out string, pid int) (string, error) {
	values := map[string]string{}
	for line := range strings.SplitSeq(out, "\n") {
		if key, v, ok := strings.Cut(line, "="); ok {
			if _, exists := values[key]; exists {
				return "", errOwner
			}
			values[key] = v
		}
	}
	// Exclude invocation-specific PIDs and timestamps from ExecStart.
	command, _, ok := strings.Cut(values["ExecStart"], " ; ignore_errors=")
	if !ok || strings.Count(values["ExecStart"], "{ path=") != 1 || !strings.HasPrefix(command, "{ path="+filepath.Join(o.Dir, "norain3")+" ; argv[]=") ||
		values["MainPID"] != strconv.Itoa(pid) || values["LoadState"] != "loaded" || values["NeedDaemonReload"] != "no" || values["FragmentPath"] == "" {
		return "", errOwner
	}
	return fmt.Sprintf("%x", sha256.Sum256([]byte(command+"\n"+values["User"]+"\n"+values["FragmentPath"]))), nil
}

// A matching service with MainPID=0 may be queued for Restart=on-failure.
// Never decide it is an offline installation or stop an unverified unit.
func (o Options) servicePreflight(active *launch) error {
	for _, scope := range []string{"system", "user"} {
		if active != nil && active.Service == scope {
			continue
		}
		socket := "/run/systemd/system"
		if scope == "user" {
			socket = "/run/user/" + strconv.Itoa(os.Geteuid()) + "/systemd/private"
		}
		if _, err := os.Stat(socket); os.IsNotExist(err) {
			continue
		} else if err != nil {
			return err
		}
		description, err := systemctl(scope, "show", "--property=LoadState,ActiveState,SubState,MainPID,ExecStart,NeedDaemonReload")
		if err != nil {
			return err
		}
		if err = o.checkIdleUnit(description); err != nil {
			return err
		}
	}
	return nil
}

func (o Options) checkIdleUnit(description string) error {
	values := map[string]string{}
	for line := range strings.SplitSeq(description, "\n") {
		if key, v, ok := strings.Cut(line, "="); ok {
			if _, dup := values[key]; dup {
				return errOwner
			}
			values[key] = v
		}
	}
	if values["LoadState"] == "not-found" {
		return nil
	}
	path := "{ path=" + filepath.Join(o.Dir, "norain3") + " ; argv[]="
	if !strings.Contains(values["ExecStart"], path) {
		return nil
	}
	if values["LoadState"] != "loaded" || values["NeedDaemonReload"] != "no" || values["MainPID"] != "0" || !(values["ActiveState"] == "inactive" && values["SubState"] == "dead" || values["ActiveState"] == "failed" && values["SubState"] == "failed") {
		return errors.New("检测到本安装的 systemd 服务活动、等待重启或配置未同步，已停止升级")
	}
	return nil
}

func (o Options) stop(l launch) error {
	if err := l.validate(); err != nil {
		return err
	}
	fd, err := unix.PidfdOpen(l.PID, 0)
	if err != nil {
		return fmt.Errorf("无法绑定原进程，已拒绝停机: %w", err)
	}
	defer unix.Close(fd)
	active, err := o.running()
	if err != nil {
		return err
	}
	if active == nil || active.PID != l.PID || active.Start != l.Start || !active.sameMode(l) {
		return errOwner
	}
	if l.Service != "" {
		_, err = systemctl(l.Service, "stop")
	} else {
		// An ordinary termination request on this exact process, never a
		// signal to a recycled numeric PID or an entire process group.
		err = unix.PidfdSendSignal(fd, unix.SIGTERM, nil, 0)
	}
	if err != nil {
		return err
	}
	deadline := time.Now().Add(20 * time.Second)
	for time.Now().Before(deadline) {
		n, err := unix.Poll([]unix.PollFd{{Fd: int32(fd), Events: unix.POLLIN}}, 200)
		if errors.Is(err, unix.EINTR) {
			continue
		}
		if err != nil {
			return err
		}
		if n > 0 {
			return nil
		}
	}
	return errors.New("原节点未正常退出，已取消升级")
}

// A failed service can be between attempts with MainPID=0 while systemd is
// still planning an automatic restart. Cancel that attempt before rollback.
func (o Options) pause(l launch) error {
	return o.idleService(l, "stop")
}

func (o Options) idleService(l launch, action string) error {
	if err := l.validate(); err != nil || l.Service == "" {
		return errOwner
	}
	digest, err := o.unitIdentity(l.Service, 0)
	if err != nil {
		return err
	}
	if !strings.HasSuffix(l.Start, ":"+digest) {
		return errOwner
	}
	_, err = systemctl(l.Service, action)
	return err
}

func (o Options) start(l launch) error {
	if err := l.validate(); err != nil {
		return err
	}
	if l.Service != "" {
		return o.idleService(l, "start")
	}
	args := append([]string{"-dir", o.Profile, "up"}, l.Args...)
	cmd := command.Background(exec.Command(filepath.Join(o.Dir, "norain3"), args...))
	if resolved, err := filepath.EvalSymlinks(l.Cwd); err != nil || !filepath.IsAbs(l.Cwd) || resolved != l.Cwd {
		return errors.New("原程序工作目录丢失或路径已变更")
	}
	cmd.Dir = l.Cwd
	if err := cmd.Start(); err != nil {
		return err
	}
	go func() { _ = cmd.Wait() }()
	return nil
}
