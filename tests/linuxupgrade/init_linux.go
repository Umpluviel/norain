//go:build linux && upgradeguest

package main

import (
	"bufio"
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"syscall"
	"time"

	"golang.org/x/sys/unix"
)

func must(err error) {
	if err != nil {
		panic(err)
	}
}
func require(ok bool, msg string) {
	if !ok {
		panic(msg)
	}
}
func read(file string) []byte     { b, e := os.ReadFile(file); must(e); return b }
func write(file string, b []byte) { must(os.WriteFile(file, b, 0600)) }
func invoke(failure, bin string, args ...string) string {
	ctx, cancel := context.WithTimeout(context.Background(), 100*time.Second)
	defer cancel()
	c := exec.CommandContext(ctx, bin, args...)
	c.WaitDelay = 2 * time.Second
	out, err := c.CombinedOutput()
	if (err != nil) != (failure != "") || !strings.Contains(string(out), failure) {
		panic(fmt.Sprintf("%s %v: unexpected result %v: %s", bin, args, err, out))
	}
	return strings.TrimSpace(string(out))
}
func run(bin string, args ...string) string { return invoke("", bin, args...) }

// This initramfs is booted without any hardware NIC or host forwarding.
func enableLoopback() {
	ifaces, err := net.Interfaces()
	must(err)
	require(len(ifaces) == 1 && ifaces[0].Name == "lo", "guest is not isolated")
	fd, err := unix.Socket(unix.AF_INET, unix.SOCK_DGRAM|unix.SOCK_CLOEXEC, 0)
	must(err)
	defer unix.Close(fd)
	ifr, err := unix.NewIfreq("lo")
	must(err)
	must(unix.IoctlIfreq(fd, unix.SIOCGIFFLAGS, ifr))
	ifr.SetUint16(ifr.Uint16() | unix.IFF_UP)
	must(unix.IoctlIfreq(fd, unix.SIOCSIFFLAGS, ifr))
}

var launch = []string{"-loopback", "-family", "4", "-listen", "127.0.0.1:40660"}

// Counting every Norain 'up' in the appliance catches renamed, unlinked and
// stale versions as well as the tracked process. Zombies cannot own sockets.
func cores() map[string][]string {
	entries, err := os.ReadDir("/proc")
	must(err)
	found := map[string][]string{}
	for _, entry := range entries {
		if _, err := strconv.Atoi(entry.Name()); err != nil {
			continue
		}
		raw, err := os.ReadFile("/proc/" + entry.Name() + "/cmdline")
		if err != nil {
			continue
		}
		args := strings.Split(strings.TrimSuffix(string(raw), "\x00"), "\x00")
		if strings.HasSuffix(args[0], "/norain3") && slices.Contains(args, "up") {
			found[entry.Name()] = args
		}
	}
	return found
}

func live(bin, profile string) string {
	found := cores()
	require(len(found) == 1, fmt.Sprintf("expected one running core, found %d", len(found)))
	for pid, args := range found {
		exe, err := os.Readlink("/proc/" + pid + "/exe")
		must(err)
		require(exe == bin, "running a renamed or stale program")
		require(slices.Equal(args[slices.Index(args, "up")+1:], launch), "startup arguments changed")
		var stat struct {
			IP      string
			Version int
			At      time.Time
		}
		must(json.Unmarshal([]byte(run(bin, "status", "-json")), &stat))
		require(stat.IP == "10.66.0.1" && stat.Version == 2 && time.Since(stat.At) < 6*time.Second, "stale IP or roster")
		var ep struct {
			PID  int
			Addr string
		}
		must(json.Unmarshal(read(profile+"/control.key"), &ep))
		require(ep.PID == 0 || strconv.Itoa(ep.PID) == pid, "wrong PID in control endpoint")
		c, err := net.DialTimeout("tcp4", ep.Addr, 2*time.Second)
		must(err)
		c.Close()
		return pid
	}
	panic("node missing")
}

func stop(bin string) {
	run(bin, "stop")
	deadline := time.Now().Add(10 * time.Second)
	for len(cores()) != 0 && time.Now().Before(deadline) {
		time.Sleep(100 * time.Millisecond)
	}
	require(len(cores()) == 0, "core still running")
}

// Hold an unrelated established TCP session and a separate user service file
// across every switch, failure, rollback and reinstall. The guest has no init
// system beyond this test binary, so this does not exercise systemd itself.
func unrelatedService(home string) (verify, closeAll func()) {
	unit := home + "/.config/systemd/user/unrelated.service"
	settings := home + "/.config/unrelated-app.conf"
	write(unit, []byte("[Service]\nExecStart=/usr/local/bin/unrelated\n"))
	write(settings, []byte("proxy=off\n"))
	listener, err := net.Listen("tcp4", "127.0.0.1:0")
	must(err)
	client, err := net.DialTimeout("tcp4", listener.Addr().String(), 2*time.Second)
	must(err)
	server, err := listener.Accept()
	must(err)
	return func() {
			require(string(read(unit)) == "[Service]\nExecStart=/usr/local/bin/unrelated\n" && string(read(settings)) == "proxy=off\n", "unrelated settings changed")
			deadline := time.Now().Add(2 * time.Second)
			must(client.SetWriteDeadline(deadline))
			must(server.SetReadDeadline(deadline))
			_, err := client.Write([]byte("ping"))
			must(err)
			var reply [4]byte
			_, err = io.ReadFull(server, reply[:])
			must(err)
			require(string(reply[:]) == "ping", "unrelated TCP connection interrupted")
		}, func() {
			server.Close()
			client.Close()
			listener.Close()
		}
}

func refuseUnsafeSwitch(home, dir string) {
	cmd := exec.Command("/candidate", "--yes", "--dir", dir)
	cmd.SysProcAttr = &syscall.SysProcAttr{Credential: &syscall.Credential{Uid: 65534, Gid: 65534}}
	out, err := cmd.CombinedOutput()
	require(err != nil && bytes.Contains(out, []byte("permission denied")), fmt.Sprintf("wrong UID should be denied: %v %s", err, out))

	// Lower the limit on this disposable filesystem without consuming the
	// remaining RAM, then restore the original quota before retrying.
	var fs unix.Statfs_t
	must(unix.Statfs(home, &fs))
	limit := int64(fs.Blocks-fs.Bfree)*fs.Bsize + 128*1024
	must(unix.Mount("tmpfs", home, "tmpfs", unix.MS_REMOUNT, fmt.Sprintf("size=%d", limit)))
	invoke("空间不足", "/candidate", "--yes", "--dir", dir)
	must(unix.Mount("tmpfs", home, "tmpfs", unix.MS_REMOUNT, "size=192m"))
}

func verifyReports(dir, from, target string) {
	paths, err := filepath.Glob(dir + "/norain-upgrade-*.json")
	must(err)
	counts := map[string]int{}
	for _, path := range paths {
		info, err := os.Lstat(path)
		must(err)
		require(info.Mode().IsRegular() && info.Mode().Perm()&0077 == 0, "installer report not private")
		var report struct {
			From, Target, Verification, Rollback string
			Duration                             int64 `json:"duration_ms"`
		}
		data := read(path)
		require(!bytes.Contains(data, []byte("/tmp/home-")) && !bytes.Contains(data, []byte("127.0.0.1")), "installer report exposed a private path or listener")
		must(json.Unmarshal(data, &report))
		require(report.Target == target && report.Rollback != "incomplete", "invalid installer result")
		if report.From == from && report.Duration > 0 {
			counts[report.Verification+"/"+report.Rollback]++
		}
	}
	require(counts["pending/none"] == 1 && counts["recovered/restored"] == 1 && counts["failed/restored"] == 3, fmt.Sprintf("incomplete installer results %v", counts))
	fmt.Printf("REPORTS %s pending=1 recovered=1 rollback=3 permissions=private\n", from)
}

// Only the newly spawned test candidate in this disposable guest can be
// targeted. Pin its PID before confirming parent, executable and live API.
func crashCandidate(dir, profile string, parent int) {
	require(os.Getpid() == 1 && os.Getenv("NORAIN_DISPOSABLE") == "1", "unexpected guest")
	var ep struct {
		PID               int
		Addr, CoreVersion string
	}
	for until := time.Now().Add(10 * time.Second); ; time.Sleep(25 * time.Millisecond) {
		data, err := os.ReadFile(profile + "/control.key")
		if err == nil && json.Unmarshal(data, &ep) == nil && ep.PID > 1 && ep.CoreVersion != "" {
			break
		}
		require(time.Now().Before(until), "candidate did not register")
	}
	fd, err := unix.PidfdOpen(ep.PID, 0)
	must(err)
	defer unix.Close(fd)
	pid := strconv.Itoa(ep.PID)
	exe, err := os.Readlink("/proc/" + pid + "/exe")
	must(err)
	parentField := fmt.Sprintf("\nPPid:\t%d\n", parent)
	require(exe == dir+"/norain3" && cores()[pid] != nil && bytes.Contains(read("/proc/"+pid+"/status"), []byte(parentField)), "unexpected candidate process")
	c, err := net.DialTimeout("tcp4", ep.Addr, time.Second)
	must(err)
	c.Close()
	// The candidate has opened its endpoint, but the health check still
	// needs a second status refresh after one second.
	time.Sleep(450 * time.Millisecond)
	must(unix.PidfdSendSignal(fd, unix.SIGKILL, nil, 0))
}

// At 76% replacement files are visible but the transaction is uncommitted.
// At 90% the installer starts the candidate and checks its health.
func inject(dir, profile, version, event string) {
	interrupt := event == "INTERRUPTED_SWITCH"
	ctx, cancel := context.WithTimeout(context.Background(), 100*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, "/candidate", "--yes", "--dir", dir)
	lines, err := cmd.StdoutPipe()
	must(err)
	var errors bytes.Buffer
	cmd.Stderr = &errors
	must(cmd.Start())
	scanner := bufio.NewScanner(lines)
	var listener net.Listener
	var switched, rollingBack, crashed bool
	var progress strings.Builder
	for scanner.Scan() {
		line := strings.TrimSpace(scanner.Text())
		fmt.Fprintln(&progress, line)
		switch {
		case strings.HasPrefix(line, "76%"):
			require(!switched, "repeated switch stage")
			switched = true
			if interrupt {
				must(cmd.Process.Kill())
				continue
			}
			if event == "PORT_IN_USE" {
				listener, err = net.Listen("tcp4", "127.0.0.1:40660")
				must(err)
			}
		case strings.HasPrefix(line, "90%") && event == "EARLY_CRASH":
			crashCandidate(dir, profile, cmd.Process.Pid)
			crashed = true
		case strings.HasPrefix(line, "95%"):
			rollingBack = true
			if listener != nil {
				must(listener.Close())
				listener = nil
			}
		}
	}
	must(scanner.Err())
	err = cmd.Wait()
	if listener != nil {
		listener.Close()
	}
	if !switched || err == nil || ctx.Err() != nil || rollingBack == interrupt || crashed != (event == "EARLY_CRASH") {
		panic(fmt.Sprintf("expected injected failure %s: %v\n%s%s", event, err, progress.String(), errors.String()))
	}
	if interrupt {
		status := cmd.ProcessState.Sys().(syscall.WaitStatus)
		require(status.Signaled() && status.Signal() == syscall.SIGKILL, "installer was not interrupted as requested")
		stages, err := filepath.Glob(dir + "/.install-*")
		must(err)
		require(len(stages) == 1, "missing or ambiguous transaction")
		snapshot := stages[0] + "/profile"
		for _, name := range []string{stages[0], stages[0] + "/journal.json", snapshot, snapshot + "/device.key", snapshot + "/network.nri"} {
			info, err := os.Lstat(name)
			must(err)
			require(info.Mode().Perm()&0077 == 0, "recovery point exposed to other users")
		}
		for _, name := range []string{"device.key", "network.nri", "provider.key", "transfers.json", "desktop-reconnect", "tun-name.txt", "proxy-settings.json", "enhanced-rules.txt"} {
			require(bytes.Equal(read(snapshot+"/"+name), read(profile+"/"+name)), "incomplete snapshot")
		}
		for _, name := range []string{"control.key", "write.lock", "core.lock", "status.json"} {
			_, err := os.Lstat(snapshot + "/" + name)
			require(os.IsNotExist(err), "live state leaked into snapshot")
		}
		replayRecovery(dir, profile, stages[0], version)
	}
}

// Interrupt the first recovery after it has started the original executable.
// A second recovery must reuse that exact process, not spawn a duplicate.
func replayRecovery(dir, profile, stage, version string) {
	ctx, cancel := context.WithTimeout(context.Background(), 90*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, "/candidate", "--yes", "--dir", dir, "--recover")
	cmd.Stdout, cmd.Stderr = os.Stdout, os.Stderr
	must(cmd.Start())
	var state struct{ Phase string }
	for {
		must(ctx.Err())
		must(json.Unmarshal(read(stage+"/journal.json"), &state))
		if state.Phase == "restarting" {
			if _, err := os.Stat(profile + "/control.key"); err == nil {
				break
			}
		}
		time.Sleep(30 * time.Millisecond)
	}
	must(cmd.Process.Kill())
	err := cmd.Wait()
	require(err != nil && cmd.ProcessState.Sys().(syscall.WaitStatus).Signal() == syscall.SIGKILL, "recovery was not interrupted")
	before := cores()
	require(len(before) == 1, "expected exactly one restored process during interrupted recovery")
	run("/candidate", "--yes", "--dir", dir, "--recover")
	after := live(dir+"/norain3", profile)
	require(before[after] != nil, "repeat recovery restarted the restored process a second time")
	fmt.Printf("REPLAY %s phase=restarting retained_pid=%s\n", version, after)
}

func test(version string) {
	verifyFirewall := firewallCheck(version)
	verifyFirewall()
	home := "/tmp/home-" + version
	must(os.MkdirAll(home, 0755))
	must(unix.Mount("tmpfs", home, "tmpfs", 0, "size=192m,mode=0755"))
	must(os.Setenv("HOME", home))
	must(os.Setenv("TMPDIR", home))
	unitTest := "/upgrade.test"
	if version == "3.0.1" {
		unitTest = "/setup.test"
	}
	result := run(unitTest, "-test.v", "-test.timeout=60s")
	require(strings.HasSuffix(result, "PASS") && strings.Contains(result, "--- PASS: Test"), "Linux installer unit tests did not complete")
	all := strings.Count(result, "--- PASS: Test")
	top := strings.Count(result, "\n--- PASS: Test")
	require(top > 0 && !strings.Contains(result, "--- SKIP:"), "installer test suite incomplete")
	fmt.Printf("LINUX_INSTALLER_TESTS suite=%s tests=%d subtests=%d skipped=0\n", unitTest, top, all-top)
	dir := home + "/program files"
	profile := home + "/custom profile"
	marker := dir + "/norain.profile"
	bin := dir + "/norain3"
	key := profile + "/device.key"
	roster := profile + "/network.nri"
	unit := home + "/.config/systemd/user/norain3.service"
	run("/"+version, "--yes", "--dir", dir, "--profile", profile, "--startup", "--path=true")
	require(run(bin, "version") == "Norain "+version, "unexpected baseline")
	run(bin, "network", "create", "-name", "Owner", "-addr", "127.0.0.1:40660")
	id := run(bin, "network", "id")
	other := home + "/member"
	run(bin, "-dir", other, "network", "request", "-name", "Guest")
	_, peer, ok := strings.Cut(run(bin, "-dir", other, "network", "id"), "id=")
	require(ok && len(peer) == 64, "bad peer id")
	run(bin, "network", "invite", "-file", other+"/Guest.request", "-id", peer)
	members := run(bin, "network", "list")
	require(strings.Contains(members, "10.66.0.1") && strings.Contains(members, "10.66.0.2"), "missing addresses")
	before := read(roster)
	prior := sha256.Sum256(read(bin))
	private := read(key)
	pointer := read(marker)
	service := bytes.Replace(read(unit), []byte("\" up\n"), []byte("\" up -listen 127.0.0.1:40660\n"), 1)
	require(bytes.Contains(service, []byte(" up -listen 127.0.0.1:40660\n")), "missing custom service parameters")
	write(unit, service)
	verifyOther, closeOther := unrelatedService(home)
	defer closeOther()
	verifyOther()
	fmt.Println("BASELINE", version)
	write(profile+"/desktop-reconnect", []byte("off"))
	write(profile+"/tun-name.txt", []byte("norain-test"))
	pref := []byte(`{"Enabled":false,"Extended":{"Value":1234567890123456789}}`)
	rules := []byte("DOMAIN-SUFFIX,local.example,DIRECT\nDOMAIN-SUFFIX,public.example,PROXY\n")
	write(profile+"/proxy-settings.json", pref)
	write(profile+"/enhanced-rules.txt", rules)
	run(bin, append([]string{"-dir", profile, "start"}, launch...)...)
	oldPID := live(bin, profile)
	run(bin, "proxy", "provide", "-allow", "Guest", "-port", "18080")
	grant := read(profile + "/provider.key")
	source := home + "/pending.txt"
	write(source, []byte("paused transfer fixture"))
	task := run(bin, "file", "send", "-to", "Guest", source)
	run(bin, "file", "pause", task)
	fmt.Println("LIVE", version, "pid", oldPID)
	validate := func() {
		verifyFirewall()
		verifyOther()
		require(bytes.Equal(private, read(key)) && bytes.Equal(before, read(roster)), "device/roster changed")
		require(bytes.Equal(pointer, read(marker)) && strings.TrimSpace(string(pointer)) == profile, "profile changed")
		require(bytes.Equal(service, read(unit)), "systemd unit changed")
		require(string(read(profile+"/desktop-reconnect")) == "off" && string(read(profile+"/tun-name.txt")) == "norain-test", "preferences changed")
		require(bytes.Equal(read(profile+"/proxy-settings.json"), pref) && bytes.Equal(read(profile+"/enhanced-rules.txt"), rules), "proxy preference or rules changed")
		require(bytes.Equal(grant, read(profile+"/provider.key")), "grant was reissued or changed")
		var tasks map[string]struct {
			State   string
			Sources []string
		}
		must(json.Unmarshal(read(profile+"/transfers.json"), &tasks))
		require(len(tasks) == 1 && tasks[task].State == "paused" && slices.Equal(tasks[task].Sources, []string{source}), "paused job lost or resumed without permission")
		if files, err := filepath.Glob(dir + "/.install-*"); err != nil || len(files) != 0 {
			panic("unfinished transaction")
		}
		require(id == run(bin, "network", "id") && members == run(bin, "network", "list"), "identity or IP changed")
	}
	refuseUnsafeSwitch(home, dir)
	require(live(bin, profile) == oldPID && sha256.Sum256(read(bin)) == prior, "preflight stopped or replaced old node")
	validate()
	fmt.Println("PREFLIGHT", version, "wrong_uid=blocked disk_128KiB=blocked original_pid=preserved")
	for _, event := range []string{"INTERRUPTED_SWITCH", "PORT_IN_USE", "EARLY_CRASH"} {
		start := time.Now()
		inject(dir, profile, version, event)
		elapsed := time.Since(start)
		require(sha256.Sum256(read(bin)) == prior, "original program not restored")
		pid := live(bin, profile)
		require(pid != oldPID, "original core did not restart")
		validate()
		fmt.Printf("RECOVERED %s %s old_pid=%s restored_pid=%s elapsed=%s\n", version, event, oldPID, pid, elapsed)
		oldPID = pid
	}
	// A late conflict must roll back already switched binaries and leave the
	// existing application file intact.
	shortcut := home + "/.local/share/applications/norain3.desktop"
	must(os.MkdirAll(home+"/.local/share/applications", 0700))
	write(shortcut, []byte("foreign"))
	invoke("正在恢复原程序", "/candidate", "--yes", "--dir", dir, "--shortcut")
	require(prior == sha256.Sum256(read(bin)) && string(read(shortcut)) == "foreign", "rollback failed")
	validate()
	oldPID = live(bin, profile)
	fmt.Println("ROLLBACK", version, "menu_conflict=preserved", "pid", oldPID)
	start := time.Now()
	run("/candidate", "--yes", "--dir", dir, "--startup", "--path=true")
	elapsed := time.Since(start)
	got := sha256.Sum256(read(bin))
	require(bytes.Equal(got[:], read("/expected")), "candidate digest mismatch")
	pid := live(bin, profile)
	require(pid != oldPID, "old process still running")
	var check struct {
		Verification   string `json:"verification"`
		ProxyActive    bool   `json:"proxy_active"`
		ProviderActive bool   `json:"provider_active"`
		Jobs           int    `json:"jobs"`
		PID            int    `json:"pid"`
	}
	must(json.Unmarshal([]byte(run(bin, "upgrade", "health", "-pid", pid, "-json")), &check))
	require(check.Verification == "pending" && !check.ProxyActive && strconv.Itoa(check.PID) == pid, "offline peer or disabled proxy misclassified")
	require(check.ProviderActive && check.Jobs == 1, "original provider or file service did not recover")
	var exit struct {
		Port         int
		WholeNetwork bool
		Allow        []string
	}
	must(json.Unmarshal([]byte(run(bin, "proxy", "list")), &exit))
	require(exit.Port == 18080 && !exit.WholeNetwork && slices.Equal(exit.Allow, []string{"Guest"}), "provider scope changed")
	fmt.Printf("HANDOFF %s previous_pid=%s new_pid=%s elapsed=%s ip=10.66.0.1 args=preserved\n", version, oldPID, pid, elapsed)
	validate()
	stop(bin)
	run(bin, "upgrade", "check", "-offline")
	verifyReports(dir, version, strings.TrimPrefix(run(bin, "version"), "Norain "))
	run("/candidate", "--yes", "--dir", dir)
	require(len(cores()) == 0, "offline upgrade started a disabled node")
	validate()
	run(bin, "network", "remove", "-name", "Guest")
	latest := read(roster)
	require(!bytes.Equal(before, latest), "revocation failed")
	write(roster, before)
	invoke("成员表倒退", bin, "network", "list")
	invoke("membership.guard", "/candidate", "--yes", "--dir", dir)
	write(roster, latest)
	run(bin, "upgrade", "check", "-offline")
	require(!strings.Contains(run(bin, "network", "list"), "Guest"), "revoked member reappeared")
	verifyFirewall()
	if _, err := os.Stat("/nf_tables.ko"); err == nil {
		fmt.Println("FIREWALL", version, "nftables_generation=unchanged unrelated_rule=preserved")
	}
	verifyOther()
	fmt.Println("UNRELATED", version, "established_tcp=preserved user_unit=preserved app_settings=preserved")
	fmt.Printf("PASS %s -> %s handoff_time=%s profile=preserved identity=preserved roster=preserved service_unit=preserved rollback=ok revoked_replay=blocked snapshot=private peer_offline=pending offline_reinstall=stopped file_task=paused provider=Guest_only\n", version, run(bin, "version"), elapsed)
}

func main() {
	if os.Getpid() != 1 || os.Getenv("NORAIN_DISPOSABLE") != "1" {
		os.Exit(2)
	}
	must(syscall.Mount("proc", "/proc", "proc", 0, ""))
	require(slices.Contains(strings.Fields(string(read("/proc/cmdline"))), "norain.guest=upgrade"), "unexpected guest")
	defer func() {
		if err := recover(); err != nil {
			fmt.Println("NORAIN_UPGRADE_FAIL", err)
		}
		syscall.Reboot(syscall.LINUX_REBOOT_CMD_POWER_OFF)
	}()
	fmt.Println("Linux upgrade guest", strings.Fields(string(read("/proc/version")))[2])
	enableLoopback()
	version := os.Getenv("NORAIN_SOURCE")
	require(version == "3.0.0" || version == "3.0.1", "missing source version")
	test(version)
	fmt.Println("NORAIN_UPGRADE_OK")
}
