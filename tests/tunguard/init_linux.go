//go:build linux && tunguardguest

// PID 1 inside an explicitly flagged, diskless QEMU guest only.
package main

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"os"
	"os/exec"
	"slices"
	"strings"
	"time"

	"golang.org/x/sys/unix"
	"golang.zx2c4.com/wireguard/tun"
	"norain.local/norain/internal/proxy"
	"norain.local/norain/internal/resourceguard"
)

func must(err error) {
	if err != nil {
		panic(err)
	}
}
func require(ok bool, what string) {
	if !ok {
		panic(what)
	}
}
func read(file string) string { b, e := os.ReadFile(file); must(e); return string(b) }
func invoke(failure, cmd string, args ...string) string {
	ctx, cancel := context.WithTimeout(context.Background(), 90*time.Second)
	defer cancel()
	out, e := exec.CommandContext(ctx, cmd, args...).CombinedOutput()
	if (e == nil) != (failure == "") || !strings.Contains(string(out), failure) {
		panic(fmt.Sprintf("command %s %v, expected %q, got %s %v", cmd, args, failure, out, e))
	}
	return strings.TrimSpace(string(out))
}
func cli(dir string, args ...string) string {
	return invoke("", "/norain3", append([]string{"-dir", dir}, args...)...)
}
func ip(args ...string) string { return invoke("", "/bin/ip", args...) }
func conflict(dir, name, expect string) {
	invoke(expect, "/norain3", "-dir", dir, "up", "-loopback", "-tun", "-tun-name", name)
}
func await(check func() bool, what string) {
	end := time.Now().Add(35 * time.Second)
	for time.Now().Before(end) {
		if check() {
			return
		}
		time.Sleep(150 * time.Millisecond)
	}
	panic("timeout: " + what)
}
func start(dir, name string) *exec.Cmd {
	args := []string{"-dir", dir, "up", "-loopback"}
	if name != "" {
		args = append(args, "-tun", "-tun-name", name)
	}
	p := exec.Command("/norain3", args...)
	p.Stderr = os.Stderr
	must(p.Start())
	await(func() bool { _, e := os.Stat(dir + "/status.json"); return e == nil }, "start "+dir)
	require(strings.Contains(cli(dir, "status", "-json"), "10.66.0.1"), "missing owner IP")
	return p
}
func stop(p *exec.Cmd, dir string) {
	cli(dir, "stop")
	must(p.Wait())
}
func absent(name string) bool { _, e := net.InterfaceByName(name); return e != nil }

func upgrade(old string) {
	const name = "upgrade0"
	home := "/home-" + old
	dir, state := home+"/bin", home+"/profile"
	bin := dir + "/norain3"
	must(os.Setenv("HOME", home))
	invoke("", "/"+old, "--yes", "--dir", dir, "--profile", state, "--path=false")
	require(invoke("", bin, "version") == "Norain "+old, "wrong baseline")
	invoke("", bin, "network", "create", "-name", "Owner")
	key, roster := read(state+"/device.key"), read(state+"/network.nri")
	cmd := exec.Command(bin, "up", "-tun", "-tun-name", name, "-loopback")
	cmd.Stderr = os.Stderr
	must(cmd.Start())
	await(func() bool { _, e := os.Stat(state + "/status.json"); return e == nil }, "baseline TUN")
	before, e := net.InterfaceByName(name)
	must(e)
	started := time.Now()
	invoke("", "/setup", "--yes", "--dir", dir)
	elapsed := time.Since(started)
	must(cmd.Wait())
	require(sha256.Sum256([]byte(read(bin))) == sha256.Sum256([]byte(read("/norain3"))), "mismatched installed core")
	require(key == read(state+"/device.key") && roster == read(state+"/network.nri"), "lost identity")
	var h struct {
		PID    int
		System bool
		IP     string
	}
	must(json.Unmarshal([]byte(invoke("", bin, "upgrade", "health", "-json")), &h))
	after, e := net.InterfaceByName(name)
	must(e)
	require(h.System && h.IP == "10.66.0.1" && h.PID > 1 && h.PID != cmd.Process.Pid && after.Index != before.Index, "TUN handoff not completed")
	require(strings.Contains(ip("addr", "show", "dev", name), "10.66.0.1/24"), "original TUN IP missing")
	conflict("/A", "other0", "系统网卡")
	invoke("", bin, "stop")
	await(func() bool { return absent(name) }, "installed TUN release")
	fmt.Printf("PASS live TUN upgrade %s -> %s pid %d -> %d ifindex %d -> %d name/IP/identity preserved duration %s\n", old, invoke("", bin, "version"), cmd.Process.Pid, h.PID, before.Index, after.Index, elapsed)
}

func test() {
	must(os.Setenv("PATH", "/bin"))
	must(os.Setenv("GOMAXPROCS", "2"))
	must(unix.Mount("sysfs", "/sys", "sysfs", 0, ""))
	must(unix.InitModule([]byte(read("/tun.ko")), ""))
	n, e := net.Interfaces()
	must(e)
	require(len(n) == 1 && n[0].Name == "lo", "unexpected external interfaces")
	ip("link", "set", "lo", "up")
	must(os.WriteFile("/etc/resolv.conf", []byte("nameserver 127.0.0.53\n"), 0600))
	if _, err := os.Stat("/veth.ko"); err == nil {
		fmt.Println("GUEST", strings.Fields(read("/proc/version"))[2], "no NIC, real tun.ko + veth.ko,", ip("-V"), cli("/tmp", "version"))
		capture()
		return
	}
	fmt.Println("GUEST", strings.Fields(read("/proc/version"))[2], "no NIC, BusyBox ip, real tun.ko,", cli("/tmp", "version"))
	for _, s := range []string{"A", "B", "C"} {
		cli("/"+s, "network", "create", "-name", s)
	}
	// A real non-Norain TUN stands in for an existing external application.
	ext, e := tun.CreateTUN("external0", 1400)
	must(e)
	defer ext.Close()
	ip("addr", "add", "192.0.2.1/24", "dev", "external0")
	ip("link", "set", "dev", "external0", "up")
	// IPv6 link-local configuration is asynchronous on a newly raised TUN.
	// Take the full comparison image before exercising Norain, but only
	// after both addresses are present and the whole output has settled.
	initial := ip("addr", "show", "dev", "external0")
	before := initial
	stableSince := time.Now()
	await(func() bool {
		current := ip("addr", "show", "dev", "external0")
		if current != before {
			fmt.Printf("SETUP external0 changed before test from=%q to=%q\n", before, current)
			before, stableSince = current, time.Now()
		}
		return strings.Contains(before, "192.0.2.1/24") && strings.Contains(before, "inet6 fe80:") &&
			!strings.Contains(before, "tentative") && time.Since(stableSince) >= 2*time.Second
	}, "external fixture link and addresses ready")
	conflict("/A", "external0", "已存在")
	ip("route", "add", "10.66.0.0/24", "dev", "external0")
	conflict("/A", "private0", "10.66.0.0/24")
	require(strings.Contains(ip("route", "show"), "10.66.0.0/24 dev external0"), "foreign mesh route removed")
	ip("route", "del", "10.66.0.0/24", "dev", "external0")
	fmt.Println("PASS foreign TUN and subnet collisions refused, external route retained")
	p := start("/A", "private0")
	require(strings.Contains(ip("addr", "show", "dev", "private0"), "10.66.0.1/24"), "missing system address")
	conflict("/B", "private0", "系统网卡")
	conflict("/B", "private1", "系统网卡")
	require(absent("private1"), "second adapter created")
	user := start("/C", "")
	stop(user, "/C")
	fmt.Println("PASS real TUN address, two cross-profile rejections, concurrent userspace startup")
	multiple()
	ip("route", "add", "198.51.100.0/24", "dev", "external0")
	cap := []netip.Prefix{netip.MustParsePrefix("198.51.100.0/24")}
	rs, e := proxy.InstallRoutes("/A", "external0", "private0", nil, cap)
	require(rs == nil && errors.Is(e, resourceguard.ErrBusy), "proxy failed to reject occupied prefix")
	require(strings.Contains(ip("route", "show"), "198.51.100.0/24 dev external0"), "foreign route lost")
	fmt.Println("PASS proxy capture collision rejected by real kernel route table")
	stop(p, "/A")
	await(func() bool { return absent("private0") }, "normal TUN release")
	p = start("/B", "private0")
	must(p.Process.Kill())
	require(p.Wait() != nil, "unexpected successful crash exit")
	await(func() bool { return absent("private0") }, "crash TUN release")
	p = start("/A", "private0")
	stop(p, "/A")
	if _, e := os.Stat("/setup"); e == nil {
		upgrade("3.0.0")
		upgrade("3.0.1")
	}
	require(absent("private0"), "last private TUN not released")
	if strings.Contains(cli("/tmp", "help", "networks"), "tun -map") {
		sharedAdapter()
	}
	after := ip("addr", "show", "dev", "external0")
	fmt.Printf("CHECK external0 before=%q after=%q\n", before, after)
	require(before == after, "external TUN or address changed")
	require(strings.Contains(ip("route", "show"), "198.51.100.0/24 dev external0"), "external route lost after stop")
	require(read("/etc/resolv.conf") == "nameserver 127.0.0.53\n", "external resolver changed")
	fmt.Println("PASS restart after graceful close and SIGKILL, non-Norain adapter, route, DNS unchanged")
}
func main() {
	if os.Getenv("NORAIN_DISPOSABLE") != "1" {
		os.Exit(2)
	}
	if os.Getpid() == 1 {
		must(unix.Mount("proc", "/proc", "proc", 0, ""))
	}
	require(slices.Contains(strings.Fields(read("/proc/cmdline")), "norain.guest=tunguard"), "not the test guest")
	if os.Getpid() != 1 {
		require(os.Getppid() == 1 && slices.Equal(os.Args, []string{"/init", "remote"}), "not the capture peer")
		remotePeer()
		return
	}
	defer func() {
		if e := recover(); e != nil {
			fmt.Println("TUN_GUARD_FAIL", e)
		}
		unix.Reboot(unix.LINUX_REBOOT_CMD_POWER_OFF)
	}()
	test()
	fmt.Println("TUN_GUARD_PASS")
}
