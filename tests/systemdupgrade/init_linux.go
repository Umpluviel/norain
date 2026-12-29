//go:build linux && systemdguest

package main

import (
	"fmt"
	"net"
	"os"
	"os/exec"
	"strings"
	"time"

	"golang.org/x/sys/unix"
)

func require(ok bool, msg string) {
	if !ok {
		panic(msg)
	}
}
func must(e error) {
	if e != nil {
		panic(e)
	}
}
func read(path string) []byte { b, e := os.ReadFile(path); must(e); return b }
func write(path, data string) { must(os.WriteFile(path, []byte(data), 0644)) }
func run(file string, args ...string) string {
	cmd := exec.Command(file, args...)
	out, err := cmd.CombinedOutput()
	if err != nil {
		panic(fmt.Sprintf("%s %v: %s %v", file, args, out, err))
	}
	return strings.TrimSpace(string(out))
}

// Only /init in this disposable initramfs may become PID 1.
func boot() {
	fmt.Println("Bootstrapping guest")
	for _, mount := range []struct{ fs, path string }{{"devtmpfs", "/dev"}, {"sysfs", "/sys"}, {"tmpfs", "/run"}, {"tmpfs", "/tmp"}, {"tmpfs", "/root"}} {
		must(unix.Mount(mount.fs, mount.path, mount.fs, 0, ""))
	}
	fd, e := unix.Socket(unix.AF_INET, unix.SOCK_DGRAM|unix.SOCK_CLOEXEC, 0)
	must(e)
	ifr, e := unix.NewIfreq("lo")
	must(e)
	must(unix.IoctlIfreq(fd, unix.SIOCGIFFLAGS, ifr))
	ifr.SetUint16(ifr.Uint16() | unix.IFF_UP)
	must(unix.IoctlIfreq(fd, unix.SIOCSIFFLAGS, ifr))
	must(unix.Close(fd))
	must(os.MkdirAll("/run/user", 0755))
	must(os.MkdirAll("/home", 0755))
	for _, dir := range []string{"/run/user/1000", "/home/guest"} {
		must(os.Mkdir(dir, 0700))
		must(os.Chown(dir, 1000, 1000))
	}
	must(os.Chmod("/tmp", os.ModeSticky|0777))
	write("/etc/passwd", "root:x:0:0:root:/root:/bin/sh\nguest:x:1000:1000:guest:/home/guest:/bin/sh\nnobody:x:65534:65534:nobody:/:/bin/false\n")
	write("/etc/group", "root:x:0:\nnogroup:x:65534:\ntty:x:5:\nguest:x:1000:\n")
	write("/etc/os-release", "NAME=Debian\nID=debian\nVERSION_ID=12\n")
	// Non-root systemctl queries PID 1 via the system bus. Use a local
	// UNIX socket only, managed by PID 1 before the user manager starts.
	must(os.MkdirAll("/run/dbus", 0755))
	write("/etc/machine-id", "85fa3201951b417094730ba2bef45201\n")
	write("/etc/dbus.conf", "<busconfig><type>system</type><listen>unix:path=/run/dbus/system_bus_socket</listen><auth>EXTERNAL</auth>"+
		"<policy context=\"default\"><allow user=\"*\"/><allow send_destination=\"org.freedesktop.DBus\"/><allow send_destination=\"org.freedesktop.systemd1\"/><allow receive_sender=\"*\"/></policy>"+
		"<policy user=\"root\"><allow own=\"*\"/><allow send_destination=\"*\"/></policy></busconfig>")
	write("/etc/systemd/system/dbus.socket", "[Unit]\nDefaultDependencies=no\n[Socket]\nListenStream=/run/dbus/system_bus_socket\n")
	write("/etc/systemd/system/dbus.service", "[Unit]\nDefaultDependencies=no\nRequires=dbus.socket\nAfter=dbus.socket\n[Service]\nType=notify\nStandardOutput=tty\nStandardError=tty\nTTYPath=/dev/ttyS0\nExecStart=/usr/bin/dbus-daemon --config-file=/etc/dbus.conf --address=systemd: --nofork --nopidfile\n")
	write("/etc/systemd/system/norain-test.service", `[Unit]
Description=Isolated service upgrade
DefaultDependencies=no
[Service]
Type=oneshot
Environment=HOME=/root XDG_RUNTIME_DIR=/run/user/0
StandardOutput=tty
StandardError=tty
TTYPath=/dev/ttyS0
TimeoutStartSec=600
ExecStart=/init test
`)
	write("/etc/systemd/system/user@1000.service", `[Unit]
DefaultDependencies=no
[Service]
Type=notify
Delegate=yes
User=guest
Slice=user-1000.slice
Environment=HOME=/home/guest XDG_RUNTIME_DIR=/run/user/1000
StandardOutput=tty
StandardError=tty
TTYPath=/dev/ttyS0
ExecStart=/lib/systemd/systemd --user
`)
	write("/etc/systemd/user/default.target", "[Unit]\nDescription=Guest user\nDefaultDependencies=no\n")
	if strings.Contains(string(read("/proc/cmdline")), "norain.scope=resolved") {
		prepareResolved()
	}
	fmt.Println("Starting real systemd")
	must(unix.Exec("/lib/systemd/systemd", []string{"/lib/systemd/systemd"}, []string{"PATH=/usr/bin:/bin", "HOME=/root", "LANG=C", "SYSTEMD_IN_INITRD=0"}))
}

const ctl = "/usr/bin/systemctl"

func test() {
	require(strings.TrimSpace(string(read("/proc/1/comm"))) == "systemd", "PID 1 is not systemd")
	fmt.Println("PID1", strings.Split(run(ctl, "--version"), "\n")[0])
	fmt.Println("System", run(ctl, "show", "-p", "MainPID", "-p", "ControlGroup", "norain-test.service"))
	run(ctl, "start", "dbus.socket")
	// Trigger socket activation. The manager takes its system bus name
	// asynchronously after the first client has reached the daemon.
	_ = manager("user").exec(ctl, "show", "-p", "ActiveState", "dbus.service").Run()
	fmt.Println("D-Bus", run(ctl, "show", "-p", "ActiveState,SubState,MainPID", "dbus.socket", "dbus.service"))
	run(ctl, "daemon-reload")
	time.Sleep(500 * time.Millisecond)
	fmt.Println("System bus from UID 1000", manager("user").run(ctl, "show", "-p", "ActiveState", "dbus.service"))
	if strings.Contains(string(read("/proc/cmdline")), "norain.scope=resolved") {
		exerciseResolved()
		return
	}
	run(ctl, "start", "user@1000.service")
	fmt.Println("User UID 1000", manager("user").command("show", "-p", "ActiveState", "default.target"))
	cfg := string(read("/proc/cmdline"))
	for _, s := range []manager{"system", "user"} {
		if !strings.Contains(cfg, "norain.scope=both") && !strings.Contains(cfg, "norain.scope="+string(s)) {
			continue
		}
		for _, version := range []string{"3.0.0", "3.0.1"} {
			exercise(s, version)
		}
	}
}

func main() {
	if os.Getpid() == 1 {
		must(unix.Mount("proc", "/proc", "proc", 0, ""))
	}
	require(strings.Contains(string(read("/proc/cmdline")), "norain.guest=systemd"), "guest marker missing")
	if len(os.Args) == 2 && os.Args[1] == "dns-fixture" {
		serveFixture()
		return
	}
	ifaces, e := net.Interfaces()
	must(e)
	require(len(ifaces) == 1 && ifaces[0].Name == "lo", "the guest must be offline")
	if len(os.Args) == 3 && os.Args[1] == "gate" {
		gate(os.Args[2])
	}
	if len(os.Args) == 2 && os.Args[1] == "sentinel" {
		time.Sleep(10 * time.Minute)
		return
	}
	defer func() {
		if err := recover(); err != nil {
			fmt.Printf("SYSTEMD_TEST_FAIL %v\n", err)
		} else {
			fmt.Println("SYSTEMD_TEST_OK")
		}
		time.Sleep(200 * time.Millisecond)
		must(unix.Reboot(unix.LINUX_REBOOT_CMD_POWER_OFF))
	}()
	if os.Getpid() == 1 {
		boot()
		return
	}
	require(len(os.Args) == 2 && os.Args[1] == "test", "unexpected guest execution")
	test()
}
