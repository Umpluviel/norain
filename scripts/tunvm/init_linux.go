//go:build linux && norain_tun_guest

// This binary is an initramfs init or its private child, never a host command.
package main

import (
	"bufio"
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"os"
	"os/exec"
	"strings"
	"syscall"
	"time"

	"golang.org/x/sys/unix"
	"norain.local/norain/internal/netplane"
)

func must(err error) {
	if err != nil {
		panic(err)
	}
}
func check(ok bool, what string) {
	if !ok {
		panic(what)
	}
}
func main() {
	if os.Getpid() == 1 {
		must(unix.Mount("proc", "/proc", "proc", 0, ""))
	} else if os.Getppid() != 1 || len(os.Args) != 3 {
		panic("guest only")
	}
	cmd, err := os.ReadFile("/proc/cmdline")
	must(err)
	check(strings.Contains(string(cmd), "norain.guest=tun"), "guest only")
	if os.Getpid() != 1 {
		node(os.Args[1], os.Args[2])
		return
	}
	defer func() {
		if e := recover(); e != nil {
			fmt.Println("TUN_VM_FAIL", e)
		}
		unix.Reboot(unix.LINUX_REBOOT_CMD_POWER_OFF)
	}()
	module, err := os.ReadFile("/tun.ko")
	must(err)
	must(unix.InitModule(module, ""))
	fmt.Println("CHECK module=loaded nic=none")

	ctx, cancel := context.WithTimeout(context.Background(), 110*time.Second)
	defer cancel()
	release := leaseCheck()
	for _, mode := range []string{"lan", "split", "global"} {
		trial(ctx, mode)
	}
	release()
	crash(ctx)
	cliProbe(ctx)
	for _, name := range []string{"/inet_diag.ko", "/tcp_diag.ko"} {
		m, e := os.ReadFile(name)
		must(e)
		must(unix.InitModule(m, ""))
	}
	run := exec.CommandContext(ctx, "/app.test", "-test.run=^(TestProcessGuard|TestApplicationDNSRouting|TestLinuxTUNPreview)$", "-test.count=1", "-test.v")
	b, e := run.CombinedOutput()
	fmt.Print(string(b))
	must(e)
	check(bytes.Contains(b, []byte("--- PASS: TestProcessGuard (")) && !bytes.Contains(b, []byte("--- SKIP:")), "process guard not verified")
	check(bytes.Contains(b, []byte("--- PASS: TestLinuxTUNPreview (")), "CLI preview missing")
	check(bytes.Contains(b, []byte("--- PASS: TestApplicationDNSRouting (")), "application DNS routing missing")
	fmt.Println("CHECK TestApplicationDNSRouting=passed")
	fmt.Println("CHECK TestProcessGuard=passed")
	fmt.Println("CHECK TestLinuxTUNPreview=passed")
	fmt.Println("TUN_VM_PASS")
}

func crash(ctx context.Context) {
	// Keep the same isolated namespace alive across the forced child exit.
	c := exec.CommandContext(ctx, "/init", "crash", "global")
	c.Stderr = os.Stderr
	r, err := c.StdoutPipe()
	must(err)
	must(c.Start())
	line, err := bufio.NewReader(r).ReadString('\n')
	must(err)
	check(line == "ready\n", "crash readiness")
	_, err = net.InterfaceByName("nrtest0")
	must(err)
	must(c.Process.Kill())
	check(c.Wait() != nil, "unexpected normal stop")
	_, err = net.InterfaceByName("nrtest0")
	check(err != nil, "interface survived crash")
	checkRoute("203.0.113.9", "")
	checkRoute("2001:db8::9", "")
	fmt.Println("CHECK sigkill=removed same_namespace=true routes_restored=true")
}

func trial(ctx context.Context, mode string) {
	pair, finish := bootstrap(ctx, mode)
	extra, closeTarget := targetProcess(ctx, mode)
	var peers [2]*exec.Cmd
	var readers [2]*bufio.Reader
	var inputs [2]io.WriteCloser
	for i, role := range []string{"server", "client"} {
		c := exec.CommandContext(ctx, "/init", role, mode)
		peers[i] = c
		c.SysProcAttr = &syscall.SysProcAttr{Cloneflags: unix.CLONE_NEWNET}
		f := os.NewFile(uintptr(pair[i]), "wire")
		c.ExtraFiles = []*os.File{f}
		if mode == "global" && role == "server" || mode == "split" && role == "client" {
			c.ExtraFiles = append(c.ExtraFiles, extra)
		}
		c.Stderr = os.Stderr
		var err error
		inputs[i], err = c.StdinPipe()
		must(err)
		r, err := c.StdoutPipe()
		must(err)
		readers[i] = bufio.NewReader(r)
		must(c.Start())
		if len(c.ExtraFiles) > 1 {
			must(extra.Close())
		}
		must(f.Close())
		line, err := readers[i].ReadString('\n')
		must(err)
		check(line == "ready\n", "peer readiness")
	}
	for _, i := range []int{1, 0} {
		_, err := inputs[i].Write([]byte("probe\n"))
		must(err)
		for {
			line, err := readers[i].ReadString('\n')
			must(err)
			if line == "done\n" {
				break
			}
			check(strings.HasPrefix(line, "CHECK "), "unexpected child message")
			fmt.Print(line)
		}
	}
	for i, c := range peers {
		must(inputs[i].Close())
		must(c.Wait())
	}
	closeTarget()
	finish()
	fmt.Printf("CHECK route_mode=%s two_namespaces=true both_initiators=true clean_close=true\n", mode)
}

var addrs = []string{"10.77.42.1", "fd42:77::1", "10.77.42.2", "fd42:77::2"}

func config(off int) netplane.TUNConfig {
	return netplane.TUNConfig{Name: "nrtest0", Mode: "lan", MTU: 1400, Addresses: []netip.Prefix{
		netip.MustParsePrefix(addrs[off] + "/24"), netip.MustParsePrefix(addrs[off+1] + "/64")}}
}
func hosts(off int) []netip.Prefix {
	return []netip.Prefix{netip.MustParsePrefix(addrs[off] + "/32"), netip.MustParsePrefix(addrs[off+1] + "/128")}
}
func loopback() {
	sock, err := unix.Socket(unix.AF_INET, unix.SOCK_DGRAM|unix.SOCK_CLOEXEC, 0)
	must(err)
	req, err := unix.NewIfreq("lo")
	must(err)
	req.SetUint16(unix.IFF_UP)
	must(unix.IoctlIfreq(sock, unix.SIOCSIFFLAGS, req))
	unix.Close(sock)
}
func checkRoute(dst, source string) {
	c, err := net.Dial("udp", net.JoinHostPort(dst, "4040"))
	if source == "" {
		if c != nil {
			c.Close()
		}
		check(errors.Is(err, unix.ENETUNREACH), "unexpected route "+dst+fmt.Sprint(err))
		return
	}
	must(err)
	defer c.Close()
	check(c.LocalAddr().(*net.UDPAddr).IP.String() == source, "route source "+dst+" "+c.LocalAddr().String())
}

func node(role, mode string) {
	loopback()
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	if role == "target" {
		target(ctx, mode)
		return
	}
	off := 0
	if role == "server" {
		off = 2
	}
	cfg := config(off)
	cfg.Mode = mode
	if mode != "lan" {
		cfg.Addresses = hosts(off)
	}
	if mode == "split" {
		cfg.Routes = hosts(2 - off)
		cfg.MTU = 1280
	}
	if mode == "global" {
		cfg.MTU = 1500
	}
	var prior *netplane.LinuxTUN
	if mode == "lan" {
		base := netplane.TUNConfig{Name: "baseline", MTU: 1400, Mode: "global", Addresses: []netip.Prefix{netip.MustParsePrefix("192.0.2.1/32"), netip.MustParsePrefix("2001:db8:77::1/128")}}
		var e error
		prior, e = netplane.OpenLinuxTUN(ctx, base)
		must(e)
		checkRoute("203.0.113.9", "192.0.2.1")
		checkRoute("2001:db8::9", "2001:db8:77::1")
	}
	dev, err := netplane.OpenLinuxTUN(ctx, cfg)
	must(err)
	link, err := net.InterfaceByName(cfg.Name)
	must(err)
	check(link.MTU == cfg.MTU, "MTU mismatch")
	if role == "crash" {
		fmt.Println("ready")
		for {
			time.Sleep(time.Minute)
		}
	}
	if other, e := netplane.OpenLinuxTUN(ctx, cfg); e == nil {
		other.Close()
		panic("duplicate allowed")
	}
	check(dev.WritePacket(ctx, make([]byte, cfg.MTU+1)) != nil, "oversize not rejected")
	switch mode {
	case "lan":
		checkRoute("203.0.113.9", "192.0.2.1")
		checkRoute("2001:db8::9", "2001:db8:77::1")
	case "split":
		checkRoute("203.0.113.9", "")
		checkRoute("2001:db8::9", "")
	case "global":
		checkRoute("203.0.113.9", addrs[off])
		checkRoute("2001:db8::9", addrs[off+1])
	}
	local, remote := hosts(off), hosts(2-off)
	if mode == "global" {
		if role == "client" {
			remote = append(remote, exact(targetIPs)...)
		} else {
			local = append(local, exact(targetIPs)...)
		}
	}
	if mode == "global" && role == "server" || mode == "split" && role == "client" {
		stop := sideLink(ctx, mode, false, 4)
		defer stop()
	}
	f := os.NewFile(3, "wire")
	wire, err := net.FileConn(f)
	must(err)
	must(f.Close())
	done := make(chan error, 1)
	go func() {
		done <- netplane.RunTunnel(ctx, dev, wire, netplane.TunnelConfig{MTU: cfg.MTU, Local: local, Remote: remote})
	}()
	if role == "server" && mode == "lan" {
		stopDNS := testResolver()
		defer stopDNS()
	}
	for _, ip := range addrs[off : off+2] {
		addr := net.JoinHostPort(ip, "4096")
		l, err := net.Listen("tcp", addr)
		must(err)
		defer l.Close()
		go func() { c, err := l.Accept(); must(err); defer c.Close(); _, err = io.Copy(c, c); must(err) }()
		u, err := net.ListenPacket("udp", addr)
		must(err)
		defer u.Close()
		go func() {
			b := make([]byte, 2048)
			n, peer, err := u.ReadFrom(b)
			must(err)
			_, err = u.WriteTo(b[:n], peer)
			must(err)
		}()
	}
	fmt.Println("ready")
	reader := bufio.NewReader(os.Stdin)
	line, err := reader.ReadString('\n')
	must(err)
	check(line == "probe\n", "expected probe")
	for i, ip := range addrs[2-off : 4-off] {
		checkRoute(ip, addrs[off+i])
		echo(ip, "tcp", 8192, cfg.MTU)
		echo(ip, "udp", cfg.MTU-28-20*i, cfg.MTU)
		ping(ip, addrs[off+i], i == 1)
	}
	if role == "client" && mode == "lan" {
		dnsProbe(ctx, cfg)
	}
	if role == "client" && mode != "lan" {
		pathProbe(mode)
	}
	fmt.Printf("CHECK initiator=%s mode=%s mtu=%d oversize=rejected outside_route=checked\n", role, mode, cfg.MTU)
	fmt.Println("done")
	_, err = io.Copy(io.Discard, reader)
	must(err)
	cancel()
	check(errors.Is(<-done, context.Canceled), "tunnel did not cancel")
	_, err = net.InterfaceByName(cfg.Name)
	check(err != nil, "TUN retained after close")
	if prior != nil {
		checkRoute("203.0.113.9", "192.0.2.1")
		checkRoute("2001:db8::9", "2001:db8:77::1")
		must(prior.Close())
	}
	checkRoute("203.0.113.9", "")
	checkRoute("2001:db8::9", "")
}

func echo(ip, network string, n, mtu int) {
	c, err := net.DialTimeout(network, net.JoinHostPort(ip, "4096"), 4*time.Second)
	must(err)
	defer c.Close()
	must(c.SetDeadline(time.Now().Add(5 * time.Second)))
	b := make([]byte, n)
	for i := range b {
		b[i] = byte(i)
	}
	count, err := c.Write(b)
	must(err)
	check(count == n, "short write")
	out := make([]byte, n)
	_, err = io.ReadFull(c, out)
	must(err)
	check(bytes.Equal(out, b), "payload mismatch")
	fmt.Printf("CHECK peer=%s protocol=%s bytes=%d echo=matched mtu=%d\n", ip, network, n, mtu)
}
func ping(ip, local string, v6 bool) {
	proto, request, reply := "ip4:icmp", byte(8), byte(0)
	if v6 {
		proto, request, reply = "ip6:ipv6-icmp", 128, 129
	}
	c, err := net.DialIP(proto, &net.IPAddr{IP: net.ParseIP(local)}, &net.IPAddr{IP: net.ParseIP(ip)})
	must(err)
	defer c.Close()
	must(c.SetDeadline(time.Now().Add(4 * time.Second)))
	b := []byte{request, 0, 0, 0, 12, 34, 0, 1, 12, 42}
	if !v6 {
		var sum uint32
		for i := 0; i < len(b); i += 2 {
			sum += uint32(binary.BigEndian.Uint16(b[i:]))
		}
		for sum > 65535 {
			sum = sum>>16 + sum&65535
		}
		binary.BigEndian.PutUint16(b[2:], ^uint16(sum))
	}
	_, err = c.Write(b)
	must(err)
	var out [512]byte
	n, peer, err := c.ReadFromIP(out[:])
	must(err)
	check(peer.IP.Equal(net.ParseIP(ip)) && n == len(b) && out[0] == reply && bytes.Equal(out[4:n], b[4:]), "icmp reply")
	fmt.Printf("CHECK peer=%s protocol=icmp echo=matched\n", ip)
}
