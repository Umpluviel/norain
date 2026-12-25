//go:build linux && norain_tun_guest

package main

import (
	"bufio"
	"context"
	"fmt"
	"golang.org/x/sys/unix"
	"io"
	"net"
	"net/netip"
	"norain.local/norain/internal/netplane"
	"os"
	"os/exec"
	"slices"
	"syscall"
	"time"
)

// Independent destination behind either the gateway or the split client's ordinary link.
var targetIPs = []string{"198.51.100.7", "2001:db8:42::7"}
var directIPs = []string{"192.0.2.5", "2001:db8:88::5"}

func exact(ips []string) []netip.Prefix {
	var out []netip.Prefix
	for _, ip := range ips {
		a := netip.MustParseAddr(ip)
		out = append(out, netip.PrefixFrom(a, a.BitLen()))
	}
	return out
}

func targetProcess(ctx context.Context, mode string) (*os.File, func()) {
	if mode == "lan" {
		return nil, func() {}
	}
	pair, err := unix.Socketpair(unix.AF_UNIX, unix.SOCK_DGRAM|unix.SOCK_CLOEXEC, 0)
	must(err)
	file := os.NewFile(uintptr(pair[0]), "uplink")
	c := exec.CommandContext(ctx, "/init", "target", mode)
	c.SysProcAttr = &syscall.SysProcAttr{Cloneflags: unix.CLONE_NEWNET}
	c.ExtraFiles = []*os.File{file}
	c.Stderr = os.Stderr
	input, err := c.StdinPipe()
	must(err)
	r, err := c.StdoutPipe()
	must(err)
	must(c.Start())
	must(file.Close())
	reader := bufio.NewReader(r)
	line, err := reader.ReadString('\n')
	must(err)
	check(line == "ready\n", "target startup")
	return os.NewFile(uintptr(pair[1]), "uplink"), func() {
		must(input.Close())
		for range 2 {
			line, err := reader.ReadString('\n')
			must(err)
			fmt.Print(line)
		}
		must(c.Wait())
	}
}

func path(mode string) []string {
	if mode == "global" {
		return addrs[:2]
	}
	return directIPs
}
func target(ctx context.Context, mode string) {
	stop := sideLink(ctx, mode, true, 3)
	var listeners []net.PacketConn
	for _, ip := range targetIPs {
		l, err := net.ListenPacket("udp", net.JoinHostPort(ip, "9001"))
		must(err)
		listeners = append(listeners, l)
	}
	fmt.Println("ready")
	for i, l := range listeners {
		must(l.SetDeadline(time.Now().Add(20 * time.Second)))
		var b [256]byte
		n, a, err := l.ReadFrom(b[:])
		must(err)
		source := a.(*net.UDPAddr).IP.String()
		check(source == path(mode)[i] && string(b[:n]) == "probe-"+mode, "wrong target or route")
		m, err := l.WriteTo(b[:n], a)
		must(err)
		check(m == n, "short target reply")
		fmt.Printf("CHECK route=%s target=%s received_from=%s rx=%d tx=%d\n", mode, targetIPs[i], source, n, m)
		must(l.Close())
	}
	_, err := io.Copy(io.Discard, os.Stdin)
	must(err)
	stop()
}
func sideLink(ctx context.Context, mode string, receiver bool, fd uintptr) func() {
	here, there := directIPs, targetIPs
	if receiver {
		here, there = targetIPs, path(mode)
	}
	cfg := netplane.TUNConfig{Name: "external0", Mode: "split", MTU: 1500, Addresses: exact(here), Routes: exact(there)}
	dev, err := netplane.OpenLinuxTUN(ctx, cfg)
	must(err)
	f := os.NewFile(fd, "uplink")
	wire, err := net.FileConn(f)
	must(err)
	must(f.Close())
	child, cancel := context.WithCancel(ctx)
	done := make(chan error, 1)
	local := exact(here)
	if mode == "global" && !receiver {
		for _, p := range []string{"/proc/sys/net/ipv4/ip_forward", "/proc/sys/net/ipv6/conf/all/forwarding"} {
			must(os.WriteFile(p, []byte("1\n"), 0600))
		}
		local = hosts(0)
	}
	go func() {
		done <- netplane.RunTunnel(child, dev, wire, netplane.TunnelConfig{MTU: 1500, Local: local, Remote: exact(there)})
	}()
	return func() { cancel(); <-done; _, e := net.InterfaceByName(cfg.Name); check(e != nil, "side link still up") }
}
func pathProbe(mode string) {
	for i, ip := range targetIPs {
		checkRoute(ip, path(mode)[i])
		c, err := net.DialTimeout("udp", net.JoinHostPort(ip, "9001"), time.Second)
		must(err)
		must(c.SetDeadline(time.Now().Add(4 * time.Second)))
		b := []byte("probe-" + mode)
		_, err = c.Write(b)
		must(err)
		var out [256]byte
		n, err := c.Read(out[:])
		must(err)
		check(slices.Equal(out[:n], b), "route echo mismatch")
		must(c.Close())
	}
}
func leaseCheck() func() {
	p, err := netplane.NewAddressPool(netip.MustParsePrefix("10.77.42.0/24"), netip.MustParsePrefix("fd42:77::/64"))
	must(err)
	var assigned [][]netip.Prefix
	for i, id := range []string{"C1", "S1"} {
		a, e := p.Acquire(id)
		must(e)
		b, e := p.Acquire(id)
		must(e)
		check(slices.Equal(a, b) && slices.Equal(a, config(i*2).Addresses), "lease mismatch")
		assigned = append(assigned, a)
	}
	return func() {
		check(p.Release("C1") && !p.Release("C1"), "release mismatch")
		a, err := p.Acquire("C2")
		must(err)
		check(slices.Equal(a, assigned[0]) && p.Release("C2") && p.Release("S1"), "address reuse failed")
		fmt.Println("CHECK dual_stack_pool=matched stable=true released=true reused=true")
	}
}
