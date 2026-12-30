package tunnel

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"os/exec"
	"runtime"
	"strconv"
	"strings"
	"time"

	"golang.zx2c4.com/wireguard/tun"

	"norain.local/norain/internal/command"
	"norain.local/norain/internal/identity"
)

const SharedAdapterName = "norain-multi"

// ValidateSharedIPs requires a unique host-side /24 per network. The last
// octet is the device's signed host number in the original mesh.
func ValidateSharedIPs(ips []netip.Addr) error {
	if len(ips) < 1 || len(ips) > 16 {
		return errors.New("共享网卡可接入 1 到 16 个网络")
	}
	var seen [256]bool
	for _, ip := range ips {
		if !ip.Is4() {
			return fmt.Errorf("共享网卡需要 IPv4 地址，收到 %s", ip)
		}
		b := ip.As4()
		if !identity.SharedSubnet.Contains(ip) || b[2] == 0 || b[2] == 255 || b[3] == 0 || b[3] == 255 {
			return fmt.Errorf("共享网卡地址 %s 不符合 198.19.N.x 格式，N 和 x 范围均为 1 到 254", ip)
		}
		if seen[b[2]] {
			return fmt.Errorf("共享网卡的网络编号 %d 重复", b[2])
		}
		seen[b[2]] = true
	}
	return nil
}

// OpenSharedAdapter creates a transient adapter with only connected /24s.
// The caller must hold resourceguard.AcquireShared for its whole lifetime.
func OpenSharedAdapter(ips []netip.Addr) (tun.Device, error) {
	if err := ValidateSharedIPs(ips); err != nil {
		return nil, err
	}
	if err := checkDriver(); err != nil {
		return nil, err
	}
	interfaces, err := net.Interfaces()
	if err != nil {
		return nil, err
	}
	for _, dev := range interfaces {
		if strings.EqualFold(dev.Name, SharedAdapterName) {
			return nil, fmt.Errorf("已有同名网卡 %q，无法创建共享网卡", dev.Name)
		}
		addrs, err := dev.Addrs()
		if err != nil {
			return nil, err
		}
		for _, addr := range addrs {
			prefix, err := netip.ParsePrefix(addr.String())
			if err != nil || !prefix.Addr().Is4() {
				continue
			}
			for _, ip := range ips {
				if prefix.Overlaps(netip.PrefixFrom(ip, 24)) {
					return nil, fmt.Errorf("共享网卡地址 %s 与已有网卡 %s 的地址 %s 冲突", ip, dev.Name, prefix)
				}
			}
		}
	}
	nic, id, err := createSharedDevice()
	if err != nil {
		return nil, err
	}
	return prepareShared(nic, runtime.GOOS, id, ips, runSharedCommand, waitSharedAddresses)
}

func prepareShared(nic tun.Device, system, id string, ips []netip.Addr, run func(...string) error, wait func([]netip.Addr) error) (tun.Device, error) {
	release := func(err error) (tun.Device, error) { return nil, errors.Join(err, nic.Close()) }
	if name, err := nic.Name(); err != nil || name != SharedAdapterName {
		return release(fmt.Errorf("无法确认新建的共享网卡 %q，实际名称 %q，错误 %v", SharedAdapterName, name, err))
	}
	mtu := strconv.Itoa(MTU)
	var cmds [][]string
	switch system {
	case "windows":
		// Add each address to the verified Wintun index. A second "set
		// address" can replace the first network's primary address.
		for _, ip := range ips {
			cmds = append(cmds, []string{"netsh.exe", "interface", "ipv4", "add", "address", "name=" + id, "address=" + ip.String(), "mask=255.255.255.0", "store=active"})
		}
		cmds = append(cmds, []string{"netsh.exe", "interface", "ipv4", "set", "subinterface", id, "mtu=" + mtu, "store=active"})
	case "linux":
		for _, ip := range ips {
			cmds = append(cmds, []string{"ip", "addr", "add", ip.String() + "/24", "dev", id})
		}
		cmds = append(cmds, []string{"ip", "link", "set", "dev", id, "mtu", mtu, "up"})
	default:
		return release(errors.New("共享网卡仅支持 Windows 和 Linux"))
	}
	for _, args := range cmds {
		if err := run(args...); err != nil {
			return release(err)
		}
	}
	if err := wait(ips); err != nil {
		return release(err)
	}
	return nic, nil
}

func runSharedCommand(args ...string) error {
	path, err := sharedCommandPath(args[0])
	if err != nil {
		return err
	}
	ctx, cancel := context.WithTimeout(context.Background(), 8*time.Second)
	defer cancel()
	out, err := command.Quiet(exec.CommandContext(ctx, path, args[1:]...)).CombinedOutput()
	if err != nil {
		return fmt.Errorf("无法配置共享网卡 %s: %w %s", SharedAdapterName, err, strings.TrimSpace(string(out)))
	}
	return nil
}

func waitSharedAddresses(ips []netip.Addr) error {
	// Windows reports command success before duplicate-address detection.
	// Use one overall deadline even when multiple addresses are pending.
	deadline := time.Now().Add(8 * time.Second)
	for _, ip := range ips {
		for {
			listener, err := net.ListenTCP("tcp4", &net.TCPAddr{IP: ip.AsSlice()})
			if err == nil {
				listener.Close()
				break
			}
			if time.Now().After(deadline) {
				return fmt.Errorf("共享网卡的地址 %s 尚未就绪: %w", ip, err)
			}
			time.Sleep(100 * time.Millisecond)
		}
	}
	return nil
}
