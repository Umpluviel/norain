package tunnel

import (
	"bytes"
	"crypto/rand"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"os/exec"
	"runtime"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"golang.org/x/net/icmp"
	"golang.org/x/net/ipv4"
	"golang.zx2c4.com/wireguard/device"
	"golang.zx2c4.com/wireguard/tun"
	"golang.zx2c4.com/wireguard/tun/netstack"

	"norain.local/norain/internal/command"
	"norain.local/norain/internal/identity"
)

const MTU = 1280
const InterfaceName = "norain3"

type Tunnel struct {
	Name string
	Bind Bind
	IP   netip.Addr
	Net  *netstack.Net
	wg   *device.Device
	port *splitDevice
}

func ValidateName(name string) error {
	if name == "" || strings.TrimSpace(name) != name || utf8.RuneCountInString(name) > 32 || (runtime.GOOS == "linux" && len(name) > 15) {
		return errors.New("虚拟网卡名须为 1 到 32 个字符，Linux 最多 15 字节")
	}
	for i, c := range name {
		if unicode.IsLetter(c) || unicode.IsDigit(c) || c == '_' || i > 0 && (c == '-' || c == ' ' && runtime.GOOS == "windows") {
			continue
		}
		return errors.New("网卡名可用文字、数字、下划线和非开头的短横线，Windows 还支持内部空格")
	}
	return nil
}

func New(k identity.Keys, r identity.Roster, system bool, name string) (*Tunnel, error) {
	me, ok := r.Find(k.Device.ID())
	if !ok || !bytes.Equal(me.WireKey, k.Device.WireKey) {
		return nil, errors.New("device is not authorized")
	}
	t := &Tunnel{IP: me.IP}
	var nic tun.Device
	var err error
	if system {
		if name == "" {
			name = InterfaceName
		}
		t.Name = name
		nic, err = systemTUN(me.IP, name)
	} else {
		nic, t.Net, err = netstack.CreateNetTUN([]netip.Addr{me.IP}, nil, MTU)
	}
	if err != nil {
		return nil, err
	}
	t.port = &splitDevice{Device: nic}
	t.wg = device.NewDevice(t.port, &t.Bind, device.NewLogger(device.LogLevelSilent, ""))
	var cfg strings.Builder
	fmt.Fprintf(&cfg, "private_key=%x\n", k.WirePrivate)
	for _, m := range r.Members {
		if m.IP != me.IP {
			fmt.Fprintf(&cfg, "public_key=%x\nendpoint=%s\nallowed_ip=%s/32\n", m.WireKey, m.IP, m.IP)
		}
	}
	if err = t.wg.IpcSet(cfg.String()); err == nil {
		err = t.wg.Up()
	}
	if err != nil {
		t.Close()
		return nil, err
	}
	return t, nil
}

func (t *Tunnel) Close() { t.wg.Close() }

func (t *Tunnel) Ping(ip netip.Addr, timeout time.Duration) error {
	if t.Net == nil {
		return errors.New("use operating system ping in TUN mode")
	}
	p, e := t.Net.DialPingAddr(t.IP, ip)
	if e != nil {
		return e
	}
	defer p.Close()
	nonce := make([]byte, 24)
	rand.Read(nonce)
	msg := icmp.Message{Type: ipv4.ICMPTypeEcho, Body: &icmp.Echo{Seq: 1, Data: nonce}}
	b, e := msg.Marshal(nil)
	if e != nil {
		return e
	}
	p.SetReadDeadline(time.Now().Add(timeout))
	if _, e = p.Write(b); e != nil {
		return e
	}
	buf := make([]byte, 1500)
	n, from, e := p.ReadFrom(buf)
	if e != nil {
		return e
	}
	reply, e := icmp.ParseMessage(1, buf[:n])
	if e != nil {
		return e
	}
	echo, ok := reply.Body.(*icmp.Echo)
	if !ok || reply.Type != ipv4.ICMPTypeEchoReply || !bytes.Equal(nonce, echo.Data) || from.String() != ip.String() {
		return fmt.Errorf("invalid ping reply from %s", from)
	}
	return nil
}

func systemTUN(ip netip.Addr, name string) (tun.Device, error) {
	if err := ValidateName(name); err != nil {
		return nil, err
	}
	if err := checkDriver(); err != nil {
		return nil, err
	}
	interfaces, e := net.Interfaces()
	if e != nil {
		return nil, e
	}
	for _, i := range interfaces {
		if strings.EqualFold(i.Name, name) {
			return nil, fmt.Errorf("网卡名 %q 已被占用，请更换名称", name)
		}
		addrs, e := i.Addrs()
		if e != nil {
			return nil, e
		}
		for _, a := range addrs {
			if p, e := netip.ParsePrefix(a.String()); e == nil && p.Overlaps(identity.Subnet) {
				return nil, fmt.Errorf("virtual subnet conflicts with %s", i.Name)
			}
		}
	}
	nic, e := tun.CreateTUN(name, MTU)
	if e != nil {
		return nil, e
	}
	if actual, err := nic.Name(); err != nil || actual != name {
		nic.Close()
		return nil, fmt.Errorf("无法确认虚拟网卡名称 %q，实际名称 %q，错误 %v", name, actual, err)
	}
	var cmds [][]string
	switch runtime.GOOS {
	case "windows":
		cmds = [][]string{{"netsh.exe", "interface", "ipv4", "set", "address", "name=" + name, "source=static", "address=" + ip.String(), "mask=255.255.255.0", "store=active"}, {"netsh.exe", "interface", "ipv4", "set", "subinterface", name, "mtu=1280", "store=active"}}
	case "linux":
		cmds = [][]string{{"ip", "addr", "add", ip.String() + "/24", "dev", name}, {"ip", "link", "set", "dev", name, "mtu", "1280", "up"}}
	default:
		nic.Close()
		return nil, errors.New("system TUN requires Linux or Windows")
	}
	for _, args := range cmds {
		if b, e := command.Quiet(exec.Command(args[0], args[1:]...)).CombinedOutput(); e != nil {
			nic.Close()
			return nil, fmt.Errorf("configure adapter: %w %s", e, b)
		}
	}
	if runtime.GOOS == "windows" {
		// netsh returns before Windows finishes address validation. Wait
		// until a local TCP listener can actually bind the assigned IP.
		deadline := time.Now().Add(8 * time.Second)
		for {
			listener, err := net.ListenTCP("tcp4", &net.TCPAddr{IP: ip.AsSlice()})
			if err == nil {
				listener.Close()
				break
			}
			if time.Now().After(deadline) {
				nic.Close()
				return nil, fmt.Errorf("网卡 %s 的虚拟地址还未就绪: %w", name, err)
			}
			time.Sleep(100 * time.Millisecond)
		}
	}
	return nic, nil
}
