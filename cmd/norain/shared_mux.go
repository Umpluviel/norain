package main

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"strconv"
	"strings"
	"time"

	"golang.zx2c4.com/wireguard/tun"
	"norain.local/norain/internal/identity"
	"norain.local/norain/internal/multitun"
	"norain.local/norain/internal/network/tunnel"
)

// OS sockets survive an in-process roster reload. Do not retarget them
// when a vacated mesh IP is assigned to a different enrollment.
type peerBinding struct {
	id     string
	joined uint64
}

type sharedPeers struct {
	last  identity.Roster
	bound map[netip.Addr]peerBinding
}

func (p *sharedPeers) accept(r identity.Roster) error {
	if p.bound == nil {
		p.bound = make(map[netip.Addr]peerBinding)
	} else if !bytes.Equal(p.last.Signature, r.Signature) {
		if err := r.VerifySuccessor(p.last); err != nil {
			return err
		}
	}
	for _, m := range r.Members {
		if prior, ok := p.bound[m.IP]; ok && prior != (peerBinding{m.ID(), m.Joined}) {
			return fmt.Errorf("虚拟地址 %s 的成员身份已变化，请核对后重新启用共享", m.IP)
		}
	}
	for _, m := range r.Members {
		p.bound[m.IP] = peerBinding{m.ID(), m.Joined}
	}
	p.last = r
	return nil
}

type sharedMapping struct {
	name, deviceID  string
	dir             profile
	original, local netip.Addr
}

func (d profile) sharedPlan(specs []string) ([]sharedMapping, error) {
	if len(specs) < 1 || len(specs) > 16 {
		return nil, errors.New("请用 -map 网络名称=编号 选择 1 到 16 个网络")
	}
	seen := make(map[string]bool)
	var plan []sharedMapping
	var ips []netip.Addr
	for _, spec := range specs {
		name, value, ok := strings.Cut(spec, "=")
		slot, id, pinned := strings.Cut(value, "@")
		id, expectedIP, pinIP := strings.Cut(id, "@")
		n, err := strconv.Atoi(slot)
		if !ok || name == "" || err != nil || n < 1 || n > 254 || strconv.Itoa(n) != slot || seen[name] {
			return nil, fmt.Errorf("网络名称不能重复，编号为 1 到 254 的整数，请核对 -map %q", spec)
		}
		seen[name] = true
		dir, err := d.selectNetwork(name)
		if err != nil {
			return nil, err
		}
		row := dir.describeNetwork(name)
		if row.Error != "" {
			return nil, fmt.Errorf("%s: %s", name, row.Error)
		}
		if row.State != "owner" && row.State != "member" {
			return nil, fmt.Errorf("请先在 %s 创建或加入网络", name)
		}
		if pinned && id != row.DeviceID {
			return nil, fmt.Errorf("%s 的设备指纹不符，请刷新后再选择", name)
		}
		if pinIP && row.IP != expectedIP {
			return nil, fmt.Errorf("%s 的本机虚拟地址已变化，请刷新后再选择", name)
		}
		ip, err := netip.ParseAddr(row.IP)
		if err != nil || !ip.Is4() {
			return nil, fmt.Errorf("%s 的虚拟 IP 无效", name)
		}
		local := netip.AddrFrom4([4]byte{198, 19, byte(n), ip.As4()[3]})
		ips = append(ips, local)
		plan = append(plan, sharedMapping{name, row.DeviceID, dir, ip, local})
	}
	if err := tunnel.ValidateSharedIPs(ips); err != nil {
		return nil, err
	}
	_, err := d.plannedSlots(plan)
	return plan, err
}

func (m sharedMapping) port(ctx context.Context) (multitun.Port, error) {
	ep, err := m.dir.readEndpoint()
	if err != nil {
		return multitun.Port{}, fmt.Errorf("请先以用户态启动 %s", m.name)
	}
	var peers sharedPeers
	connect := func(ctx context.Context) (net.Conn, error) {
		roster, err := m.dir.read()
		if err != nil {
			return nil, err
		}
		if err = peers.accept(roster); err != nil {
			return nil, err
		}
		c, err := m.dir.connectSharedPort(ctx, m.deviceID, m.original, roster.Signature)
		if err != nil {
			return nil, err
		}
		if actual, e := m.dir.readEndpoint(); e != nil || actual != ep {
			c.Close()
			return nil, errors.New("节点进程已替换，请重新选择")
		}
		return c, nil
	}
	c, err := connect(ctx)
	if err != nil {
		return multitun.Port{}, fmt.Errorf("%s: %w", m.name, err)
	}
	return multitun.Port{Local: m.local, Conn: c, Reopen: func(ctx context.Context) (net.Conn, error) {
		// A signed roster refresh rebuilds the WireGuard tunnel in-place.
		// Never follow a newly started process or a reused alias/IP.
		var last error
		for tries := 0; tries < 20; tries++ {
			select {
			case <-ctx.Done():
				return nil, ctx.Err()
			case <-time.After(250 * time.Millisecond):
			}
			if next, e := m.dir.readEndpoint(); e != nil || next != ep {
				break
			}
			if c, e := connect(ctx); e == nil {
				return c, nil
			} else {
				last = e
			}
		}
		if last != nil {
			fmt.Printf("%s 重连失败，%v\n", m.name, last)
		}
		fmt.Printf("%s 已断开。重新启动或地址变更后请重新配置共享网卡。\n", m.name)
		return nil, net.ErrClosed
	}}, nil
}

func (d profile) runShared(ctx context.Context, plan []sharedMapping, open func([]netip.Addr) (tun.Device, error), token string) error {
	var ports []multitun.Port
	var ips []netip.Addr
	defer func() {
		for _, p := range ports {
			p.Conn.Close()
		}
	}()
	for _, m := range plan {
		p, err := m.port(ctx)
		if err != nil {
			return err
		}
		if token != "" {
			p.Changed = func(up bool) { notifySharedLink(token, m.local.As4()[2], up) }
		}
		ports = append(ports, p)
		ips = append(ips, m.local)
	}
	if ctx.Err() != nil {
		return nil
	}
	nic, err := open(ips)
	if err != nil {
		return err
	}
	if err := d.saveSharedSlots(plan); err != nil {
		return errors.Join(fmt.Errorf("保存共享网卡编号失败: %w", err), nic.Close())
	}
	fmt.Println("已启用共享网卡", tunnel.SharedAdapterName, "并保存网段编号，按 Ctrl+C 释放网卡，原节点继续运行。")
	active := ports
	ports = nil // Run takes ownership, including the adapter.
	return multitun.Run(ctx, nic, active)
}
