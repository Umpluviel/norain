package main

import (
	"context"
	"encoding/hex"
	"errors"
	"flag"
	"fmt"
	"net/netip"
	"strings"

	"norain.local/norain/internal/network/tunnel"
	"norain.local/norain/internal/resourceguard"
)

func (d profile) sharedCommand(ctx context.Context, args []string) (ret error) {
	f := flag.NewFlagSet("networks tun", flag.ContinueOnError)
	var specs []string
	f.Func("map", "网络名称=编号，可多次指定", func(s string) error { specs = append(specs, s); return nil })
	apply := f.Bool("apply", false, "连接已启动的用户态节点并创建共享网卡")
	until := f.String("until", "", "Windows 桌面会话标识")
	parent := f.Int("parent", 0, "启动本次共享的桌面进程")
	if err := f.Parse(args); err != nil {
		return err
	}
	if f.NArg() != 0 {
		return errors.New(networkCatalogUsage)
	}
	if *until != "" || *parent != 0 {
		if _, err := hex.DecodeString(*until); err != nil || len(*until) != 32 || strings.ToLower(*until) != *until || *parent <= 0 || int(uint32(*parent)) != *parent || !*apply {
			return errors.New("无效的共享网卡桌面会话")
		}
		defer func() {
			if ret != nil {
				sharedFailure(ret)
			}
		}()
		session, closeSession, err := watchSharedDesktop(ctx, *until, uint32(*parent))
		if err != nil {
			return err
		}
		defer closeSession()
		ctx = session
	}
	plan, err := d.sharedPlan(specs)
	if err != nil {
		return err
	}
	var ips []netip.Addr
	for _, m := range plan {
		n := m.local.As4()[2]
		ips = append(ips, m.local)
		fmt.Printf("%-16s %s → %s    成员 198.19.%d.x\n", m.name, m.original, m.local, n)
	}
	fmt.Println("仅映射成员地址，同网成员可连接本机服务。请检查防火墙。系统代理和 DNS 保持不变。")
	if !*apply {
		fmt.Println("仅预览。启动以上用户态节点后，加 -apply 启用共享网卡。")
		return nil
	}
	// Reject conflicts before diverting any packet from a userspace node.
	lease, err := resourceguard.AcquireShared(ips)
	if err != nil {
		return err
	}
	defer func() { ret = errors.Join(ret, lease.Close()) }()
	return d.runShared(ctx, plan, tunnel.OpenSharedAdapter, *until)
}
