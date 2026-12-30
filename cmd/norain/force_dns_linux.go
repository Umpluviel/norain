package main

import (
	"context"
	"errors"
	"fmt"
	"net"
	"os/exec"
	"strconv"
	"time"
)

const forceWarning = "停止本机全部 Norain 节点，清除 systemd-resolved 运行时各接口的手动 DNS 和域路由并刷新缓存。保留持久网络配置、IP 和网关。"
const forceResult = "已执行强制恢复，未修改静态 IP 和网关。"

// Linux does not own Windows NRPT journals, even in a copied profile.
func (d profile) stageForcedDNS() (func() error, error) { return nil, nil }

func resetHostDNS() error {
	path, err := exec.LookPath("resolvectl")
	if err != nil {
		fmt.Println("未找到 resolvectl，跳过 systemd-resolved 运行时清理")
		return nil
	}
	devs, err := net.Interfaces()
	if err != nil {
		return err
	}
	ctx, cancel := context.WithTimeout(context.Background(), 45*time.Second)
	defer cancel()
	run := func(args ...string) error {
		out, e := exec.CommandContext(ctx, path, args...).CombinedOutput()
		if e != nil {
			return fmt.Errorf("resolvectl %v: %w %s", args, e, out)
		}
		return nil
	}
	var result error
	for _, dev := range devs {
		if dev.Flags&net.FlagLoopback != 0 {
			continue
		}
		idx := strconv.Itoa(dev.Index)
		result = errors.Join(result, run("dns", idx, ""), run("domain", idx, ""))
	}
	return errors.Join(result, run("flush-caches"))
}
