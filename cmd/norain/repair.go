package main

import (
	"errors"
	"flag"
	"fmt"
	"norain.local/norain/internal/app"
	"norain.local/norain/internal/identity"
	"norain.local/norain/internal/instancelock"
	"norain.local/norain/internal/proxy"
	"norain.local/norain/internal/resourceguard"
	"os"
	"strings"
)

func (d profile) recoverNetwork(args []string) error {
	f := flag.NewFlagSet("recover", flag.ContinueOnError)
	force := f.Bool("force", false, "停止本机所有 Norain 节点并恢复全局网络")
	apply := f.Bool("apply", false, "离线恢复本配置的网络改动")
	rule := f.String("rule", "", "另行确认一条无记录的 Norain DNS 规则 ID")
	ui := f.Bool("ui", false, "弹窗显示结果")
	if err := f.Parse(args); err != nil {
		return err
	}
	if f.NArg() != 0 || (!*apply || *force) && *rule != "" {
		return errors.New("用法 recover [-apply [-rule GUID]] | recover -force [-apply]")
	}
	var err error
	if *force {
		if !*apply {
			fmt.Println(forceWarning)
			fmt.Println("仅预览。确认后使用 norain3 recover -force -apply")
			return nil
		}
		err = d.forceRecovery()
	} else {
		err = d.repairOffline(*apply, *rule, *ui)
	}
	if *ui {
		if *force {
			notifyResult(forceResult, err)
		} else {
			notifyResult("网络恢复", err)
		}
	}
	return err
}

func (d profile) repairOffline(apply bool, rule string, ui bool) (result error) {
	if !apply {
		for _, name := range []string{"dns-lease.json", "routes-recovery.json", "manual-proxy-lease.json", "proxy-settings.json"} {
			if _, e := os.Lstat(d.path(name)); e == nil {
				fmt.Println("检测到", name)
			} else if !os.IsNotExist(e) {
				return e
			}
		}
		fmt.Println("只读检查，不修改系统。恢复请先停止本节点，再使用 recover -apply")
		return proxy.OrphanDNS(func(id, s string) bool { fmt.Println("检测到", s); return false })
	}
	info, err := os.Lstat(string(d))
	exists := err == nil
	if exists {
		if !info.IsDir() || info.Mode()&os.ModeSymlink != 0 {
			return errors.New("请指定实际配置目录")
		}
		lock, e := instancelock.Acquire(string(d))
		if e != nil {
			return e
		}
		defer lock.Close()
		return d.locked(func() error { return d.repairLocked(true, true, rule, ui) })
	} else if !os.IsNotExist(err) {
		return err
	}
	return d.repairLocked(false, true, rule, ui)
}

// Only inspect unrecorded rules after all known leases have been processed.
// The caller holds both the core and write locks for each existing profile.
func (d profile) repairLocked(exists, inspectOrphans bool, rule string, ui bool) (result error) {
	name := d.tunnelName()
	lease, err := resourceguard.AcquireSystem(name)
	if err != nil {
		return err
	}
	defer func() { result = errors.Join(result, lease.Close()) }()
	return d.recoverLocked(exists, inspectOrphans, rule, ui, name)
}

func (d profile) recoverRecorded(name string) error {
	return errors.Join(proxy.RecoverDNS(string(d), name), d.recoverNonDNS(name))
}

func (d profile) recoverNonDNS(name string) error {
	return errors.Join(app.DisableSavedProxy(string(d)), proxy.RecoverRoutes(string(d), name), proxy.RecoverManualProxy(string(d)))
}

func (d profile) tunnelName() string {
	name := ""
	if b, e := os.ReadFile(d.path("tun-name.txt")); e == nil {
		name = strings.TrimSpace(string(b))
	}
	if r, e := identity.Read[struct{ Tunnel string }](d.path("routes-recovery.json")); e == nil && r.Tunnel != "" {
		name = r.Tunnel
	}
	return name
}

func (d profile) recoverLocked(exists, inspectOrphans bool, rule string, ui bool, name string) (result error) {
	if exists {
		result = d.recoverRecorded(name)
	}
	// Never bypass an intact lease after a failed ownership check.
	if _, e := os.Lstat(d.path("dns-lease.json")); inspectOrphans && os.IsNotExist(e) {
		result = errors.Join(result, proxy.OrphanDNS(func(id, label string) bool {
			if ui {
				return confirmRecovery("发现无当前配置记录的全局 DNS 规则，可能属于另一个网络。请核对后再删除。\n" + label + "\n确认删除这一条规则？")
			}
			return strings.EqualFold(id, rule)
		}))
	}
	if result == nil {
		fmt.Println("已核对 DNS、路由及手动代理恢复记录，已关闭代理自动接管。")
	}
	return result
}
