package main

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"norain.local/norain/internal/instancelock"
	"norain.local/norain/internal/proxy"
	"norain.local/norain/internal/resourceguard"
)

type runningNode struct {
	pid   int
	dir   profile
	image string
}

// Recognize only the two long-lived core commands. CLI invocations,
// installers and unrelated processes with a similar name are never killed.
func runningProfile(args []string, image, cwd string) (profile, bool) {
	var dir, alias string
	for len(args) > 0 {
		key, val, has := strings.Cut(args[0], "=")
		args = args[1:]
		switch key {
		case "-dir", "--dir", "-network", "--network":
			if !has {
				if len(args) == 0 {
					return "", false
				}
				val, args = args[0], args[1:]
			}
			if strings.HasSuffix(key, "dir") {
				dir = val
			} else {
				alias = val
			}
		case "desktop-host", "up":
			if dir == "" {
				p, err := installedProfile(filepath.Dir(image))
				if err != nil {
					return "", true
				}
				dir = string(p)
			}
			if !filepath.IsAbs(dir) {
				if cwd == "" {
					return "", true
				}
				dir = filepath.Join(cwd, dir)
			}
			d, err := profile(filepath.Clean(dir)).selectNetwork(alias)
			if err != nil {
				return "", true
			}
			return d, true
		default:
			return "", false
		}
	}
	return "", false
}

func (d profile) forceRecovery() (result error) {
	if e := requireRecoveryRights(); e != nil {
		return e
	}
	if parent, child := d.parentProfile(); child {
		d = parent
	}
	dirs := map[profile]bool{}
	add := func(p profile) {
		if p == "" {
			return
		}
		path, e := filepath.Abs(string(p))
		if e != nil {
			result = errors.Join(result, e)
			return
		}
		dirs[profile(path)] = true
	}
	add(d)
	if children, e := d.childNetworks(); e == nil {
		for _, p := range children {
			add(p)
		}
	} else if !os.IsNotExist(e) {
		result = errors.Join(result, e)
	}
	nodes, err := runningNodes()
	result = errors.Join(result, err)
	// Include known profiles even if the core has been renamed or runs from
	// a portable folder with a relative path. Verify the listener PID first.
	for p := range dirs {
		if ep, e := p.readEndpoint(); e == nil && ep.PID > 0 {
			if busy, e := instancelock.Busy(string(p)); e == nil && busy {
				if i := slices.IndexFunc(nodes, func(n runningNode) bool { return n.pid == ep.PID }); i < 0 {
					nodes = append(nodes, runningNode{ep.PID, p, ""})
				} else if nodes[i].dir == "" {
					nodes[i].dir = p
				}
			}
		}
	}
	for _, n := range nodes {
		if n.pid == os.Getpid() {
			continue
		}
		if n.dir != "" {
			ep, e := n.dir.readEndpoint()
			if e == nil && (ep.PID == n.pid || ep.PID == 0) {
				if e = n.dir.stopEndpoint(ep, n.pid); e == nil {
					add(n.dir)
					fmt.Println("已正常停止 Norain 节点", n.pid)
					continue
				}
			}
		}
		// A deleted control.key must not prevent the owning core from closing.
		if e := requestRecoveryStop(n); e != nil {
			result = errors.Join(result, fmt.Errorf("无法停止节点 %d: %w", n.pid, e))
		} else if n.image != "" {
			// The core-specific stop signal also covers a missing control.key.
			// Include this profile when disabling persisted automatic capture.
			add(n.dir)
		}
	}
	// Wait for normal teardown, then hold the machine-wide TUN lock until
	// all ownership-checked repairs finish. Never race a surviving capture.
	if len(nodes) > 0 {
		deadline := time.Now().Add(12 * time.Second)
		for {
			live, e := runningNodes()
			if e != nil {
				result = errors.Join(result, e)
				break
			}
			if len(live) == 0 {
				break
			}
			if time.Now().After(deadline) {
				result = errors.Join(result, fmt.Errorf("仍有 %d 个 Norain 节点运行，请检查自启动服务或权限", len(live)))
				break
			}
			time.Sleep(300 * time.Millisecond)
		}
	}
	lease, err := resourceguard.AcquireRecovery()
	if err != nil {
		return errors.Join(result, err)
	}
	defer func() { result = errors.Join(result, lease.Close()) }()
	for p := range dirs {
		if err := p.forceProfile(); err != nil {
			result = errors.Join(result, fmt.Errorf("%s: %w", p, err))
		}
	}
	// Without a journal require every independent Norain marker and recheck
	// the exact identifier and scope again immediately before deletion.
	result = errors.Join(result, proxy.OrphanDNS(func(id, label string) bool { fmt.Println("核对残留 DNS", label); return true }), proxy.FinishRecovery())
	if result == nil {
		fmt.Println("已停止 Norain 节点并核对系统 DNS、路由和手动代理，保留程序及身份。")
	}
	return result
}

func (d profile) forceProfile() error {
	info, err := os.Lstat(string(d))
	if os.IsNotExist(err) {
		return nil
	}
	if err != nil {
		return err
	}
	if !info.IsDir() || info.Mode()&os.ModeSymlink != 0 {
		return errors.New("配置目录已变化")
	}
	lock, err := instancelock.Acquire(string(d))
	if err != nil {
		return err
	}
	defer lock.Close()
	if _, e := os.Lstat(d.path("write.lock")); !os.IsNotExist(e) {
		return errors.New("检测到写入或升级操作")
	}
	if e := d.checkParentLock(); e != nil {
		return e
	}
	return d.recoverRecorded(d.tunnelName())
}
