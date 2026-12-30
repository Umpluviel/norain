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
	// The adapter process may still be closing its TUN after the last core
	// has exited. Never proceed without the exclusive system lease.
	for deadline := time.Now().Add(6 * time.Second); errors.Is(err, resourceguard.ErrBusy) && time.Now().Before(deadline); {
		time.Sleep(150 * time.Millisecond)
		lease, err = resourceguard.AcquireRecovery()
	}
	if err != nil {
		return errors.Join(result, err)
	}
	defer func() { result = errors.Join(result, lease.Close()) }()
	result = errors.Join(result, forceProfiles(dirs, resetHostDNS), proxy.FinishRecovery())
	if result == nil {
		fmt.Println(forceResult)
	}
	return result
}

// Forced recovery resets all local DNS rules, including orphaned ones. It
// must not replay a broken per-profile DNS journal or consume it early.
func forceProfiles(dirs map[profile]bool, reset func() error) (result error) {
	pending := make(map[profile]func() error)
	for p := range dirs {
		err := p.withForceLock(func() error {
			save, err := p.stageForcedDNS()
			if save != nil {
				pending[p] = save
			}
			return errors.Join(err, p.recoverNonDNS(p.tunnelName()))
		})
		if err != nil {
			result = errors.Join(result, fmt.Errorf("%s: %w", p, err))
		}
	}
	if err := reset(); err != nil {
		return errors.Join(result, fmt.Errorf("全局重置未完成，保留 DNS 恢复记录: %w", err))
	}
	for p, save := range pending {
		if err := p.withForceLock(save); err != nil {
			result = errors.Join(result, fmt.Errorf("%s: 未能隔离 DNS 记录: %w", p, err))
		}
	}
	return result
}

func (d profile) withForceLock(fn func() error) (result error) {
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
	defer func() { result = errors.Join(result, lock.Close()) }()
	writer, e := instancelock.AcquireWriter(string(d))
	if e != nil {
		return fmt.Errorf("检测到写入或升级操作: %w", e)
	}
	defer func() { result = errors.Join(result, writer.Close()) }()
	if e := d.checkParentLock(); e != nil {
		return e
	}
	return fn()
}
