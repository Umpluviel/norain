package upgrade

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"time"
)

// launch stores only the verified startup flags and cwd, never executable paths,
// credentials, environment variables or arbitrary service names.
type launch struct {
	Args    []string
	Cwd     string
	Service string
	PID     int
	Start   string
}

type health struct {
	Device       string `json:"device_id"`
	Owner        string `json:"owner_id"`
	IP           string `json:"ip"`
	Version      uint64 `json:"roster_version"`
	PID          int    `json:"pid"`
	Peers        int    `json:"peers_online"`
	Jobs         int    `json:"jobs"`
	Exit         bool   `json:"exit_ready"`
	System       bool   `json:"system"`
	Provider     bool   `json:"provider_active"`
	Proxy        bool   `json:"proxy_active"`
	Verification string `json:"verification"`
	PolicySHA256 string `json:"policy_sha256,omitempty"`
}

type operations struct {
	check         func(string, string, bool) error
	identity      func(string, health) error
	snapshot      func(bin, profile, out string) error
	running       func() (*launch, error)
	stop          func(launch) error
	start         func(launch) error
	pause         func(launch) error
	preflight     func(*launch) error
	probe         func(bin string, pid int) (health, error)
	probePolicy   func(bin string, pid int, policy ...string) (health, error)
	cleanupPolicy func(tool, path, digest string) error
}

func runCLI(bin, profile string, response any, args ...string) error {
	ctx, cancel := context.WithTimeout(context.Background(), 45*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, bin, append([]string{"-dir", profile, "upgrade"}, args...)...)
	var stderr, stdout bytes.Buffer
	cmd.Stderr = &stderr
	if response != nil {
		cmd.Stdout = &stdout
	}
	if err := cmd.Run(); err != nil {
		return fmt.Errorf("升级检查未通过: %w %s", err, strings.TrimSpace(stderr.String()))
	}
	if response != nil {
		if err := json.Unmarshal(stdout.Bytes(), response); err != nil {
			return errors.New("无法读取升级健康报告")
		}
	}
	return nil
}

func (o Options) operations() operations {
	probe := func(bin string, pid int, policy ...string) (state health, err error) {
		args := []string{"health", "-install", "-json", "-timeout", "20s", "-pid", fmt.Sprint(pid)}
		err = runCLI(bin, o.Profile, &state, append(args, policy...)...)
		if err == nil && (state.Device == "" || state.IP == "" || state.Owner == "" || state.Version == 0 || state.PID != 0 && state.PID != pid) {
			err = errors.New("健康检查无法确认设备、进程或成员表")
		}
		return
	}
	return operations{
		check: func(bin, profile string, offline bool) error {
			args := []string{"check", "-allow-empty"}
			if offline {
				args = append(args, "-offline")
			}
			return runCLI(bin, profile, nil, args...)
		},
		identity: func(bin string, before health) error {
			var current health
			if err := runCLI(bin, o.Profile, &current, "check", "-json"); err != nil {
				return err
			}
			return before.matchIdentity(current)
		},
		snapshot: func(bin, profile, out string) error {
			return runCLI(bin, profile, nil, "snapshot", "-out", out)
		},
		running: o.running, stop: o.stop, start: o.start, pause: o.pause, preflight: o.servicePreflight,
		probe:       func(bin string, pid int) (health, error) { return probe(bin, pid) },
		probePolicy: probe,
		cleanupPolicy: func(tool, path, digest string) error {
			return runCLI(tool, o.Profile, nil, "cleanup", "-restore-policy", path, "-policy-sha256", digest)
		},
	}
}

// The private path is always derived from this installation's stage, never
// read from the journal. Only the digest is recorded in the transaction.
func (j *journal) policyPath() string {
	return filepath.Join(j.stage, "proxy-policy.json")
}

func (j *journal) verifyPolicy() error {
	path := j.policyPath()
	info, err := os.Lstat(path)
	if os.IsNotExist(err) && j.Before.PolicySHA256 == "" {
		return nil
	}
	if err != nil || !filepath.IsAbs(path) || !info.Mode().IsRegular() || j.Before.PolicySHA256 == "" {
		return errors.New("无法确认私有代理配置副本")
	}
	if got, err := digest(path); err != nil || !strings.EqualFold(got, j.Before.PolicySHA256) {
		return errors.New("代理配置副本摘要不匹配")
	}
	return nil
}

func (j *journal) captureHealth(op operations, tool string) error {
	var err error
	if op.probePolicy != nil {
		j.Before, err = op.probePolicy(tool, j.Launch.PID, "-save-policy", j.policyPath())
	} else {
		j.Before, err = op.probe(tool, j.Launch.PID)
	}
	if err != nil {
		return err
	}
	return j.verifyPolicy()
}

func (j *journal) restoredHealth(op operations, tool string, pid int) (health, error) {
	if j.Before.PolicySHA256 == "" {
		return op.probe(tool, pid)
	}
	if op.probePolicy == nil {
		return health{}, errors.New("缺少代理配置恢复工具")
	}
	if err := j.verifyPolicy(); err != nil {
		return health{}, err
	}
	return op.probePolicy(tool, pid, "-restore-policy", j.policyPath(), "-policy-sha256", j.Before.PolicySHA256)
}

// Never start a different, but internally valid installation if its whole
// profile was replaced while the original node was offline.
func (s health) matchIdentity(after health) error {
	if s.Device != after.Device || s.Owner != after.Owner || s.IP != after.IP || s.Version > after.Version {
		return errors.New("设备身份、网络、虚拟地址或成员表版本与原节点不匹配")
	}
	return nil
}

// A peer may disappear during a restart. Distinguish such a loss from a
// broken local core or reverted identity, which must cause rollback.
func (s health) compare(after health) (bool, error) {
	if err := s.matchIdentity(after); err != nil {
		return false, err
	}
	if after.Jobs < s.Jobs {
		return false, errors.New("升级前的文件任务未全部恢复")
	}
	// A newer signed roster may legitimately withdraw the last grant
	// during the restart. Never revert the roster to keep the exit open.
	withdrawn := s.Provider && !after.Provider && after.Version > s.Version
	if s.System != after.System || !withdrawn && s.Provider != after.Provider {
		return false, errors.New("虚拟网卡或出口共享状态与升级前不符")
	}
	return after.Verification == "pending" || s.Peers > after.Peers || s.Exit && !after.Exit || s.Proxy && !after.Proxy, nil
}

func (l launch) sameMode(other launch) bool {
	_, unit, _ := strings.Cut(l.Start, ":")
	_, peerUnit, _ := strings.Cut(other.Start, ":")
	return l.Service == other.Service && unit == peerUnit && l.Cwd == other.Cwd && slices.Equal(l.Args, other.Args)
}

func (op operations) waitForNode(tool string, j *journal) (bool, error) {
	deadline := time.Now().Add(20 * time.Second)
	var last error
	for time.Now().Before(deadline) {
		current, err := op.running()
		if current != nil && err == nil {
			if !j.Launch.sameMode(*current) {
				return false, errors.New("启动参数与升级前不一致")
			}
			after, err := j.restoredHealth(op, tool, current.PID)
			if err != nil {
				return false, err
			}
			confirmed, err := op.running()
			if err != nil || confirmed == nil || confirmed.PID != current.PID || confirmed.Start != current.Start {
				return false, errors.New("健康检查期间节点发生变化")
			}
			return j.Before.compare(after)
		}
		last = err
		time.Sleep(200 * time.Millisecond)
	}
	return false, errors.Join(errors.New("节点未能正常启动"), last)
}
