package main

import (
	"errors"
	"fmt"
	"os"
	"os/exec"
	"time"

	"norain.local/norain/internal/command"
	"norain.local/norain/internal/identity"
	"norain.local/norain/internal/instancelock"
)

func (d profile) background(args []string) error {
	return d.launchBackground(args, nil)
}

func (d profile) launchBackground(args []string, confirmed func(endpoint) error) error {
	// Check before creating the log or spawning a process. The child checks
	// again when acquiring its control endpoint to close the startup race.
	if err := d.checkParentLock(); err != nil {
		return err
	}
	r, e := d.read()
	if e != nil {
		return fmt.Errorf("请先创建或加入网络: %w", e)
	}
	k, e := d.keys()
	if e != nil {
		return e
	}
	if _, ok := r.Find(k.Device.ID()); !ok {
		return errors.New("本机已退出网络")
	}
	exe, e := os.Executable()
	if e != nil {
		return e
	}
	if busy, err := instancelock.Busy(string(d)); err != nil {
		return err
	} else if busy {
		return instancelock.ErrBusy
	}
	if running, err := d.legacyRunning(); err != nil {
		return err
	} else if running {
		return instancelock.ErrBusy
	}
	before, _ := d.readEndpoint()
	start := time.Now()
	cmd := command.Background(exec.Command(exe, append([]string{"-dir", string(d), "up"}, args...)...))
	file, e := os.OpenFile(d.path("node-errors.log"), os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0600)
	if e != nil {
		return e
	}
	defer file.Close()
	if e = file.Sync(); e != nil {
		return fmt.Errorf("无法持久化后台日志: %w", e)
	}
	cmd.Stderr = file
	if e = cmd.Start(); e != nil {
		return e
	}
	done := make(chan error, 1)
	go func() { done <- cmd.Wait() }()
	timeout := time.NewTimer(20 * time.Second)
	defer timeout.Stop()
	tick := time.NewTicker(150 * time.Millisecond)
	defer tick.Stop()
	for {
		select {
		case <-done:
			return fmt.Errorf("后台节点未启动，检查是否已有实例或查看 %s", d.path("node-errors.log"))
		case <-timeout.C:
			return errors.New("等待启动超时，请用 norain3 status 检查是否就绪")
		case <-tick.C:
			after, err := d.readEndpoint()
			s, e := identity.Read[snapshot](d.path("status.json"))
			if err == nil && after.PID == cmd.Process.Pid && before.Token != after.Token && e == nil && s.At.After(start) {
				if confirmed != nil {
					if err := confirmed(after); err != nil {
						return err
					}
				}
				fmt.Printf("后台节点已启动  pid=%d  ip=%s\n", cmd.Process.Pid, s.IP)
				return nil
			}
		}
	}
}
