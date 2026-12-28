package main

import (
	"errors"
	"fmt"
	"norain.local/norain/internal/command"
	"norain.local/norain/internal/identity"
	"os"
	"os/exec"
	"time"
)

func (d profile) background(args []string) error {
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
	before, _ := identity.Read[endpoint](d.path("control.key"))
	start := time.Now()
	cmd := command.Background(exec.Command(exe, append([]string{"-dir", string(d), "up"}, args...)...))
	file, e := os.OpenFile(d.path("node-errors.log"), os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0600)
	if e != nil {
		return e
	}
	defer file.Close()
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
			after, err := identity.Read[endpoint](d.path("control.key"))
			s, e := identity.Read[snapshot](d.path("status.json"))
			if err == nil && after.valid() && before.Token != after.Token && e == nil && s.At.After(start) {
				fmt.Printf("后台节点已启动  pid=%d  ip=%s\n", cmd.Process.Pid, s.IP)
				return nil
			}
		}
	}
}
