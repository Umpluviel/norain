package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"time"

	"golang.org/x/sys/windows"
	"norain.local/norain/internal/command"
)

func requireRecoveryRights() error {
	if !windows.GetCurrentProcessToken().IsElevated() {
		return errors.New("请在管理员终端执行 norain3 recover -force -apply")
	}
	return nil
}

func stopEvent(pid int) *uint16 {
	k, _ := windows.UTF16PtrFromString(fmt.Sprintf("Global\\Norain3.Stop.%d", pid))
	return k
}

// The core creates this signal with its own Windows access control. It is
// independent of profile files and works even if control.key was deleted.
func watchRecovery(a *admin) (func(), error) {
	h, e := windows.CreateEvent(nil, 1, 0, stopEvent(os.Getpid()))
	if e != nil {
		if h != 0 {
			windows.CloseHandle(h)
		}
		return nil, e
	}
	done := make(chan struct{})
	go func() {
		defer close(done)
		if r, e := windows.WaitForSingleObject(h, windows.INFINITE); e == nil && r == windows.WAIT_OBJECT_0 {
			a.once.Do(func() { close(a.stop) })
		}
	}()
	return func() { windows.SetEvent(h); <-done; windows.CloseHandle(h) }, nil
}
func requestRecoveryStop(n runningNode) error {
	h, e := windows.OpenEvent(windows.EVENT_MODIFY_STATE, false, stopEvent(n.pid))
	if e != nil {
		return e
	}
	defer windows.CloseHandle(h)
	return windows.SetEvent(h)
}
func runningNodes() ([]runningNode, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 12*time.Second)
	defer cancel()
	script := "$ErrorActionPreference='Stop';[Console]::OutputEncoding=[Text.UTF8Encoding]::new($false); $items=@(Get-CimInstance Win32_Process -Filter \"Name='norain3.exe'\" | Select-Object ProcessId,ExecutablePath,CommandLine);ConvertTo-Json -InputObject $items -Compress"
	raw, e := command.Quiet(exec.CommandContext(ctx, "powershell.exe", "-NoProfile", "-NonInteractive", "-Command", script)).Output()
	if e != nil {
		return nil, errors.New("无法枚举本机 Norain 进程")
	}
	var items []struct {
		ProcessId                   int
		ExecutablePath, CommandLine string
	}
	if json.Unmarshal(raw, &items) != nil {
		return nil, errors.New("无法读取本机节点清单")
	}
	var nodes []runningNode
	var failures error
	for _, item := range items {
		if item.ProcessId == os.Getpid() {
			continue
		}
		args, e := windows.DecomposeCommandLine(item.CommandLine)
		if e != nil || len(args) == 0 || item.ExecutablePath == "" {
			failures = errors.Join(failures, fmt.Errorf("无法检查进程 %d", item.ProcessId))
			continue
		}
		d, ok := runningProfile(args[1:], item.ExecutablePath, "")
		if ok {
			nodes = append(nodes, runningNode{item.ProcessId, d, item.ExecutablePath})
		}
	}
	return nodes, failures
}
