//go:build norain_crosshost && linux

package app

import (
	"os/exec"
	"syscall"
)

func detachGUITrial(cmd *exec.Cmd) { cmd.SysProcAttr = &syscall.SysProcAttr{Setsid: true} }
func stopGUITrial(cmd *exec.Cmd)   { _ = syscall.Kill(-cmd.Process.Pid, syscall.SIGKILL) }
