//go:build windows

package command

import (
	"golang.org/x/sys/windows"
	"os/exec"
	"syscall"
)

func Quiet(c *exec.Cmd) *exec.Cmd {
	c.SysProcAttr = &syscall.SysProcAttr{HideWindow: true, CreationFlags: windows.CREATE_NO_WINDOW}
	return c
}
