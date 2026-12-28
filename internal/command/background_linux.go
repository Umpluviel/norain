package command

import (
	"os/exec"
	"syscall"
)

func Background(c *exec.Cmd) *exec.Cmd { c.SysProcAttr = &syscall.SysProcAttr{Setsid: true}; return c }
