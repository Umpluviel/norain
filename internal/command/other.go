//go:build !windows

package command

import "os/exec"

func Quiet(c *exec.Cmd) *exec.Cmd { return c }
