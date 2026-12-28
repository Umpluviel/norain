//go:build !linux

package command

import "os/exec"

func Background(c *exec.Cmd) *exec.Cmd { return Quiet(c) }
