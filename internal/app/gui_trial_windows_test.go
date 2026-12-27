//go:build norain_crosshost && windows

package app

import "os/exec"

func detachGUITrial(cmd *exec.Cmd) {}
func stopGUITrial(cmd *exec.Cmd)   { _ = cmd.Process.Kill() }
