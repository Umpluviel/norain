package desktop

import (
	"errors"
	"os"
)

const Backend = "tk"

func Run(home, config string) error {
	return RunWithOptions(home, config, LaunchOptions{})
}
func runDesktop(f input) error {
	if os.Getenv("DISPLAY") == "" {
		return errors.New("未检测到 X11 或 XWayland 图形会话，请使用 norain 命令行")
	}
	for _, exe := range []string{"/usr/bin/wish8.6", "/usr/bin/wish"} {
		if info, err := os.Stat(exe); err == nil && info.Mode().IsRegular() && info.Mode().Perm()&0111 != 0 {
			return runTk(exe, tkScript, f)
		}
	}
	return errors.New("需要 Tcl/Tk 8.6 的 wish 图形运行时，命令行仍可使用")
}
