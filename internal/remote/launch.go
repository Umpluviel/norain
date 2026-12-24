package remote

import (
	"errors"
	"fmt"
	"os/exec"
	"runtime"
	"strings"
)

// BuildDesktopCommand constructs an argv-only command to launch the local RDP client
// pointed strictly at the local NRP tunnel port (never public IP, never shell string).
func BuildDesktopCommand(localPort int) (exe string, args []string, err error) {
	if localPort < 1 || localPort > 65535 {
		return "", nil, errors.New("INVALID_ARGUMENT")
	}
	target := fmt.Sprintf("127.0.0.1:%d", localPort)
	if runtime.GOOS == "windows" {
		p, err := exec.LookPath("mstsc.exe")
		if err != nil {
			return "", nil, errors.New("UNSUPPORTED")
		}
		return p, []string{"/v:" + target}, nil
	}
	p, err := exec.LookPath("xfreerdp")
	if err != nil {
		return "", nil, errors.New("UNSUPPORTED")
	}
	return p, []string{"/v:" + target}, nil
}

// BuildShellCommand constructs an argv-only command to launch the local OpenSSH client
// pointed strictly at the local NRP tunnel port (never shell string concatenation).
func BuildShellCommand(user string, localPort int) (exe string, args []string, err error) {
	if localPort < 1 || localPort > 65535 {
		return "", nil, errors.New("INVALID_ARGUMENT")
	}
	if strings.ContainsAny(user, " \t\r\n;|&$`<>") {
		return "", nil, errors.New("INVALID_ARGUMENT")
	}
	p, err := exec.LookPath("ssh")
	if err != nil {
		return "", nil, errors.New("UNSUPPORTED")
	}
	dest := "127.0.0.1"
	if user != "" {
		dest = user + "@" + dest
	}
	return p, []string{"-p", fmt.Sprintf("%d", localPort), dest}, nil
}
