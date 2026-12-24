//go:build !windows

package platform

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"norain.local/norain/internal/version"
)

type linuxAutostartStore struct{}

func defaultAutostartStore() AutostartStore { return linuxAutostartStore{} }

func (linuxAutostartStore) Backend() string { return "linux-systemd-user" }

func unitPaths(name string) (unitFile, wantsLink string, err error) {
	home, err := os.UserHomeDir()
	if err != nil {
		return "", "", err
	}
	unitName := strings.ToLower(name) + ".service"
	base := filepath.Join(home, ".config", "systemd", "user")
	return filepath.Join(base, unitName), filepath.Join(base, "default.target.wants", unitName), nil
}

func (linuxAutostartStore) Get(name string) (string, bool, error) {
	unitFile, _, err := unitPaths(name)
	if err != nil {
		return "", false, err
	}
	b, err := os.ReadFile(unitFile)
	if os.IsNotExist(err) {
		return "", false, nil
	}
	if err != nil {
		return "", false, err
	}
	for _, line := range strings.Split(string(b), "\n") {
		if strings.HasPrefix(line, "ExecStart=") {
			return strings.TrimSpace(strings.TrimPrefix(line, "ExecStart=")), true, nil
		}
	}
	return "", true, nil
}

func (linuxAutostartStore) Set(name, commandLine string) error {
	unitFile, wantsLink, err := unitPaths(name)
	if err != nil {
		return err
	}
	if err := os.MkdirAll(filepath.Dir(wantsLink), 0755); err != nil {
		return err
	}
	content := fmt.Sprintf(`[Unit]
Description=%s (%s)
After=network-online.target

[Service]
Type=simple
ExecStart=%s
Restart=on-failure
RestartSec=5

[Install]
WantedBy=default.target
`, version.Product, name, commandLine)
	if err := os.WriteFile(unitFile, []byte(content), 0644); err != nil {
		return err
	}
	_ = os.Remove(wantsLink)
	return os.Symlink(unitFile, wantsLink)
}

func (linuxAutostartStore) Delete(name string) error {
	unitFile, wantsLink, err := unitPaths(name)
	if err != nil {
		return err
	}
	_ = os.Remove(wantsLink)
	err = os.Remove(unitFile)
	if os.IsNotExist(err) {
		return nil
	}
	return err
}
