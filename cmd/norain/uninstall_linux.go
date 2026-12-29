package main

import (
	"os"
	"path/filepath"
	"strings"
)

func (d profile) removeIntegrations(dir string) error {
	home, e := os.UserHomeDir()
	if e != nil {
		return e
	}
	bin := filepath.Join(dir, "norain3")
	unit := filepath.Join(home, ".config/systemd/user/norain3.service")
	launcher := filepath.Join(dir, "status.sh")
	for name, target := range map[string]string{filepath.Join(home, ".local/bin/norain3"): bin, filepath.Join(filepath.Dir(unit), "default.target.wants/norain3.service"): unit} {
		if to, e := os.Readlink(name); e == nil && to == target {
			if target == unit {
				raw, e := os.ReadFile(unit)
				if e != nil || !strings.Contains(string(raw), "ExecStart=\""+bin+"\" up\n") {
					continue
				}
			}
			if e = os.Remove(name); e != nil {
				return e
			}
		}
	}
	for name, needle := range map[string]string{unit: "ExecStart=\"" + bin + "\" up\n", launcher: "\"" + bin + "\" status", filepath.Join(home, ".local/share/applications/norain3.desktop"): "Exec=\"" + launcher + "\"\n"} {
		if i, e := os.Lstat(name); e != nil || !i.Mode().IsRegular() {
			continue
		}
		raw, e := os.ReadFile(name)
		if e != nil {
			return e
		}
		if strings.Contains(string(raw), "# Norain 3 installer\n") && strings.Contains(string(raw), needle) {
			if e = os.Remove(name); e != nil {
				return e
			}
		}
	}
	// ~/.local/bin is a shared user directory. Keep its PATH entry.
	return nil
}

func removeAfterExit(string, string) error { return nil }
