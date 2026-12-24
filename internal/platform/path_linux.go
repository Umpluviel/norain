//go:build !windows

package platform

import (
	"os"
	"path/filepath"
)

func DefaultInstallDir() (string, error) {
	home, err := os.UserHomeDir()
	if err != nil {
		return "", err
	}
	return filepath.Join(home, ".local", "bin"), nil
}

func defaultPathStore() PathStore {
	return shellProfileStore{
		pathsFunc: profilePaths,
		envPath:   func() string { return os.Getenv("PATH") },
	}
}

func profilePaths() ([]string, error) {
	home, err := os.UserHomeDir()
	if err != nil {
		return nil, err
	}
	paths := []string{filepath.Join(home, ".profile")}
	for _, rc := range []string{".bashrc", ".zshrc"} {
		p := filepath.Join(home, rc)
		if _, err := os.Stat(p); err == nil {
			paths = append(paths, p)
		}
	}
	return paths, nil
}
