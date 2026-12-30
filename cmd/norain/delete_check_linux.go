package main

import (
	"golang.org/x/sys/unix"
	"path/filepath"
)

func checkRemovable(files []string) error {
	for _, file := range files {
		if err := unix.Access(filepath.Dir(file), unix.W_OK|unix.X_OK); err != nil {
			return err
		}
	}
	return nil
}
