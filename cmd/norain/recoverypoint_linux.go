package main

import (
	"os"
	"path/filepath"
)

func privateDirectory(dest string) error { return os.Mkdir(dest, 0700) }
func syncPoint(dest string) error {
	for _, dir := range []string{dest, filepath.Dir(dest)} {
		f, err := os.Open(dir)
		if err != nil {
			return err
		}
		err = f.Sync()
		f.Close()
		if err != nil {
			return err
		}
	}
	return nil
}
