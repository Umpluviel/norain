//go:build !windows

package transfer

import (
	"errors"
	"os"
)

func commitNoReplace(tempPath, finalPath string) error {
	if err := os.Link(tempPath, finalPath); err != nil {
		if errors.Is(err, os.ErrExist) {
			return ErrTargetExists
		}
		return err
	}
	_ = os.Remove(tempPath)
	return nil
}
