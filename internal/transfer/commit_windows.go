//go:build windows

package transfer

import (
	"errors"

	"golang.org/x/sys/windows"
)

func commitNoReplace(tempPath, finalPath string) error {
	src, err := windows.UTF16PtrFromString(tempPath)
	if err != nil {
		return err
	}
	dst, err := windows.UTF16PtrFromString(finalPath)
	if err != nil {
		return err
	}
	// MoveFileEx without MOVEFILE_REPLACE_EXISTING atomically fails if finalPath already exists.
	if err := windows.MoveFileEx(src, dst, 0); err != nil {
		if errors.Is(err, windows.ERROR_ALREADY_EXISTS) || errors.Is(err, windows.ERROR_FILE_EXISTS) {
			return ErrTargetExists
		}
		return err
	}
	return nil
}
