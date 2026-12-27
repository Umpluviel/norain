//go:build !windows

package transfer

import (
	"errors"
	"os"
	"syscall"
)

func IsDiskFull(err error) bool { return errors.Is(err, syscall.ENOSPC) }

func replaceQueueFile(tmp, dst string) error { return os.Rename(tmp, dst) }
