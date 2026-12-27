package transfer

import (
	"errors"
	"os"
	"time"

	"golang.org/x/sys/windows"
)

// Readers in another process (including "transfer status") can temporarily
// deny replacement. Only retry the final rename, keeping the old file intact.
func replaceQueueFile(tmp, dst string) error {
	for delay := 5 * time.Millisecond; ; delay *= 2 {
		err := os.Rename(tmp, dst)
		if err == nil || delay > 160*time.Millisecond ||
			(!errors.Is(err, windows.ERROR_ACCESS_DENIED) &&
				!errors.Is(err, windows.ERROR_SHARING_VIOLATION) &&
				!errors.Is(err, windows.ERROR_LOCK_VIOLATION)) {
			return err
		}
		time.Sleep(delay)
	}
}

func IsDiskFull(err error) bool {
	return errors.Is(err, windows.ERROR_DISK_FULL) || errors.Is(err, windows.ERROR_HANDLE_DISK_FULL)
}
