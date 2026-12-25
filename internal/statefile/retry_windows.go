package statefile

import (
	"errors"
	"time"

	"golang.org/x/sys/windows"
)

// Windows sharing conflicts can surface as access denied. Bound the
// cumulative sleep to 315 ms and return the last error if still blocked.
func retry(fn func() error) error {
	for delay := 5 * time.Millisecond; ; delay *= 2 {
		err := fn()
		if err == nil || delay > 160*time.Millisecond ||
			(!errors.Is(err, windows.ERROR_ACCESS_DENIED) &&
				!errors.Is(err, windows.ERROR_SHARING_VIOLATION) &&
				!errors.Is(err, windows.ERROR_LOCK_VIOLATION)) {
			return err
		}
		time.Sleep(delay)
	}
}
