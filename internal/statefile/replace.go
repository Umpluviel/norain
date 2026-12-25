// Package statefile handles temporary sharing conflicts on state snapshots.
package statefile

import "os"

// Replace installs a closed temporary file without first removing the old
// snapshot. Only the rename is retried if a Windows reader blocks replacement.
func Replace(tmp, dst string) error {
	return retry(func() error { return os.Rename(tmp, dst) })
}
