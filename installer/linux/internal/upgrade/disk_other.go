//go:build !linux

package upgrade

import "os"

func openLockToken(path string, flags int) (*os.File, error) {
	return os.OpenFile(path, flags, 0600)
}

// The installer entry point is Linux-only. The transaction state machine is
// also unit-tested on Windows using temporary directories.
func syncDirectory(string) error      { return nil }
func syncAllocation(*os.File) error   { return nil }
func syncInode(string) error          { return nil }
func trustedStage(...string) error    { return nil }
func trustedExecutable(string) error  { return nil }
func checkSpace(string, uint64) error { return nil }
