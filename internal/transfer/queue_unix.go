//go:build !windows

package transfer

import "os"

func replaceQueueFile(tmp, dst string) error { return os.Rename(tmp, dst) }
