// Package instancelock coordinates a running core and its installer.
package instancelock

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
)

// ErrBusy covers both a running node and an upgrade in progress.
var ErrBusy = errors.New("该配置目录已有节点运行或正在升级，请先用 norain3 status 检查")

// Acquire locks an existing profile until the returned file is closed or the
// process exits. Never unlink the file: other processes may already have it open.
func Acquire(dir string) (*os.File, error) {
	return open(dir, true)
}

// Busy is a read-only snapshot, not a reservation. It creates neither the
// profile nor the lock file. Callers that make changes must still use Acquire.
func Busy(dir string) (bool, error) {
	f, err := open(dir, false)
	switch {
	case errors.Is(err, ErrBusy):
		return true, nil
	case errors.Is(err, os.ErrNotExist):
		return false, nil
	case err != nil:
		return false, err
	default:
		return false, f.Close()
	}
}

func open(dir string, exclusive bool) (*os.File, error) {
	path := filepath.Join(dir, "core.lock")
	info, err := os.Lstat(path)
	if err == nil && !info.Mode().IsRegular() {
		return nil, fmt.Errorf("实例锁不是普通文件: %s", path)
	}
	if err != nil && !(exclusive && errors.Is(err, os.ErrNotExist)) {
		return nil, err
	}
	flags := os.O_RDONLY
	if exclusive {
		flags = os.O_CREATE | os.O_RDWR
	}
	f, err := os.OpenFile(path, flags, 0600)
	if err != nil {
		return nil, err
	}
	if err := tryLock(f, exclusive); err != nil {
		f.Close()
		return nil, fmt.Errorf("锁定 %s: %w", path, err)
	}
	return f, nil
}
