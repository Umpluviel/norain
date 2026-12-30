package instancelock

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
)

// Writer holds a short-lived OS lock independently of the long-running core.
// write.lock must exist for older cores and installers. A hard link to our
// persistent lock is proof of ownership even after a power cut. An empty
// legacy lock alone is NOT proof: Linux installers also use empty files.
type Writer struct {
	file      *os.File
	marker    string
	transient *os.File
}

// AcquireWriter never waits for another writer. Only the process holding
// the kernel lock may adopt a marker left by an interrupted 3.3.1 write.
func AcquireWriter(dir string) (*Writer, error) {
	path := filepath.Join(dir, "write.guard")
	marker := filepath.Join(dir, "write.lock")
	if info, e := os.Lstat(path); e == nil {
		if !info.Mode().IsRegular() || info.Size() != 0 {
			return nil, errors.New("写入锁文件异常")
		}
	} else if !os.IsNotExist(e) {
		return nil, e
	}
	f, e := openWriter(path)
	if e != nil {
		return nil, e
	}
	closeErr := func(err error) (*Writer, error) { f.Close(); return nil, err }
	if e = tryLock(f, true); e != nil {
		if errors.Is(e, ErrBusy) {
			return closeErr(&os.PathError{Op: "lock", Path: marker, Err: os.ErrExist})
		}
		return closeErr(e)
	}
	opened, e := f.Stat()
	if e != nil {
		return closeErr(e)
	}
	actual, e := os.Lstat(path)
	if e != nil || !actual.Mode().IsRegular() || actual.Size() != 0 || !os.SameFile(opened, actual) {
		return closeErr(errors.New("写入锁文件已变化"))
	}
	if e = os.Link(path, marker); e != nil && !os.IsExist(e) {
		handle, err := transientMarker(marker, e)
		if err != nil {
			return closeErr(fmt.Errorf("创建配置写入锁失败: %w", err))
		}
		return &Writer{file: f, transient: handle}, nil
	}
	if !ownedMarker(opened, marker) {
		return closeErr(&os.PathError{Op: "配置正在写入、升级或存在未确认的旧锁", Path: marker, Err: os.ErrExist})
	}
	return &Writer{file: f, marker: marker}, nil
}

func ownedMarker(guard os.FileInfo, path string) bool {
	info, err := os.Lstat(path)
	return err == nil && info.Mode().IsRegular() && info.Size() == 0 && os.SameFile(info, guard)
}

func (w *Writer) Close() error {
	if w.transient != nil {
		return errors.Join(w.transient.Close(), w.file.Close())
	}
	info, e := w.file.Stat()
	if e == nil {
		if !ownedMarker(info, w.marker) {
			e = errors.New("配置写入锁已变化")
		} else {
			e = os.Remove(w.marker)
		}
	}
	return errors.Join(e, w.file.Close())
}

// CheckWriter also handles a child starting after its parent was interrupted.
// A clean preflight is read-only and never creates a missing profile.
func CheckWriter(dir string) error {
	marker := filepath.Join(dir, "write.lock")
	if _, err := os.Lstat(marker); os.IsNotExist(err) {
		return nil
	} else if err != nil {
		return err
	}
	guard, err := os.Lstat(filepath.Join(dir, "write.guard"))
	if err != nil || !guard.Mode().IsRegular() || !ownedMarker(guard, marker) {
		return ErrBusy
	}
	w, e := AcquireWriter(dir)
	if e != nil {
		return e
	}
	return w.Close()
}
