package networks

import (
	"os"
	"path/filepath"
	"strings"
	"syscall"

	"golang.org/x/sys/windows"
)

func linked(info os.FileInfo) bool {
	data, ok := info.Sys().(*syscall.Win32FileAttributeData)
	return !ok || data.FileAttributes&syscall.FILE_ATTRIBUTE_REPARSE_POINT != 0
}

func hardLinked(path string, _ os.FileInfo) (bool, error) {
	p, err := windows.UTF16PtrFromString(path)
	if err != nil {
		return false, err
	}
	const share = windows.FILE_SHARE_READ | windows.FILE_SHARE_WRITE | windows.FILE_SHARE_DELETE
	h, err := windows.CreateFile(p, windows.FILE_READ_ATTRIBUTES, share, nil, windows.OPEN_EXISTING, windows.FILE_FLAG_OPEN_REPARSE_POINT, 0)
	if err != nil {
		return false, err
	}
	defer windows.CloseHandle(h)
	var file windows.ByHandleFileInformation
	if err := windows.GetFileInformationByHandle(h, &file); err != nil {
		return false, err
	}
	return file.NumberOfLinks > 1 || file.FileAttributes&windows.FILE_ATTRIBUTE_REPARSE_POINT != 0, nil
}

// ResolveDirectory uses the handle's final name because Windows junctions
// need not be reported as symlinks. Return a conventional DOS or UNC path.
func ResolveDirectory(path string) (string, error) {
	dir, err := os.Open(path)
	if err != nil {
		return "", err
	}
	defer dir.Close()
	buf := make([]uint16, 512)
	for {
		n, err := windows.GetFinalPathNameByHandle(windows.Handle(dir.Fd()), &buf[0], uint32(len(buf)), 0)
		if err != nil {
			return "", err
		}
		if n >= uint32(len(buf)) {
			buf = make([]uint16, n+1)
			continue
		}
		final := windows.UTF16ToString(buf[:n])
		if rest, ok := strings.CutPrefix(final, `\\?\UNC\`); ok {
			final = `\\` + rest
		} else {
			final = strings.TrimPrefix(final, `\\?\`)
		}
		if !filepath.IsAbs(final) {
			return "", os.ErrInvalid
		}
		return filepath.Clean(final), nil
	}
}
