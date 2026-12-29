package upgrade

import (
	"errors"
	"fmt"
	"os"
	"strings"
	"syscall"

	"golang.org/x/sys/unix"
)

func syncDirectory(dir string) error {
	f, err := os.Open(dir)
	if err != nil {
		return err
	}
	return errors.Join(f.Sync(), syncAllocation(f), f.Close())
}

// On asynchronous ext2, even fsync(file) followed by fsync(parent) can
// expose a directory entry and inode before the allocation bitmap. A cold
// restart can then allocate that inode a second time. Flush this filesystem
// only, never all devices. ext3 and ext4 share the same magic number but do
// not need the ext2 workaround. If proc is hidden, prefer the extra flush.
func syncAllocation(f *os.File) error {
	fd := int(f.Fd())
	var fs unix.Statfs_t
	if err := unix.Fstatfs(fd, &fs); err != nil {
		return err
	}
	if fs.Type != unix.EXT2_SUPER_MAGIC || fs.Flags&unix.ST_SYNCHRONOUS != 0 {
		return nil
	}
	var st unix.Stat_t
	if err := unix.Fstat(fd, &st); err != nil {
		return err
	}
	if mounts, err := os.ReadFile("/proc/self/mountinfo"); err == nil && usesExtJournalDriver(mounts, st.Dev) {
		return nil
	}
	if err := unix.Syncfs(fd); err != nil {
		return fmt.Errorf("无法同步 %s 所在文件系统的分配记录: %w", f.Name(), err)
	}
	return nil
}

func usesExtJournalDriver(mounts []byte, device uint64) bool {
	number := fmt.Sprintf("%d:%d", unix.Major(device), unix.Minor(device))
	for line := range strings.SplitSeq(string(mounts), "\n") {
		left, right, found := strings.Cut(line, " - ")
		if !found {
			continue
		}
		fields := strings.Fields(left)
		if len(fields) >= 6 && fields[2] == number {
			return strings.HasPrefix(right, "ext3 ") || strings.HasPrefix(right, "ext4 ")
		}
	}
	return false
}

// The name may change between Lstat and Open during interrupted recovery.
// Never follow a replacement symlink or block opening a replacement FIFO.
func openLockToken(path string, flags int) (*os.File, error) {
	return os.OpenFile(path, flags|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0600)
}

func syncInode(path string) error {
	f, err := os.OpenFile(path, os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
	if err != nil {
		return err
	}
	if info, err := f.Stat(); err != nil || !info.Mode().IsRegular() {
		return errors.Join(fmt.Errorf("无法确认待同步的文件 %s", path), err, f.Close())
	}
	return errors.Join(f.Sync(), f.Close())
}

func trustedStage(paths ...string) error {
	for i, path := range paths {
		info, err := os.Lstat(path)
		if err != nil || !info.IsDir() || info.Sys().(*syscall.Stat_t).Uid != uint32(os.Geteuid()) || info.Mode().Perm()&0022 != 0 || i > 0 && info.Mode().Perm()&0077 != 0 {
			return errors.New("安装目录或恢复目录权限不安全，未自动执行恢复操作")
		}
	}
	return nil
}

func trustedExecutable(path string) error {
	info, err := os.Lstat(path)
	if err != nil || !info.Mode().IsRegular() || info.Sys().(*syscall.Stat_t).Uid != uint32(os.Geteuid()) ||
		info.Mode()&(os.ModeSetuid|os.ModeSetgid|0022) != 0 || info.Mode()&0100 == 0 {
		return errors.New("原程序属主、执行权限或写入权限异常，无法安全接管")
	}
	// Replacing the inode would silently drop file capabilities. Never
	// grant those privileges to a new executable without administrator review.
	_, err = syscall.Getxattr(path, "security.capability", nil)
	if err != syscall.ENODATA && err != syscall.ENOTSUP {
		return errors.New("无法确认原程序不依赖文件能力，请由管理员核对后再升级")
	}
	return nil
}

func checkSpace(path string, required uint64) error {
	var stat syscall.Statfs_t
	if err := syscall.Statfs(path, &stat); err != nil {
		return err
	}
	if stat.Bsize <= 0 || stat.Bavail < (required+uint64(stat.Bsize)-1)/uint64(stat.Bsize) {
		return fmt.Errorf("空间不足，需要至少 %d MiB 可用空间", (required+(1<<20)-1)>>20)
	}
	return nil
}
