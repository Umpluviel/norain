package tunnel

import (
	"errors"
	"os"
	"path/filepath"

	"golang.org/x/sys/unix"
	"golang.zx2c4.com/wireguard/tun"
)

func createSharedDevice() (tun.Device, string, error) {
	// Plain TUNSETIFF can attach an idle persistent TUN. Require the kernel
	// to allocate a new interface even if the name was free at preflight.
	req, err := unix.NewIfreq(SharedAdapterName)
	if err != nil {
		return nil, "", err
	}
	req.SetUint16(unix.IFF_TUN | unix.IFF_NO_PI | unix.IFF_TUN_EXCL)
	fd, err := unix.Open("/dev/net/tun", unix.O_RDWR|unix.O_CLOEXEC|unix.O_NONBLOCK, 0)
	if err != nil {
		return nil, "", err
	}
	if err := unix.IoctlIfreq(fd, unix.TUNSETIFF, req); err != nil {
		return nil, "", errors.Join(err, unix.Close(fd))
	}
	file := os.NewFile(uintptr(fd), "/dev/net/tun")
	dev, err := tun.CreateTUNFromFile(file, MTU)
	if err != nil {
		return nil, "", errors.Join(err, file.Close())
	}
	// Unlike the regular TUN, the shared device has no WireGuard event
	// consumer. Let its netlink monitor keep draining until Close.
	go func() {
		for range dev.Events() {
		}
	}()
	return dev, SharedAdapterName, nil
}

func sharedCommandPath(name string) (string, error) {
	for _, dir := range []string{"/usr/sbin", "/sbin", "/usr/bin", "/bin"} {
		path := filepath.Join(dir, name)
		if perm, err := os.Stat(path); err == nil && perm.Mode().IsRegular() && perm.Mode()&0111 != 0 {
			return path, nil
		}
	}
	return "", errors.New("找不到 ip 命令，请先安装 iproute2")
}
