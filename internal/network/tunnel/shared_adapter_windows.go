package tunnel

import (
	"errors"
	"path/filepath"
	"strconv"
	"strings"

	"golang.org/x/sys/windows"
	"golang.zx2c4.com/wireguard/tun"
)

func createSharedDevice() (tun.Device, string, error) {
	dev, err := tun.CreateTUN(SharedAdapterName, MTU)
	if err != nil {
		return nil, "", err
	}
	// Wintun may have chosen a suffixed name after an adapter-name race.
	// Resolve our own LUID and configure only its numeric interface index.
	native, ok := dev.(*tun.NativeTun)
	if !ok {
		return nil, "", errors.Join(errors.New("无法检查 Wintun 适配器"), dev.Close())
	}
	row := windows.MibIfRow2{InterfaceLuid: native.LUID()}
	if err := windows.GetIfEntry2Ex(0, &row); err != nil {
		return nil, "", errors.Join(err, dev.Close())
	}
	if row.InterfaceIndex == 0 || !strings.EqualFold(windows.UTF16ToString(row.Alias[:]), SharedAdapterName) {
		return nil, "", errors.Join(errors.New("无法确认 Wintun 共享网卡的名称和索引"), dev.Close())
	}
	return dev, strconv.FormatUint(uint64(row.InterfaceIndex), 10), nil
}

func sharedCommandPath(name string) (string, error) {
	dir, err := windows.GetSystemDirectory()
	if err != nil {
		return "", err
	}
	return filepath.Join(dir, name), nil
}
