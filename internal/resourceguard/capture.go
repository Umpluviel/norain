package resourceguard

import (
	"crypto/sha256"
	"errors"
	"fmt"
	"net"
	"sync"
)

const captureKey = "Norain3.Capture.v1"

var ErrCapture = errors.New("无法验证系统代理的物理网卡，已停止自动选择出口")

type adapterID [sha256.Size]byte

// Index alone can be recycled, and a rename or MAC change invalidates the
// published selection. No settings, paths, addresses or tokens are shared.
func identify(dev *net.Interface) adapterID {
	return sha256.Sum256([]byte(fmt.Sprintf("%d\x00%s\x00%x", dev.Index, dev.Name, []byte(dev.HardwareAddr))))
}

func usable(dev *net.Interface) bool {
	return dev != nil && dev.Index > 0 && dev.Name != "" && dev.Flags&net.FlagUp != 0 && dev.Flags&net.FlagLoopback == 0
}

// AcquireCapture must precede route installation and outlive route cleanup.
// It is independent of the system tunnel lease: an idle TUN publishes nothing.
func AcquireCapture(dev *net.Interface) (*Lease, error) {
	return acquireCapture(captureKey, dev, net.Interfaces)
}

type listInterfaces func() ([]net.Interface, error)

func acquireCapture(key string, dev *net.Interface, list listInterfaces) (*Lease, error) {
	if !usable(dev) {
		return nil, ErrCapture
	}
	id := identify(dev)
	if _, err := locate(id, list); err != nil {
		return nil, err
	}
	release, err := publish(key, id)
	if err != nil {
		return nil, fmt.Errorf("无法登记系统代理的物理网卡: %w", err)
	}
	return &Lease{sync.OnceValue(release)}, nil
}

func locate(id adapterID, list listInterfaces) (*net.Interface, error) {
	var found *net.Interface
	devices, err := list()
	if err != nil {
		return nil, errors.Join(ErrCapture, err)
	}
	for i := range devices {
		if usable(&devices[i]) && identify(&devices[i]) == id {
			if found != nil {
				return nil, ErrCapture
			}
			found = &devices[i]
		}
	}
	if found == nil {
		return nil, ErrCapture
	}
	return found, nil
}

// CaptureInterface returns nil,nil only when there is no published capture.
// Call before creating a flow or on a slow timer, never on every packet.
func CaptureInterface() (*net.Interface, error) {
	return captureInterface(captureKey, net.Interfaces)
}
