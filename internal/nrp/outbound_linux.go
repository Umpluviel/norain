package nrp

import (
	"errors"
	"golang.org/x/sys/unix"
	"net"
	"syscall"
)

func outboundControl(i net.Interface, _ bool) func(string, string, syscall.RawConn) error {
	return func(_, _ string, r syscall.RawConn) error {
		var socketErr error
		err := r.Control(func(fd uintptr) {
			socketErr = unix.SetsockoptString(int(fd), unix.SOL_SOCKET, unix.SO_BINDTODEVICE, i.Name)
		})
		return errors.Join(err, socketErr)
	}
}
