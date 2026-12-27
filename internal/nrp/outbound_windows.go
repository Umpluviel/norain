package nrp

import (
	"errors"
	"golang.org/x/sys/windows"
	"math/bits"
	"net"
	"syscall"
)

func outboundControl(i net.Interface, ipv6 bool) func(string, string, syscall.RawConn) error {
	return func(_, _ string, r syscall.RawConn) error {
		level, index := windows.IPPROTO_IP, int(bits.ReverseBytes32(uint32(i.Index)))
		if ipv6 {
			level, index = windows.IPPROTO_IPV6, i.Index
		}
		var socketErr error
		err := r.Control(func(fd uintptr) { socketErr = windows.SetsockoptInt(windows.Handle(fd), level, 31, index) })
		return errors.Join(err, socketErr)
	}
}
