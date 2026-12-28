package physical

import (
	"golang.org/x/sys/windows"
	"math/bits"
	"net"
	"syscall"
)

func Bind(d *net.Dialer, dev *net.Interface, v4 bool) {
	d.Control = func(_, _ string, c syscall.RawConn) error {
		level, index := windows.IPPROTO_IPV6, dev.Index
		if v4 {
			level = windows.IPPROTO_IP
			index = int(bits.ReverseBytes32(uint32(index)))
		}
		var err error
		if e := c.Control(func(fd uintptr) { err = windows.SetsockoptInt(windows.Handle(fd), level, 31, index) }); e != nil {
			return e
		}
		return err
	}
}
