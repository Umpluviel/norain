package physical

import (
	"golang.org/x/sys/unix"
	"net"
	"syscall"
)

func Bind(d *net.Dialer, dev *net.Interface, _ bool) {
	d.Control = func(_, _ string, c syscall.RawConn) error {
		var err error
		if e := c.Control(func(fd uintptr) { err = unix.BindToDevice(int(fd), dev.Name) }); e != nil {
			return e
		}
		return err
	}
}
