//go:build !windows && !linux

package nrp

import (
	"net"
	"syscall"
)

func outboundControl(net.Interface, bool) func(string, string, syscall.RawConn) error {
	return func(string, string, syscall.RawConn) error { return ErrOutboundInterface }
}
