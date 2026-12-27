//go:build !windows

package nrp

import (
	"errors"
	"syscall"
)

func isPeerUnreachable(err error) bool {
	return errors.Is(err, syscall.ECONNREFUSED) || errors.Is(err, syscall.EHOSTUNREACH)
}
