package nrp

import (
	"errors"
	"golang.org/x/sys/windows"
)

func isPeerUnreachable(err error) bool {
	return errors.Is(err, windows.WSAECONNREFUSED) || errors.Is(err, windows.WSAEHOSTUNREACH)
}
