// Package controlowner identifies the local process listening on a Norain
// control endpoint without opening a connection or transmitting credentials.
package controlowner

import (
	"errors"
	"net/netip"
)

var errOwner = errors.New("无法确认本机控制端口属于当前用户的唯一监听进程")

// PID returns a point-in-time observation. Check it against the expected
// process before trusting a saved endpoint. A PID alone does not authenticate
// the executable or the profile using it.
func PID(addr string) (int, error) {
	ap, err := netip.ParseAddrPort(addr)
	if err != nil || ap.Addr() != netip.AddrFrom4([4]byte{127, 0, 0, 1}) || ap.Port() == 0 || ap.String() != addr {
		return 0, errors.New("本机控制地址必须为 127.0.0.1 和有效的非零端口")
	}
	return listenerPID(ap.Port())
}
