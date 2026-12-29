package resourceguard

import (
	"net/netip"
	"syscall"

	"golang.org/x/sys/unix"
)

// Linux abstract UNIX sockets are scoped by network namespace and ignore
// UID, mount namespaces and environment paths. Never listen on this socket.
func reserve(key string) (func() error, error) {
	fd, err := unix.Socket(unix.AF_UNIX, unix.SOCK_STREAM|unix.SOCK_CLOEXEC, 0)
	if err != nil {
		return nil, err
	}
	if err = unix.Bind(fd, &unix.SockaddrUnix{Name: "@" + key}); err != nil {
		_ = unix.Close(fd)
		if err == unix.EADDRINUSE {
			return nil, ErrBusy
		}
		return nil, err
	}
	return func() error { return unix.Close(fd) }, nil
}

func routePrefixes() ([]netip.Prefix, error) {
	raw, err := syscall.NetlinkRIB(unix.RTM_GETROUTE, unix.AF_UNSPEC)
	if err != nil {
		return nil, err
	}
	msgs, err := syscall.ParseNetlinkMessage(raw)
	if err != nil {
		return nil, err
	}
	return linuxPrefixes(msgs)
}

func linuxPrefixes(msgs []syscall.NetlinkMessage) ([]netip.Prefix, error) {
	var out []netip.Prefix
	for _, m := range msgs {
		if m.Header.Flags&unix.NLM_F_DUMP_INTR != 0 {
			return nil, unix.EINTR
		}
		if m.Header.Type != unix.RTM_NEWROUTE {
			continue
		}
		if len(m.Data) < unix.SizeofRtMsg {
			return nil, unix.EINVAL
		}
		// First bytes of struct rtmsg are rtm_family and rtm_dst_len.
		family, bits := m.Data[0], int(m.Data[1])
		if (family != unix.AF_INET && family != unix.AF_INET6) || bits == 0 {
			continue
		}
		attrs, err := syscall.ParseNetlinkRouteAttr(&m)
		if err != nil {
			return nil, err
		}
		for _, a := range attrs {
			if a.Attr.Type != unix.RTA_DST {
				continue
			}
			ip, ok := netip.AddrFromSlice(a.Value)
			if !ok || ip.Is4() != (family == unix.AF_INET) || bits > ip.BitLen() {
				return nil, unix.EINVAL
			}
			out = append(out, netip.PrefixFrom(ip, bits).Masked())
		}
	}
	return out, nil
}
