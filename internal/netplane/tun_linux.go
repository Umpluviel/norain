package netplane

import (
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net/netip"
	"os"
	"strings"
	"time"

	"golang.org/x/sys/unix"
)

// LinuxTUN uses a nonpersistent, exclusively owned kernel device. The kernel
// removes its addresses and routes on last close, including process exit.
type LinuxTUN struct {
	file *os.File
	mtu  int
}

func (d *LinuxTUN) Close() error { return d.file.Close() }
func (d *LinuxTUN) ReadPacket(ctx context.Context) ([]byte, error) {
	b := make([]byte, d.mtu+1)
	for {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		if err := d.file.SetReadDeadline(time.Now().Add(200 * time.Millisecond)); err != nil {
			return nil, err
		}
		n, err := d.file.Read(b)
		if errors.Is(err, os.ErrDeadlineExceeded) {
			continue
		}
		if err != nil {
			return nil, err
		}
		if n > d.mtu {
			return nil, errors.New("TUN packet larger than MTU")
		}
		return b[:n], nil
	}
}
func (d *LinuxTUN) WritePacket(ctx context.Context, b []byte) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	if len(b) == 0 || len(b) > d.mtu {
		return errors.New("invalid TUN packet length")
	}
	if err := d.file.SetWriteDeadline(time.Now().Add(time.Second)); err != nil {
		return err
	}
	n, err := d.file.Write(b)
	if err == nil && n != len(b) {
		return io.ErrShortWrite
	}
	return err
}

// addPrefix uses RTM_NEWADDR or RTM_NEWROUTE with exclusive creation. Never
// overwrite a conflicting route. Only routes attached to the new link are added.
func addPrefix(index uint32, p netip.Prefix, route bool) error {
	fd, err := unix.Socket(unix.AF_NETLINK, unix.SOCK_RAW|unix.SOCK_CLOEXEC, unix.NETLINK_ROUTE)
	if err != nil {
		return err
	}
	defer unix.Close(fd)
	if err = unix.SetsockoptTimeval(fd, unix.SOL_SOCKET, unix.SO_RCVTIMEO, &unix.Timeval{Sec: 2}); err != nil {
		return err
	}
	order := binary.NativeEndian
	b := make([]byte, 16, 96)
	family := byte(unix.AF_INET)
	if p.Addr().Is6() {
		family = unix.AF_INET6
	}
	b = append(b, family, byte(p.Bits()))
	attr := func(t uint16, v []byte) {
		b = order.AppendUint16(b, uint16(4+len(v)))
		b = order.AppendUint16(b, t)
		b = append(b, v...)
	}
	if route {
		order.PutUint16(b[4:], unix.RTM_NEWROUTE)
		b = append(b, 0, 0, unix.RT_TABLE_MAIN, unix.RTPROT_STATIC, unix.RT_SCOPE_LINK, unix.RTN_UNICAST, 0, 0, 0, 0)
		attr(unix.RTA_DST, p.Addr().AsSlice())
		attr(unix.RTA_OIF, order.AppendUint32(nil, index))
	} else {
		order.PutUint16(b[4:], unix.RTM_NEWADDR)
		b = append(b, unix.IFA_F_NODAD, 0)
		b = order.AppendUint32(b, index)
		attr(unix.IFA_LOCAL, p.Addr().AsSlice())
		attr(unix.IFA_ADDRESS, p.Addr().AsSlice())
	}
	order.PutUint32(b, uint32(len(b)))
	order.PutUint16(b[6:], unix.NLM_F_REQUEST|unix.NLM_F_ACK|unix.NLM_F_CREATE|unix.NLM_F_EXCL)
	order.PutUint32(b[8:], 1)
	if err = unix.Sendto(fd, b, 0, &unix.SockaddrNetlink{Family: unix.AF_NETLINK}); err != nil {
		return err
	}
	var reply [4096]byte
	n, from, err := unix.Recvfrom(fd, reply[:], 0)
	if err != nil {
		return err
	}
	if n < 20 || from.(*unix.SockaddrNetlink).Pid != 0 || order.Uint16(reply[4:]) != unix.NLMSG_ERROR || order.Uint32(reply[8:]) != 1 {
		return errors.New("unexpected netlink acknowledgement")
	}
	if code := int32(order.Uint32(reply[16:])); code != 0 {
		return unix.Errno(-code)
	}
	return nil
}

// OpenLinuxTUN creates a new link only. DNS requires a separate resolver
// transaction; reject requests for DNS here to avoid a partial configuration.
func OpenLinuxTUN(ctx context.Context, c TUNConfig) (*LinuxTUN, error) {
	routes, err := c.EffectiveRoutes()
	if err != nil {
		return nil, err
	}
	if len(c.Name) >= unix.IFNAMSIZ || strings.ContainsAny(c.Name, " %:\t\n") || len(c.DNS) != 0 {
		return nil, errors.New("invalid Linux interface name or separate DNS transaction required")
	}
	if err = ctx.Err(); err != nil {
		return nil, err
	}
	fd, err := unix.Open("/dev/net/tun", unix.O_RDWR|unix.O_NONBLOCK|unix.O_CLOEXEC, 0)
	if err != nil {
		return nil, fmt.Errorf("open /dev/net/tun: %w", err)
	}
	var f *os.File
	ok := false
	defer func() {
		if !ok {
			if f == nil {
				unix.Close(fd)
			} else {
				f.Close()
			}
		}
	}()
	req, err := unix.NewIfreq(c.Name)
	if err != nil {
		return nil, err
	}
	req.SetUint16(unix.IFF_TUN | unix.IFF_NO_PI | unix.IFF_TUN_EXCL)
	if err = unix.IoctlIfreq(fd, unix.TUNSETIFF, req); err != nil {
		return nil, fmt.Errorf("TUNSETIFF: %w", err)
	}
	f = os.NewFile(uintptr(fd), c.Name)
	sock, err := unix.Socket(unix.AF_INET, unix.SOCK_DGRAM|unix.SOCK_CLOEXEC, 0)
	if err != nil {
		return nil, err
	}
	defer unix.Close(sock)
	if err = unix.IoctlIfreq(sock, unix.SIOCGIFINDEX, req); err != nil {
		return nil, err
	}
	index := req.Uint32()
	req.SetUint32(uint32(c.MTU))
	if err = unix.IoctlIfreq(sock, unix.SIOCSIFMTU, req); err != nil {
		return nil, err
	}
	req.SetUint16(unix.IFF_UP)
	if err = unix.IoctlIfreq(sock, unix.SIOCSIFFLAGS, req); err != nil {
		return nil, err
	}
	for _, a := range c.Addresses {
		if err = addPrefix(index, a, false); err != nil {
			return nil, fmt.Errorf("address %s: %w", a, err)
		}
	}
	// Kernel creates connected routes when addresses are assigned.
	if c.Mode == "split" {
		routes = routes[len(c.Addresses):]
	}
	if c.Mode != "lan" {
		for _, r := range routes {
			if err = addPrefix(index, r, true); err != nil {
				return nil, fmt.Errorf("route %s: %w", r, err)
			}
		}
	}
	if err = ctx.Err(); err != nil {
		return nil, err
	}
	ok = true
	return &LinuxTUN{file: f, mtu: c.MTU}, nil
}
