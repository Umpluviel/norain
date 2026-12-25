//go:build linux

package app

import (
	"encoding/binary"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"strconv"
	"syscall"

	"golang.org/x/sys/unix"
)

func init() { verifyProcess = linuxProcessOwner }

// The diagnostic query names a single connection in the local network
// namespace. Never request a socket dump or scan the process list.
func clientInode(src, dst netip.AddrPort) (uint32, bool) {
	src = netip.AddrPortFrom(src.Addr().Unmap(), src.Port())
	dst = netip.AddrPortFrom(dst.Addr().Unmap(), dst.Port())
	if !src.Addr().IsLoopback() || !dst.Addr().IsLoopback() || src.Addr().BitLen() != dst.Addr().BitLen() {
		return 0, false
	}
	fd, err := unix.Socket(unix.AF_NETLINK, unix.SOCK_RAW|unix.SOCK_CLOEXEC, unix.NETLINK_SOCK_DIAG)
	if err != nil {
		return 0, false
	}
	defer unix.Close(fd)
	if unix.SetsockoptTimeval(fd, unix.SOL_SOCKET, unix.SO_RCVTIMEO, &unix.Timeval{Usec: 250000}) != nil {
		return 0, false
	}
	// nlmsghdr + inet_diag_req_v2, matching both endpoints and wildcard cookie.
	const familyQuery = 20
	var req [72]byte
	native := binary.NativeEndian
	native.PutUint32(req[:], uint32(len(req)))
	native.PutUint16(req[4:], familyQuery)
	native.PutUint16(req[6:], unix.NLM_F_REQUEST)
	native.PutUint32(req[8:], 1)
	req[16] = unix.AF_INET
	if src.Addr().Is6() {
		req[16] = unix.AF_INET6
	}
	req[17] = unix.IPPROTO_TCP
	native.PutUint32(req[20:], 2) // TCP_ESTABLISHED
	binary.BigEndian.PutUint16(req[24:], src.Port())
	binary.BigEndian.PutUint16(req[26:], dst.Port())
	copy(req[28:44], src.Addr().AsSlice())
	copy(req[44:60], dst.Addr().AsSlice())
	for i := 64; i < 72; i++ {
		req[i] = 255
	}
	if unix.Sendto(fd, req[:], 0, &unix.SockaddrNetlink{Family: unix.AF_NETLINK}) != nil {
		return 0, false
	}
	var data [4096]byte
	n, peer, err := unix.Recvfrom(fd, data[:], 0)
	nl, ok := peer.(*unix.SockaddrNetlink)
	if err != nil || !ok || nl.Pid != 0 || n < 88 || native.Uint32(data[:]) < 88 || native.Uint16(data[4:]) != familyQuery || native.Uint32(data[8:]) != 1 {
		return 0, false
	}
	msg := data[16:n]
	if msg[0] != req[16] || msg[1] != 1 || [36]byte(msg[4:40]) != [36]byte(req[24:60]) || native.Uint32(msg[64:68]) != uint32(os.Geteuid()) {
		return 0, false
	}
	ino := native.Uint32(msg[68:])
	return ino, ino != 0
}

func linuxProcessOwner(c net.Conn, pid int, exe string) bool {
	from, ok := c.RemoteAddr().(*net.TCPAddr)
	if !ok {
		return false
	}
	to, ok := c.LocalAddr().(*net.TCPAddr)
	if !ok {
		return false
	}
	base := "/proc/" + strconv.Itoa(pid)
	info, err := os.Stat(base)
	if err != nil || info.Sys().(*syscall.Stat_t).Uid != uint32(os.Geteuid()) {
		return false
	}
	path, err := os.Readlink(base + "/exe")
	if err != nil || filepath.Base(path) != exe {
		return false
	}
	inode, ok := clientInode(from.AddrPort(), to.AddrPort())
	if !ok {
		return false
	}
	// Inspect only the specified same-user process's fd metadata. Do not read
	// the targets of non-socket descriptors, environment or command line.
	dir, err := os.Open(base + "/fd")
	if err != nil {
		return false
	}
	defer dir.Close()
	for range 64 {
		entries, err := dir.ReadDir(64)
		for _, e := range entries {
			st, err := os.Stat(base + "/fd/" + e.Name())
			if err == nil && st.Mode()&os.ModeSocket != 0 && st.Sys().(*syscall.Stat_t).Ino == uint64(inode) {
				after, err := os.Readlink(base + "/exe")
				return err == nil && path == after
			}
		}
		if err != nil {
			break
		}
	}
	return false
}
