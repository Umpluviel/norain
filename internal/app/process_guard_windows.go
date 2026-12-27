//go:build windows

package app

import (
	"encoding/binary"
	"net"
	"net/netip"
	"path/filepath"
	"strings"
	"unsafe"

	"golang.org/x/sys/windows"
)

var getOwnerTable = windows.NewLazySystemDLL("iphlpapi.dll").NewProc("GetExtendedTcpTable")

func init() { verifyProcess = windowsProcessOwner }

// Only the established, client-side loopback tuple is relevant. Windows
// returns a per-family table. Do not log, cache or export the other rows.
func socketOwner(c net.Conn) uint32 {
	from, ok := c.RemoteAddr().(*net.TCPAddr)
	if !ok {
		return 0
	}
	to, ok := c.LocalAddr().(*net.TCPAddr)
	if !ok {
		return 0
	}
	src, dst := from.AddrPort(), to.AddrPort()
	if !src.Addr().IsLoopback() || !dst.Addr().IsLoopback() || src.Addr().Unmap().BitLen() != dst.Addr().Unmap().BitLen() || src.Addr().Zone() != "" || dst.Addr().Zone() != "" {
		return 0
	}
	family := uintptr(windows.AF_INET)
	if src.Addr().Unmap().Is6() {
		family = windows.AF_INET6
	}
	if getOwnerTable.Find() != nil {
		return 0
	}
	const ownerPIDConnections = 4
	var size uint32
	for range 4 {
		if size > 16<<20 {
			return 0
		}
		buf := make([]byte, size)
		code, _, _ := getOwnerTable.Call(uintptr(unsafe.Pointer(unsafe.SliceData(buf))), uintptr(unsafe.Pointer(&size)), 0, family, ownerPIDConnections, 0)
		if code == uintptr(windows.ERROR_INSUFFICIENT_BUFFER) {
			continue
		}
		if code != 0 || size > uint32(len(buf)) {
			return 0
		}
		return matchOwner(buf[:size], src, dst)
	}
	return 0
}

// iprtrmib.h MIB_TCP[6]ROW_OWNER_PID uses network-order addresses and
// ports, but little-endian DWORDs for the state, row count and PID.
func matchOwner(buf []byte, src, dst netip.AddrPort) uint32 {
	if len(buf) < 4 {
		return 0
	}
	local, remote := src.Addr().Unmap(), dst.Addr().Unmap()
	if !local.IsLoopback() || !remote.IsLoopback() || local.BitLen() != remote.BitLen() {
		return 0
	}
	le, be := binary.LittleEndian, binary.BigEndian
	const established = 5
	stride := 24
	if local.Is6() {
		stride = 56
	}
	n := le.Uint32(buf)
	if n > uint32((len(buf)-4)/stride) {
		return 0
	}
	var id uint32
	for i := range int(n) {
		row := buf[4+i*stride : 4+(i+1)*stride]
		if stride == 24 {
			if le.Uint32(row) != established || be.Uint16(row[8:]) != src.Port() || be.Uint16(row[16:]) != dst.Port() ||
				[4]byte(row[4:8]) != local.As4() || [4]byte(row[12:16]) != remote.As4() {
				continue
			}
		} else {
			if le.Uint32(row[48:]) != established || be.Uint16(row[20:]) != src.Port() || be.Uint16(row[44:]) != dst.Port() ||
				le.Uint32(row[16:]) != 0 || le.Uint32(row[40:]) != 0 || [16]byte(row[:16]) != local.As16() || [16]byte(row[24:40]) != remote.As16() {
				continue
			}
		}
		if id != 0 {
			return 0
		}
		id = le.Uint32(row[stride-4:])
		if id <= 1 {
			return 0
		}
	}
	return id
}

func windowsProcessOwner(c net.Conn, pid int, exe string) bool {
	if pid <= 1 || socketOwner(c) != uint32(pid) {
		return false
	}
	return verifyWindowsImage(uint32(pid), exe)
}

func verifyWindowsImage(pid uint32, exe string) bool {
	h, e := windows.OpenProcess(windows.PROCESS_QUERY_LIMITED_INFORMATION|windows.SYNCHRONIZE, false, pid)
	if e != nil {
		return false
	}
	defer windows.CloseHandle(h)
	var tok windows.Token
	if windows.OpenProcessToken(h, windows.TOKEN_QUERY, &tok) != nil {
		return false
	}
	defer tok.Close()
	peer, e := tok.GetTokenUser()
	if e != nil {
		return false
	}
	self, e := windows.GetCurrentProcessToken().GetTokenUser()
	if e != nil || !self.User.Sid.Equals(peer.User.Sid) {
		return false
	}
	path := make([]uint16, 32768)
	size := uint32(len(path))
	if windows.QueryFullProcessImageName(h, 0, &path[0], &size) != nil || size >= uint32(len(path)) {
		return false
	}
	name := filepath.Base(windows.UTF16ToString(path[:size]))
	state, e := windows.WaitForSingleObject(h, 0)
	return e == nil && state == uint32(windows.WAIT_TIMEOUT) && strings.EqualFold(name, exe)
}
