package controlowner

import (
	"encoding/binary"
	"unsafe"

	"golang.org/x/sys/windows"
)

var getExtendedTCPTable = windows.NewLazySystemDLL("iphlpapi.dll").NewProc("GetExtendedTcpTable")

func listenerPID(port uint16) (int, error) {
	const ownerPIDListener = 3 // TCP_TABLE_OWNER_PID_LISTENER
	size := uint32(4096)
	for range 4 {
		buf := make([]byte, size)
		rc, _, _ := getExtendedTCPTable.Call(uintptr(unsafe.Pointer(&buf[0])), uintptr(unsafe.Pointer(&size)), 0, windows.AF_INET, ownerPIDListener, 0)
		if rc == uintptr(windows.ERROR_INSUFFICIENT_BUFFER) && size > uint32(len(buf)) && size <= 4<<20 {
			continue
		}
		if rc != 0 || size > uint32(len(buf)) {
			return 0, errOwner
		}
		id := listenerInTable(buf[:size], port)
		if id == 0 || !currentUser(id) {
			return 0, errOwner
		}
		return int(id), nil
	}
	return 0, errOwner
}

// MIB_TCPTABLE_OWNER_PID is a DWORD count and 24-byte rows. Address
// and port are in network byte order. Ignore the unused high port bytes.
func listenerInTable(table []byte, port uint16) uint32 {
	if len(table) < 4 {
		return 0
	}
	count := binary.LittleEndian.Uint32(table)
	if count > uint32((len(table)-4)/24) {
		return 0
	}
	row := table[4:]
	var pid uint32
	for range count {
		if binary.LittleEndian.Uint32(row) == 2 && binary.BigEndian.Uint16(row[8:]) == port {
			addr := binary.BigEndian.Uint32(row[4:])
			if addr == 0 {
				return 0 // A wildcard bind cannot establish a private listener.
			}
			if addr == 0x7f000001 {
				if pid != 0 {
					return 0
				}
				pid = binary.LittleEndian.Uint32(row[20:])
				if pid == 0 {
					return 0
				}
			}
		}
		row = row[24:]
	}
	return pid
}

func currentUser(pid uint32) bool {
	p, err := windows.OpenProcess(windows.PROCESS_QUERY_LIMITED_INFORMATION, false, pid)
	if err != nil {
		return false
	}
	defer windows.CloseHandle(p)
	var token windows.Token
	if windows.OpenProcessToken(p, windows.TOKEN_QUERY, &token) != nil {
		return false
	}
	defer token.Close()
	owner, err := token.GetTokenUser()
	if err != nil {
		return false
	}
	me, err := windows.GetCurrentProcessToken().GetTokenUser()
	return err == nil && me.User.Sid.Equals(owner.User.Sid)
}
