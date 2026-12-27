package platform

import (
	"bytes"
	"errors"
	"slices"
	"syscall"
	"unsafe"

	"golang.org/x/sys/windows"
)

type registry struct{ key, lock, userLock windows.Handle }

func openProxy() (*registry, error) {
	name, _ := windows.UTF16PtrFromString(`Local\NorainForwardProxyOwner`)
	h, e := windows.CreateMutex(nil, false, name)
	if e != nil {
		if h != 0 {
			windows.CloseHandle(h)
		}
		return nil, ErrProxyBusy
	}
	// Retain the old session lock for older clients, and serialize the
	// same HKCU across Windows sessions using the user's SID.
	user, e := windows.GetCurrentProcessToken().GetTokenUser()
	if e != nil {
		windows.CloseHandle(h)
		return nil, e
	}
	global, _ := windows.UTF16PtrFromString("Global\\NorainForwardProxyOwner-" + user.User.Sid.String())
	g, e := windows.CreateMutex(nil, false, global)
	if e != nil {
		windows.CloseHandle(h)
		if g != 0 {
			windows.CloseHandle(g)
		}
		return nil, ErrProxyBusy
	}
	r := &registry{lock: h, userLock: g}
	sub, _ := windows.UTF16PtrFromString(`Software\Microsoft\Windows\CurrentVersion\Internet Settings`)
	if e = windows.RegOpenKeyEx(windows.HKEY_CURRENT_USER, sub, 0, windows.KEY_QUERY_VALUE|windows.KEY_SET_VALUE, &r.key); e != nil {
		windows.CloseHandle(h)
		windows.CloseHandle(g)
		return nil, e
	}
	return r, nil
}
func (r *registry) close() {
	windows.RegCloseKey(r.key)
	windows.CloseHandle(r.userLock)
	windows.CloseHandle(r.lock)
}
func (r *registry) get(key string) (*string, error) {
	name, _ := windows.UTF16PtrFromString(key)
	var kind uint32
	var b [32768]uint16
	size := uint32(len(b) * 2)
	e := windows.RegQueryValueEx(r.key, name, nil, &kind, (*byte)(unsafe.Pointer(&b[0])), &size)
	if e == windows.ERROR_FILE_NOT_FOUND {
		return nil, nil
	}
	if e != nil {
		return nil, e
	}
	var value string
	if key == "ProxyEnable" {
		if kind != windows.REG_DWORD || size != 4 || b[0] > 1 || b[1] != 0 {
			return nil, errors.New("unexpected ProxyEnable")
		}
		value = string(rune('0' + b[0]))
	} else {
		if kind != windows.REG_SZ || size < 2 || size%2 != 0 || b[size/2-1] != 0 {
			return nil, errors.New("unexpected proxy string")
		}
		value = windows.UTF16ToString(b[:size/2])
		raw, err := windows.UTF16FromString(value)
		if err != nil || !slices.Equal(raw, b[:size/2]) {
			return nil, errors.New("unexpected proxy string encoding")
		}
	}
	return &value, nil
}
func (r *registry) set(key string, value *string) error {
	name, _ := windows.UTF16PtrFromString(key)
	api := windows.NewLazySystemDLL("advapi32.dll")
	var result uintptr
	if value == nil {
		result, _, _ = api.NewProc("RegDeleteValueW").Call(uintptr(r.key), uintptr(unsafe.Pointer(name)))
		if syscall.Errno(result) == windows.ERROR_FILE_NOT_FOUND {
			return nil
		}
	} else {
		data, e := windows.UTF16FromString(*value)
		if e != nil {
			return e
		}
		kind := uintptr(windows.REG_SZ)
		if key == "ProxyEnable" {
			kind = windows.REG_DWORD
			data = []uint16{data[0] - '0', 0}
		}
		result, _, _ = api.NewProc("RegSetValueExW").Call(uintptr(r.key), uintptr(unsafe.Pointer(name)), 0, kind, uintptr(unsafe.Pointer(&data[0])), uintptr(len(data)*2))
	}
	if result != 0 {
		return syscall.Errno(result)
	}
	return nil
}
func (r *registry) refresh() error {
	proc := windows.NewLazySystemDLL("wininet.dll").NewProc("InternetSetOptionW")
	if e := proc.Find(); e != nil {
		return e
	}
	for _, option := range []uintptr{39, 37} {
		if ok, _, e := proc.Call(0, option, 0, 0); ok == 0 {
			return e
		}
	}
	return nil
}
func RecoverProxy() error {
	r, e := openProxy()
	if e != nil {
		return e
	}
	defer r.close()
	return recoveryError(rollback(r))
}

// Reading our own registry write is insufficient. Check what a fresh WinINet
// session actually selected, without sending any request or changing WinHTTP.
func (r *registry) confirm(address string) error {
	if !winInetUsesProxy(0, nil, address) {
		return ErrProxyUnconfirmed
	}
	return nil
}

func winInetUsesProxy(mode uintptr, explicit *uint16, address string) bool {
	api := windows.NewLazySystemDLL("wininet.dll")
	open, query, closeHandle := api.NewProc("InternetOpenW"), api.NewProc("InternetQueryOptionA"), api.NewProc("InternetCloseHandle")
	if open.Find() != nil || query.Find() != nil || closeHandle.Find() != nil {
		return false
	}
	agent, _ := windows.UTF16PtrFromString("Norain")
	session, _, _ := open.Call(uintptr(unsafe.Pointer(agent)), mode, uintptr(unsafe.Pointer(explicit)), 0, 0)
	if session == 0 {
		return false
	}
	defer closeHandle.Call(session)
	// INTERNET_PROXY_INFO contains two pointers into the output buffer.
	// Compare the ASCII IP:port only, without logging any user proxy settings.
	buf := new([8192]uintptr)
	base := uintptr(unsafe.Pointer(&buf[0]))
	size := uint32(unsafe.Sizeof(*buf))
	ok, _, _ := query.Call(session, 38, uintptr(unsafe.Pointer(&buf[0])), uintptr(unsafe.Pointer(&size)))
	if ok == 0 || uintptr(size) < 3*unsafe.Sizeof(buf[0]) || uintptr(size) > unsafe.Sizeof(*buf) || uint32(buf[0]) != 3 || buf[1] < base {
		return false
	}
	offset := buf[1] - base
	if offset >= uintptr(size) {
		return false
	}
	b := unsafe.Slice((*byte)(unsafe.Pointer(&buf[0])), int(size))[offset:]
	return bytes.HasPrefix(b, []byte(address+"\x00"))
}
