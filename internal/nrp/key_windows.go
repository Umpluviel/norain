package nrp

import (
	"errors"
	"unsafe"

	"golang.org/x/sys/windows"
)

const keyStorage = "windows-dpapi-user"

func protectKey(b []byte) ([]byte, error)   { return dpapi(b, true) }
func unprotectKey(b []byte) ([]byte, error) { return dpapi(b, false) }

func dpapi(b []byte, seal bool) ([]byte, error) {
	if len(b) == 0 || len(b) > 65536 {
		return nil, errors.New("KEY_PROTECTION_FAILED")
	}
	in := windows.DataBlob{Size: uint32(len(b)), Data: &b[0]}
	var out windows.DataBlob
	var err error
	if seal {
		err = windows.CryptProtectData(&in, nil, nil, 0, nil, windows.CRYPTPROTECT_UI_FORBIDDEN, &out)
	} else {
		err = windows.CryptUnprotectData(&in, nil, nil, 0, nil, windows.CRYPTPROTECT_UI_FORBIDDEN, &out)
	}
	if err != nil {
		return nil, errors.New("KEY_PROTECTION_FAILED")
	}
	defer windows.LocalFree(windows.Handle(unsafe.Pointer(out.Data)))
	buf := unsafe.Slice(out.Data, out.Size)
	defer clear(buf)
	return append([]byte(nil), buf...), nil
}
