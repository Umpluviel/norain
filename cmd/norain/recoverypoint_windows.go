package main

import (
	"golang.org/x/sys/windows"
	"unsafe"
)

func privateDirectory(dest string) error {
	token, err := windows.GetCurrentProcessToken().GetTokenUser()
	if err != nil {
		return err
	}
	sd, err := windows.SecurityDescriptorFromString("D:P(A;OICI;FA;;;" + token.User.Sid.String() + ")(A;OICI;FA;;;SY)")
	if err != nil {
		return err
	}
	sa := windows.SecurityAttributes{SecurityDescriptor: sd}
	sa.Length = uint32(unsafe.Sizeof(sa))
	path, err := windows.UTF16PtrFromString(dest)
	if err != nil {
		return err
	}
	return windows.CreateDirectory(path, &sa)
}

// File contents have already been flushed. Windows has no portable fsync
// for a directory opened by a non-administrator.
func syncPoint(string) error { return nil }
