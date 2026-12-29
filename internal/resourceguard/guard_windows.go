package resourceguard

import (
	"errors"
	"net/netip"
	"unsafe"

	"golang.org/x/sys/windows"
)

// Global events are shared across Windows login sessions. Unlike mutex
// ownership an open handle does not require pinning a goroutine to a thread.
func reserve(key string) (func() error, error) {
	k, err := windows.UTF16PtrFromString("Global\\" + key)
	if err != nil {
		return nil, err
	}
	h, err := windows.CreateEvent(nil, 0, 0, k)
	if err != nil {
		if h != 0 {
			_ = windows.CloseHandle(h)
		}
		// A different account may own the object. Never fall back to Local.
		if errors.Is(err, windows.ERROR_ALREADY_EXISTS) {
			return nil, ErrBusy
		}
		return nil, err
	}
	return func() error { return windows.CloseHandle(h) }, nil
}

func routePrefixes() ([]netip.Prefix, error) {
	var table *windows.MibIpForwardTable2
	if err := windows.GetIpForwardTable2(windows.AF_UNSPEC, &table); err != nil {
		return nil, err
	}
	defer windows.FreeMibTable(unsafe.Pointer(table))
	return windowsPrefixes(table.Rows())
}

func windowsPrefixes(rows []windows.MibIpForwardRow2) ([]netip.Prefix, error) {
	out := make([]netip.Prefix, 0, len(rows))
	for _, row := range rows {
		r := row.DestinationPrefix
		addr := windowsIP(r.Prefix)
		if !addr.IsValid() {
			continue
		}
		p := netip.PrefixFrom(addr, int(r.PrefixLength))
		if !p.IsValid() {
			return nil, windows.ERROR_INVALID_DATA
		}
		out = append(out, p.Masked())
	}
	return out, nil
}
