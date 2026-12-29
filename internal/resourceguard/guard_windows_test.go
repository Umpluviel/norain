package resourceguard

import (
	"errors"
	"net/netip"
	"slices"
	"testing"
	"unsafe"

	"golang.org/x/sys/windows"
)

func TestInaccessibleGlobalLease(t *testing.T) {
	// An empty DACL emulates a named object that this account cannot reopen.
	key := isolatedKey()
	sd, err := windows.SecurityDescriptorFromString("D:")
	if err != nil {
		t.Fatal(err)
	}
	sa := windows.SecurityAttributes{SecurityDescriptor: sd}
	sa.Length = uint32(unsafe.Sizeof(sa))
	name, err := windows.UTF16PtrFromString("Global\\" + key)
	if err != nil {
		t.Fatal(err)
	}
	h, err := windows.CreateEvent(&sa, 0, 0, name)
	if err != nil {
		t.Fatal(err)
	}
	defer windows.CloseHandle(h)
	if _, err = acquire(key, "other", noConflict); !errors.Is(err, windows.ERROR_ACCESS_DENIED) {
		t.Fatalf("expected access denied and no session-local fallback, got %v", err)
	}
}

func TestWindowsRouteFormat(t *testing.T) {
	rows := make([]windows.MibIpForwardRow2, 2)
	rows[0].DestinationPrefix.PrefixLength = 24
	rows[0].DestinationPrefix.Prefix.Family = windows.AF_INET
	rows[0].DestinationPrefix.Prefix.Data[0] = 0x0100420A
	rows[1].DestinationPrefix.PrefixLength = 128
	rows[1].DestinationPrefix.Prefix.Family = windows.AF_INET6
	rows[1].DestinationPrefix.Prefix.Data = [6]uint32{0, 0x6f6e66fd, 0x6e696172, 0, 0x01000000, 0}
	got, err := windowsPrefixes(rows)
	want := []netip.Prefix{netip.MustParsePrefix("10.66.0.0/24"), netip.MustParsePrefix("fd66:6e6f:7261:696e::1/128")}
	if err != nil || !slices.Equal(got, want) {
		t.Fatal(got, err)
	}
	rows[0].DestinationPrefix.PrefixLength = 40
	if _, err := windowsPrefixes(rows); err == nil {
		t.Fatal("accepted malformed prefix length")
	}
}
