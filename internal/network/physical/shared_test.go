package physical

import (
	"net/netip"
	"testing"
)

func TestSharedAddressesAreNotUnderlay(t *testing.T) {
	for _, addr := range []string{"198.19.0.0", "198.19.17.2", "198.19.255.255", "::ffff:198.19.7.5"} {
		if Underlay(netip.MustParseAddr(addr)) {
			t.Errorf("shared adapter accepted as underlay: %s", addr)
		}
	}
	for _, addr := range []string{"198.18.255.254", "198.20.0.1", "192.168.1.1"} {
		if !Underlay(netip.MustParseAddr(addr)) {
			t.Errorf("unrelated address denied as underlay: %s", addr)
		}
	}
}
