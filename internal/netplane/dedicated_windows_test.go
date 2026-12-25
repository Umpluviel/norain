package netplane

import (
	"net/netip"
	"testing"
)

func TestWindowsTUNDedicatedGuard(t *testing.T) {
	_, c := winFixture()
	c.Name = "norain-lab"
	if err := ValidateDedicatedTUN(c, []string{"other"}, []netip.Prefix{netip.MustParsePrefix("0.0.0.0/0"), netip.MustParsePrefix("::/0")}); err != nil {
		t.Fatal(err)
	}
	if ValidateDedicatedTUN(c, []string{"NORAIN-lab"}, nil) == nil {
		t.Fatal("alias collision")
	}
	for _, route := range []string{"10.9.0.4/32", "10.10.0.0/16", "fd09::/64", "fd10::1/128"} {
		if ValidateDedicatedTUN(c, nil, []netip.Prefix{netip.MustParsePrefix(route)}) == nil {
			t.Fatal("overlap", route)
		}
	}
	c.Routes = []netip.Prefix{netip.MustParsePrefix("192.0.2.0/24")}
	if ValidateDedicatedTUN(c, nil, nil) == nil {
		t.Fatal("public route")
	}
	c.Mode = "global"
	c.Routes = nil
	if ValidateDedicatedTUN(c, nil, nil) == nil {
		t.Fatal("global route")
	}
}
