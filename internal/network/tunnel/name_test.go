package tunnel

import (
	"runtime"
	"testing"
)

func TestInterfaceName(t *testing.T) {
	if InterfaceName != "norain3" {
		t.Fatal(InterfaceName)
	}
	for _, v := range []string{"norain3", "mesh_1", "组网-3"} {
		if err := ValidateName(v); err != nil {
			t.Fatal(err)
		}
	}
	for _, v := range []string{"", " x", "-bad", "a/b", "x\n", "foo:bar", "x\x00x", "abcdefghijklmnopqrstuvwxyz1234567"} {
		if ValidateName(v) == nil {
			t.Fatal(v)
		}
	}
	if (ValidateName("Office LAN") == nil) != (runtime.GOOS == "windows") {
		t.Fatal("platform name rule")
	}
}
