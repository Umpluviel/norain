package proxy

import (
	"crypto/rand"
	"golang.org/x/sys/windows/registry"
	"testing"
)

func TestPauseManualProxy(t *testing.T) {
	path := `Software\NorainProxyTest-` + rand.Text()
	k, _, err := registry.CreateKey(registry.CURRENT_USER, path, registry.ALL_ACCESS)
	if err != nil {
		t.Fatal(err)
	}
	defer registry.DeleteKey(registry.CURRENT_USER, path)
	defer k.Close()
	count := 0
	notify := func() { count++ }
	if restore, err := pauseManual(path, notify); err != nil || restore != nil {
		t.Fatal("unexpected write")
	}
	check := func(want uint64) {
		v, _, e := k.GetIntegerValue("ProxyEnable")
		if e != nil || v != want {
			t.Fatal(v, e)
		}
	}
	for _, changed := range []bool{false, true} {
		if e := k.SetStringValue("ProxyServer", "127.0.0.1:11082"); e != nil {
			t.Fatal(e)
		}
		if e := k.SetDWordValue("ProxyEnable", 1); e != nil {
			t.Fatal(e)
		}
		restore, e := pauseManual(path, notify)
		if e != nil || restore == nil {
			t.Fatal(e)
		}
		check(0)
		if changed {
			if e = k.SetStringValue("ProxyServer", "localhost:2222"); e != nil {
				t.Fatal(e)
			}
		}
		if e = restore(); e != nil {
			t.Fatal(e)
		}
		if changed {
			check(0)
		} else {
			check(1)
		}
	}
	if count != 3 {
		t.Fatal(count)
	}
}
