package desktop

import (
	"strings"
	"testing"
	"unsafe"

	"golang.org/x/sys/windows"
)

func TestMaterialTypefaceAndFieldContract(t *testing.T) {
	err := native(initial(t.TempDir(), ""), func(ui *widgets) {
		defer ui.w.close()
		w := ui.w
		dc, _, _ := user32.NewProc("GetDC").Call(w.hwnd)
		defer user32.NewProc("ReleaseDC").Call(w.hwnd, dc)
		old, _, _ := gdi.NewProc("SelectObject").Call(dc, w.body)
		buf := make([]uint16, 128)
		gdi.NewProc("GetTextFaceW").Call(dc, uintptr(len(buf)), uintptr(unsafe.Pointer(&buf[0])))
		gdi.NewProc("SelectObject").Call(dc, old)
		if face := windows.UTF16ToString(buf); !strings.HasPrefix(face, "Noto Sans SC") {
			t.Errorf("font fallback: %q", face)
		}
		for _, key := range []string{"protocol", "outboundInterface"} {
			c := ui.inputs[key]
			if !c.combo {
				t.Errorf("unstyled dropdown %s", key)
			}
			height, _, _ := sendMessage.Call(c.hwnd, 0x154, ^uintptr(0), 0)
			if height < uintptr(w.px(30)) {
				t.Errorf("small selection surface %s: %d", key, height)
			}
		}
		h := ui.inputs["protocol"].hwnd
		sendMessage.Call(h, 0x14e, 1, 0)
		if got := ui.inputs["protocol"].text(); got != protocols[1] {
			t.Errorf("dropdown semantics lost: %q", got)
		}
		sendMessage.Call(h, 0x14e, 0, 0)
		for _, key := range []string{"home", "locator", "endpoint", "listen", "allow", "config"} {
			c := ui.inputs[key]
			if !c.field || c.fieldArea.bottom-c.fieldArea.top < int32(w.px(37)) {
				t.Errorf("unstyled input %s", key)
			}
		}
	})
	if err != nil {
		t.Fatal(err)
	}
}
