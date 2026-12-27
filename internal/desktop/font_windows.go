package desktop

import (
	_ "embed"
	"errors"
	"unsafe"
)

// Noto Sans SC is included under SIL OFL 1.1, alongside its license. Loading
// from memory is private to this process and does not install a system font.
//
//go:embed assets/NotoSansSC-VF.ttf
var desktopTypeface []byte

func loadDesktopTypeface() (uintptr, error) {
	var count uint32
	h, _, _ := gdi.NewProc("AddFontMemResourceEx").Call(uintptr(unsafe.Pointer(&desktopTypeface[0])), uintptr(len(desktopTypeface)), 0, uintptr(unsafe.Pointer(&count)))
	if h == 0 || count == 0 {
		return 0, errors.New("无法加载内置 Noto Sans SC 字体")
	}
	return h, nil
}
