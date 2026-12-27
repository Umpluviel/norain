package desktop

import (
	"unicode/utf16"
	"unsafe"

	"golang.org/x/sys/windows"
)

func (w *window) profileDialog(kind string) string {
	title, method, mask := "选择 TOML 配置", "GetOpenFileNameW", "TOML 配置\x00*.toml\x00\x00"
	flags := uint32(0x02000000 | 0x080000 | 0x1000 | 0x800 | 0x8 | 0x4)
	buf := make([]uint16, 32768)
	var ext *uint16
	switch kind {
	case "ca":
		title, mask = "选择独立 CA 证书", "PEM 证书\x00*.pem;*.crt;*.cer\x00\x00"
	case "profile":
		title = "选择代理配置"
	case "save":
		title, method = "保存到新的 TOML 文件（不覆盖原文件）", "GetSaveFileNameW"
		flags = flags&^0x1000 | 0x10000
		ext = wide("toml")
		copy(buf, utf16.Encode([]rune("norain3-routing.toml")))
	}
	filter := utf16.Encode([]rune(mask))
	dialog := openFileName{owner: w.hwnd, filter: &filter[0], index: 1, file: &buf[0], maxFile: uint32(len(buf)), title: wide(title), flags: flags, defaultExtension: ext}
	dialog.size = uint32(unsafe.Sizeof(dialog))
	ok, _, _ := windows.NewLazySystemDLL("comdlg32.dll").NewProc(method).Call(uintptr(unsafe.Pointer(&dialog)))
	if ok == 0 {
		return ""
	}
	return windows.UTF16ToString(buf)
}
