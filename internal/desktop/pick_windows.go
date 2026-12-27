package desktop

import (
	"path/filepath"
	"strings"
	"unicode/utf16"
	"unsafe"

	"golang.org/x/sys/windows"
)

// OPENFILENAMEW. The identity picker selects the public identity manifest,
// leaving private keys and certificates out of the file dialog filter.
type openFileName struct {
	size                           uint32
	owner, instance                uintptr
	filter, custom                 *uint16
	maxCustom, index               uint32
	file                           *uint16
	maxFile                        uint32
	fileTitle                      *uint16
	maxTitle                       uint32
	dir, title                     *uint16
	flags                          uint32
	offset, extension              uint16
	defaultExtension               *uint16
	data, hook, template, reserved uintptr
	reservedSize, flagsEx          uint32
}

func (w *window) pick(identity bool) string {
	title, mask := "选择分流配置", "TOML 配置\x00*.toml\x00\x00"
	if identity {
		title = "选择节点目录中的 identity.json"
		mask = "节点身份\x00identity.json\x00\x00"
	}
	filter := utf16.Encode([]rune(mask))
	buf := make([]uint16, 32768)
	dialog := openFileName{owner: w.hwnd, filter: &filter[0], index: 1, file: &buf[0], maxFile: uint32(len(buf)), title: wide(title), flags: 0x02000000 | 0x080000 | 0x1000 | 0x800 | 0x8 | 0x4}
	dialog.size = uint32(unsafe.Sizeof(dialog))
	ok, _, _ := windows.NewLazySystemDLL("comdlg32.dll").NewProc("GetOpenFileNameW").Call(uintptr(unsafe.Pointer(&dialog)))
	if ok == 0 {
		return ""
	}
	path := windows.UTF16ToString(buf)
	if identity {
		return filepath.Dir(path)
	}
	return path
}

func (w *window) pickFiles() []string {
	filter := utf16.Encode([]rune("全部文件\x00*.*\x00\x00"))
	buf := make([]uint16, 65536)
	dialog := openFileName{owner: w.hwnd, filter: &filter[0], index: 1, file: &buf[0], maxFile: uint32(len(buf)), title: wide("选择发送的文件，可多选"), flags: 0x80000 | 0x1000 | 0x800 | 0x200 | 0x8 | 0x4}
	dialog.size = uint32(unsafe.Sizeof(dialog))
	ok, _, _ := windows.NewLazySystemDLL("comdlg32.dll").NewProc("GetOpenFileNameW").Call(uintptr(unsafe.Pointer(&dialog)))
	if ok == 0 {
		return nil
	}
	items := strings.Split(strings.TrimRight(string(utf16.Decode(buf)), "\x00"), "\x00")
	if len(items) == 1 {
		return items
	}
	var paths []string
	for _, s := range items[1:] {
		paths = append(paths, filepath.Join(items[0], s))
	}
	return paths
}
