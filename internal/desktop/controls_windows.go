//go:build windows

package desktop

import (
	"errors"
	"fmt"
	"runtime"
	"strings"
	"unsafe"

	"golang.org/x/sys/windows"
)

// All window operations, except posting worker results, run on the UI thread.
var (
	user32       = windows.NewLazySystemDLL("user32.dll")
	gdi          = windows.NewLazySystemDLL("gdi32.dll")
	createWindow = user32.NewProc("CreateWindowExW")
	sendMessage  = user32.NewProc("SendMessageW")
)

func wide(s string) *uint16 {
	p, _ := windows.UTF16PtrFromString(strings.ReplaceAll(s, "\x00", "�"))
	return p
}

type winClass struct {
	size, style                        uint32
	proc                               uintptr
	classExtra, windowExtra            int32
	instance, icon, cursor, background uintptr
	menu, name                         *uint16
	smallIcon                          uintptr
}
type winMsg struct {
	hwnd    uintptr
	code    uint32
	w, l    uintptr
	time    uint32
	x, y    int32
	private uint32
}
type rect struct{ left, top, right, bottom int32 }
type control struct {
	primary, navigation, field bool
	combo, hover               bool
	toggle                     bool
	placeholder                string
	list, infoSurface          bool
	navIndex                   int
	fieldArea                  rect
	hwnd                       uintptr
	onClick                    func()
	color                      uintptr
	header                     bool
}
type window struct {
	inset                              int
	railControl                        bool
	railBrush                          uintptr
	inputBrush, inputCallback          uintptr
	hwnd, instance, headerBrush, brush uintptr
	smallIcon                          uintptr
	body, bold, heading                uintptr
	dpi                                int
	busy                               bool
	onDrop                             func(uintptr)
	onClose                            func() bool
	tick                               func()
	rates                              [][2]float64
	hidden                             bool
	inTray, confirming                 bool
	taskbarCreated                     uint32
	err                                error
	children                           map[uintptr]*control
	queue                              chan func()
}

func (c *control) set(text string) {
	user32.NewProc("SetWindowTextW").Call(c.hwnd, uintptr(unsafe.Pointer(wide(text))))
}
func (c *control) text() string {
	n, _, _ := user32.NewProc("GetWindowTextLengthW").Call(c.hwnd)
	buf := make([]uint16, int(n)+1)
	user32.NewProc("GetWindowTextW").Call(c.hwnd, uintptr(unsafe.Pointer(&buf[0])), uintptr(len(buf)))
	return windows.UTF16ToString(buf)
}
func (c *control) enable(on bool) { user32.NewProc("EnableWindow").Call(c.hwnd, flag(on)) }
func (c *control) cue(s string) {
	c.placeholder = s
	user32.NewProc("InvalidateRect").Call(c.hwnd, 0, 1)
}
func flag(v bool) uintptr {
	if v {
		return 1
	}
	return 0
}
func (w *window) px(n int) int { return (n*w.dpi + 48) / 96 }
func (w *window) font(size, weight int) uintptr {
	v, _, _ := gdi.NewProc("CreateFontW").Call(uintptr(-w.px(size)), 0, 0, 0, uintptr(weight), 0, 0, 0, 1, 0, 0, 5, 0, uintptr(unsafe.Pointer(wide("Noto Sans SC"))))
	return v
}
func (w *window) add(class, text string, style, extra uintptr, x, y, width, height int, font uintptr) *control {
	if !w.railControl {
		x += w.inset
	}
	combo := class == "COMBOBOX"
	list, field := class == "LISTBOX", class == "EDIT"
	var frame rect
	if list || field {
		extra &^= 0x200
		style &^= 0x800000
		if field && style&4 == 0 {
			y -= 3
			height = 38
		}
		frame = rect{int32(w.px(x)), int32(w.px(y)), int32(w.px(x + width)), int32(w.px(y + height))}
		if field {
			x += 12
			y += 6
			width -= 24
			height -= 12
		} else {
			x += 5
			y += 4
			width -= 10
			height -= 8
			style |= 0x50
		}
	}
	if combo {
		style |= 0x210
	}
	handle, _, err := createWindow.Call(extra, uintptr(unsafe.Pointer(wide(class))), uintptr(unsafe.Pointer(wide(text))),
		0x50000000|style, uintptr(w.px(x)), uintptr(w.px(y)), uintptr(w.px(width)), uintptr(w.px(height)),
		w.hwnd, uintptr(100+len(w.children)), w.instance, 0)
	if handle == 0 && w.err == nil {
		w.err = fmt.Errorf("创建 %s 控件失败：%w", class, err)
	}
	c := &control{hwnd: handle, color: materialText}
	c.field, c.list, c.fieldArea = field, list, frame
	w.children[handle] = c
	if font != 0 {
		sendMessage.Call(handle, 0x30, font, 1)
	}
	if combo {
		w.styleInput(c, true)
	}
	if field || list {
		w.styleInput(c, false)
	}
	return c
}
func (w *window) label(s string, x, y, width, height int) *control {
	return w.add("STATIC", s, 0x80, 0, x, y, width, height, w.body)
}
func (w *window) section(s string, x, y, width int) *control {
	c := w.add("STATIC", s, 0x80, 0, x, y, width, 24, w.bold)
	c.color = materialText
	return c
}
func (w *window) edit(s string, x, y, width int, readonly bool) *control {
	return w.add("EDIT", s, 0x10080|flag(readonly)*0x800, 0, x, y, width, 30, w.body)
}
func (w *window) button(s string, x, y, width int, click func()) *control {
	c := w.add("BUTTON", s, 0x1000b, 0, x, y, width, 36, w.body)
	c.onClick = click
	c.primary = s == "公网连接" || s == "应用并启动" || s == "创建私有网络" || s == "加入发送队列"
	return c
}
func (w *window) ask(s string) bool {
	answer, _ := windows.MessageBox(windows.HWND(w.hwnd), wide(s), wide("Norain · 确认更改"), windows.MB_YESNO|windows.MB_ICONWARNING|windows.MB_DEFBUTTON2)
	return answer == 6
}
func (w *window) close() {
	if w.onClose != nil && !w.onClose() {
		return
	}
	if !w.busy {
		user32.NewProc("DestroyWindow").Call(w.hwnd)
	}
}

const workerMessage = 0x8001

func (w *window) post(fn func()) {
	w.queue <- fn
	user32.NewProc("PostMessageW").Call(w.hwnd, workerMessage, 0, 0)
}
func (w *window) process(h uintptr, msg uint32, a, b uintptr) uintptr {
	if w.inTray && msg == w.taskbarCreated {
		// Explorer restarted. Restore the UI if re-adding the icon fails.
		if !w.notify(0) {
			w.restoreTray()
		}
		return 0
	}
	switch msg {
	case 0x2c:
		// LPARAM carries a borrowed native structure, rather than a Go heap
		// address. Reinterpret its pointer-sized storage only in these Win32
		// messages; the native sender owns it for the duration of the callback.
		data := *(*unsafe.Pointer)(unsafe.Pointer(&b))
		item := (*measureItem)(data)
		if item.controlType == 3 {
			item.height = uint32(w.px(36))
			return 1
		}
		if item.controlType == 2 {
			item.height = uint32(w.px(30))
			return 1
		}
	case 0x2b:
		data := *(*unsafe.Pointer)(unsafe.Pointer(&b))
		if w.drawListItem((*drawItem)(data)) || w.drawComboItem((*drawItem)(data)) || w.drawButton((*drawItem)(data)) {
			return 1
		}
	case trayMessage:
		if w.inTray && a == 1 && (b == 0x202 || b == 0x205 || b == 0x400 || b == 0x401) {
			w.restoreTray()
		}
		return 0
	case 0x233:
		if w.onDrop != nil {
			w.onDrop(a)
		}
		return 0
	case 0x113:
		if w.tick != nil {
			w.tick()
		}
		return 0
	case 0x111: // WM_COMMAND
		if c := w.children[b]; c != nil && (a>>16 == 0 || a>>16 == 1) && c.onClick != nil {
			c.onClick()
		}
		return 0
	case 0x14: // WM_ERASEBKGND
		var r rect
		user32.NewProc("GetClientRect").Call(h, uintptr(unsafe.Pointer(&r)))
		fill := user32.NewProc("FillRect")
		fill.Call(a, uintptr(unsafe.Pointer(&r)), w.brush)
		r.bottom = int32(w.px(76))
		r.left = int32(w.px(w.inset))
		fill.Call(a, uintptr(unsafe.Pointer(&r)), w.headerBrush)
		r = rect{0, 0, int32(w.px(w.inset)), int32(w.px(728))}
		fill.Call(a, uintptr(unsafe.Pointer(&r)), w.railBrush)
		w.materialSurfaces(a)
		w.chart(a)
		return 1
	case 0x138, 0x135, 0x133, 0x134: // static, button, edit, list
		if c := w.children[b]; c != nil {
			bg, brush := uintptr(0xffffff), w.headerBrush
			var position rect
			user32.NewProc("GetWindowRect").Call(c.hwnd, uintptr(unsafe.Pointer(&position)))
			user32.NewProc("MapWindowPoints").Call(0, w.hwnd, uintptr(unsafe.Pointer(&position)), 2)
			if position.top >= int32(w.px(590)) || position.left < int32(w.px(w.inset)) {
				bg, brush = materialRail, w.railBrush
			}
			if c.header {
				bg, brush = 0xffffff, w.headerBrush
			}
			if c.field || c.list || c.infoSurface {
				_, _, ink := w.fieldColors(c)
				gdi.NewProc("SetTextColor").Call(a, ink)
				gdi.NewProc("SetBkColor").Call(a, materialInput)
				return w.inputBrush
			}
			gdi.NewProc("SetTextColor").Call(a, c.color)
			gdi.NewProc("SetBkColor").Call(a, bg)
			return brush
		}
	case workerMessage:
		select {
		case work := <-w.queue:
			work()
		default:
		}
		return 0
	case 0x10:
		w.close()
		return 0
	case 2:
		w.removeTray()
		user32.NewProc("PostQuitMessage").Call(0)
		return 0
	}
	result, _, _ := user32.NewProc("DefWindowProcW").Call(h, uintptr(msg), a, b)
	return result
}

func showWindow(caption, subtitle string, height int, build func(*window)) error {
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()
	w := &window{children: map[uintptr]*control{}, dpi: 96, queue: make(chan func(), 64)}
	user32.NewProc("SetProcessDPIAware").Call()
	if fn := user32.NewProc("GetDpiForSystem"); fn.Find() == nil {
		if dpi, _, _ := fn.Call(); dpi >= 96 {
			w.dpi = int(dpi)
		}
	}
	var area rect
	if ok, _, err := user32.NewProc("SystemParametersInfoW").Call(48, 0, uintptr(unsafe.Pointer(&area)), 0); ok == 0 {
		return err
	}
	widthPx, heightPx := int(area.right-area.left), int(area.bottom-area.top)
	w.inset = 80
	w.dpi = min(w.dpi, 96*(heightPx-58)/height, 96*(widthPx-30)/1040)
	if w.dpi < 60 {
		return errors.New("屏幕工作区太小，无法完整显示窗口")
	}
	init := [2]uint32{8, 0x20}
	if ok, _, err := windows.NewLazySystemDLL("comctl32.dll").NewProc("InitCommonControlsEx").Call(uintptr(unsafe.Pointer(&init[0]))); ok == 0 {
		return err
	}
	w.instance, _, _ = windows.NewLazySystemDLL("kernel32.dll").NewProc("GetModuleHandleW").Call(0)
	fontResource, err := loadDesktopTypeface()
	if err != nil {
		return err
	}
	defer gdi.NewProc("RemoveFontMemResourceEx").Call(fontResource)
	w.body, w.bold, w.heading = w.font(14, 400), w.font(18, 600), w.font(27, 600)
	w.headerBrush, _, _ = gdi.NewProc("CreateSolidBrush").Call(0xffffff)
	w.brush, _, _ = gdi.NewProc("CreateSolidBrush").Call(materialSurface)
	w.railBrush, _, _ = gdi.NewProc("CreateSolidBrush").Call(materialRail)
	w.inputBrush, _, _ = gdi.NewProc("CreateSolidBrush").Call(materialInput)
	defer func() {
		for _, h := range []uintptr{w.body, w.bold, w.heading, w.headerBrush, w.brush, w.railBrush, w.inputBrush} {
			gdi.NewProc("DeleteObject").Call(h)
		}
	}()
	class := winClass{instance: w.instance, name: wide("NorainClientWindow"), proc: windows.NewCallback(w.process)}
	// Resource 101 is embedded by cmd/norain-desktop. Tests and other hosts
	// can still run without it. Keep the tray handle until the window closes.
	loadIcon := func(size uintptr) uintptr {
		h, _, _ := user32.NewProc("LoadImageW").Call(w.instance, 101, 1, size, size, 0)
		return h
	}
	large, _, _ := user32.NewProc("GetSystemMetrics").Call(11) // SM_CXICON
	small, _, _ := user32.NewProc("GetSystemMetrics").Call(49) // SM_CXSMICON
	class.icon, class.smallIcon = loadIcon(large), loadIcon(small)
	w.smallIcon = class.smallIcon
	logo := loadIcon(uintptr(w.px(40)))
	defer func() {
		for _, icon := range []uintptr{class.icon, class.smallIcon, logo} {
			if icon != 0 {
				user32.NewProc("DestroyIcon").Call(icon)
			}
		}
	}()
	class.size = uint32(unsafe.Sizeof(class))
	class.cursor, _, _ = user32.NewProc("LoadCursorW").Call(0, 32512)
	if ok, _, err := user32.NewProc("RegisterClassExW").Call(uintptr(unsafe.Pointer(&class))); ok == 0 {
		return err
	}
	defer user32.NewProc("UnregisterClassW").Call(uintptr(unsafe.Pointer(class.name)), w.instance)
	const style = 0x02ca0000 // WS_CAPTION | WS_SYSMENU | WS_MINIMIZEBOX
	r := rect{right: int32(w.px(1040)), bottom: int32(w.px(height))}
	if ok, _, err := user32.NewProc("AdjustWindowRectEx").Call(uintptr(unsafe.Pointer(&r)), style, 0, 0); ok == 0 {
		return err
	}
	cx, cy := int(r.right-r.left), int(r.bottom-r.top)
	h, _, err := createWindow.Call(0, uintptr(unsafe.Pointer(class.name)), uintptr(unsafe.Pointer(wide(caption))), style,
		uintptr(int(area.left)+(widthPx-cx)/2), uintptr(int(area.top)+(heightPx-cy)/2), uintptr(cx), uintptr(cy), 0, 0, w.instance, 0)
	if h == 0 {
		return err
	}
	w.hwnd = h
	head := w.add("STATIC", caption, 0x80, 0, 28, 10, 455, 34, w.heading)
	head.header, head.color = true, materialText
	sub := w.label(subtitle, 28, 46, 488, 25)
	sub.header, sub.color = true, materialMuted
	w.railControl = true
	if logo != 0 {
		mark := w.add("STATIC", "", 0x803, 0, 20, 18, 40, 40, 0) // SS_ICON | SS_REALSIZEIMAGE
		sendMessage.Call(mark.hwnd, 0x170, logo, 0)              // STM_SETICON
	} else {
		mark := w.add("STATIC", "N", 0x1, 0, 16, 20, 48, 40, w.heading)
		mark.color = materialPrimary
	}
	w.railControl = false
	build(w)
	if w.err != nil {
		user32.NewProc("DestroyWindow").Call(w.hwnd)
		return w.err
	}
	if !w.hidden {
		user32.NewProc("ShowWindow").Call(h, 5)
	}
	user32.NewProc("UpdateWindow").Call(h)
	get, dialog := user32.NewProc("GetMessageW"), user32.NewProc("IsDialogMessageW")
	translate, dispatch := user32.NewProc("TranslateMessage"), user32.NewProc("DispatchMessageW")
	var m winMsg
	for {
		ok, _, err := get.Call(uintptr(unsafe.Pointer(&m)), 0, 0, 0)
		if int32(ok) < 0 {
			return err
		}
		if ok == 0 {
			return w.err
		}
		if m.code == 0x100 && m.w == 27 {
			w.close()
			continue
		}
		if handled, _, _ := dialog.Call(h, uintptr(unsafe.Pointer(&m))); handled == 0 {
			translate.Call(uintptr(unsafe.Pointer(&m)))
			dispatch.Call(uintptr(unsafe.Pointer(&m)))
		}
	}
}
