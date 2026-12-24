//go:build windows && (norain_setup || norain_settings)

package main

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
	hwnd    uintptr
	onClick func()
	color   uintptr
	header  bool
}
type window struct {
	hwnd, instance, headerBrush, brush uintptr
	body, bold, heading                uintptr
	dpi                                int
	busy                               bool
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
func flag(v bool) uintptr {
	if v {
		return 1
	}
	return 0
}
func (c *control) checked() bool { v, _, _ := sendMessage.Call(c.hwnd, 0xf0, 0, 0); return v == 1 }
func (c *control) tick(v bool)   { sendMessage.Call(c.hwnd, 0xf1, flag(v), 0) }
func (c *control) percent(n int) { sendMessage.Call(c.hwnd, 0x402, uintptr(n), 0) }
func (w *window) px(n int) int   { return (n*w.dpi + 48) / 96 }
func (w *window) font(size, weight int) uintptr {
	v, _, _ := gdi.NewProc("CreateFontW").Call(uintptr(-w.px(size)), 0, 0, 0, uintptr(weight), 0, 0, 0, 1, 0, 0, 5, 0, uintptr(unsafe.Pointer(wide("Microsoft YaHei UI"))))
	return v
}
func (w *window) add(class, text string, style, extra uintptr, x, y, width, height int, font uintptr) *control {
	handle, _, err := createWindow.Call(extra, uintptr(unsafe.Pointer(wide(class))), uintptr(unsafe.Pointer(wide(text))),
		0x50000000|style, uintptr(w.px(x)), uintptr(w.px(y)), uintptr(w.px(width)), uintptr(w.px(height)),
		w.hwnd, uintptr(100+len(w.children)), w.instance, 0)
	if handle == 0 && w.err == nil {
		w.err = fmt.Errorf("创建 %s 控件失败：%w", class, err)
	}
	c := &control{hwnd: handle, color: 0x584838}
	w.children[handle] = c
	if font != 0 {
		sendMessage.Call(handle, 0x30, font, 1)
	}
	return c
}
func (w *window) label(s string, x, y, width, height int) *control {
	return w.add("STATIC", s, 0x80, 0, x, y, width, height, w.body)
}
func (w *window) section(s string, x, y, width int) *control {
	c := w.add("STATIC", s, 0x80, 0, x, y, width, 24, w.bold)
	c.color = 0x6a5010
	return c
}
func (w *window) edit(s string, x, y, width int, readonly bool) *control {
	return w.add("EDIT", s, 0x10080|flag(readonly)*0x800, 0x200, x, y, width, 30, w.body)
}
func (w *window) check(s string, x, y, width int) *control {
	return w.add("BUTTON", s, 0x10003, 0, x, y, width, 26, w.body)
}
func (w *window) button(s string, x, y, width int, click func()) *control {
	c := w.add("BUTTON", s, 0x10000, 0, x, y, width, 36, w.body)
	c.onClick = click
	return c
}
func (w *window) progress(x, y, width int) *control {
	c := w.add("msctls_progress32", "", 1, 0, x, y, width, 10, 0)
	sendMessage.Call(c.hwnd, 0x409, 0, 0x957d00)
	return c
}
func (w *window) ask(s string) bool {
	answer, _ := windows.MessageBox(windows.HWND(w.hwnd), wide(s), wide("Norain · 确认更改"), windows.MB_YESNO|windows.MB_ICONWARNING|windows.MB_DEFBUTTON2)
	return answer == 6
}
func (w *window) error(s string) {
	windows.MessageBox(windows.HWND(w.hwnd), wide(s), wide("Norain"), windows.MB_OK|windows.MB_ICONERROR)
}
func (w *window) close() {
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
	switch msg {
	case 0x111: // WM_COMMAND
		if c := w.children[b]; c != nil && a>>16 == 0 && c.onClick != nil && !w.busy {
			c.onClick()
		}
		return 0
	case 0x14: // WM_ERASEBKGND
		var r rect
		user32.NewProc("GetClientRect").Call(h, uintptr(unsafe.Pointer(&r)))
		fill := user32.NewProc("FillRect")
		fill.Call(a, uintptr(unsafe.Pointer(&r)), w.brush)
		r.bottom = int32(w.px(78))
		fill.Call(a, uintptr(unsafe.Pointer(&r)), w.headerBrush)
		return 1
	case 0x138, 0x135: // WM_CTLCOLORSTATIC, WM_CTLCOLORBTN
		if c := w.children[b]; c != nil {
			bg, brush := uintptr(0xffffff), w.brush
			if c.header {
				bg, brush = 0x49331a, w.headerBrush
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
	w.dpi = min(w.dpi, 96*(heightPx-58)/height, 96*(widthPx-30)/620)
	if w.dpi < 60 {
		return errors.New("屏幕工作区太小，无法完整显示窗口")
	}
	init := [2]uint32{8, 0x20}
	if ok, _, err := windows.NewLazySystemDLL("comctl32.dll").NewProc("InitCommonControlsEx").Call(uintptr(unsafe.Pointer(&init[0]))); ok == 0 {
		return err
	}
	w.instance, _, _ = windows.NewLazySystemDLL("kernel32.dll").NewProc("GetModuleHandleW").Call(0)
	w.body, w.bold, w.heading = w.font(16, 400), w.font(17, 650), w.font(24, 650)
	w.headerBrush, _, _ = gdi.NewProc("CreateSolidBrush").Call(0x49331a)
	w.brush, _, _ = gdi.NewProc("CreateSolidBrush").Call(0xffffff)
	defer func() {
		for _, h := range []uintptr{w.body, w.bold, w.heading, w.headerBrush, w.brush} {
			gdi.NewProc("DeleteObject").Call(h)
		}
	}()
	class := winClass{instance: w.instance, name: wide("NorainDesktopWindow"), proc: windows.NewCallback(w.process)}
	class.size = uint32(unsafe.Sizeof(class))
	class.cursor, _, _ = user32.NewProc("LoadCursorW").Call(0, 32512)
	if ok, _, err := user32.NewProc("RegisterClassExW").Call(uintptr(unsafe.Pointer(&class))); ok == 0 {
		return err
	}
	defer user32.NewProc("UnregisterClassW").Call(uintptr(unsafe.Pointer(class.name)), w.instance)
	const style = 0x00ca0000 // WS_CAPTION | WS_SYSMENU | WS_MINIMIZEBOX
	r := rect{right: int32(w.px(620)), bottom: int32(w.px(height))}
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
	head := w.add("STATIC", caption, 0x80, 0, 28, 10, 564, 34, w.heading)
	head.header, head.color = true, 0xffffff
	sub := w.label(subtitle, 28, 46, 564, 25)
	sub.header, sub.color = true, 0xeee1a0
	build(w)
	if w.err != nil {
		w.close()
		return w.err
	}
	user32.NewProc("ShowWindow").Call(h, 5)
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
			return nil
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
