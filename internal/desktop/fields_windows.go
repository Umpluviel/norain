package desktop

import (
	"unsafe"

	"golang.org/x/sys/windows"
)

var comctl = windows.NewLazySystemDLL("comctl32.dll")

const materialInput = 0xf9f4f1 // #F1F4F9

type paintState struct {
	dc              uintptr
	erase           int32
	area            rect
	restore, update int32
	reserved        [32]byte
}
type mouseTrack struct {
	size, flags uint32
	hwnd        uintptr
	hoverTime   uint32
}
type measureItem struct {
	controlType, controlID, itemID, width, height uint32
	data                                          uintptr
}

func (w *window) styleInput(c *control, combo bool) {
	c.combo = combo
	if w.inputCallback == 0 {
		w.inputCallback = windows.NewCallback(func(h uintptr, msg uint32, a, b, id, data uintptr) uintptr { return w.inputMessage(h, msg, a, b) })
	}
	if ok, _, err := comctl.NewProc("SetWindowSubclass").Call(c.hwnd, w.inputCallback, 1, 0); ok == 0 && w.err == nil {
		w.err = err
	}
	if combo {
		sendMessage.Call(c.hwnd, 0x153, ^uintptr(0), uintptr(w.px(32)))
		sendMessage.Call(c.hwnd, 0x153, 0, uintptr(w.px(36)))
	}
}

func (w *window) invalidateField(c *control) {
	user32.NewProc("InvalidateRect").Call(c.hwnd, 0, 1)
	if c.field || c.list || c.infoSurface {
		user32.NewProc("InvalidateRect").Call(w.hwnd, uintptr(unsafe.Pointer(&c.fieldArea)), 1)
	}
}

func (w *window) drawListItem(item *drawItem) bool {
	c := w.children[item.hwnd]
	if c == nil || !c.list || item.controlType != 2 {
		return false
	}
	fill, ink := uintptr(materialInput), uintptr(materialText)
	if item.state&1 != 0 {
		fill, ink = materialSelected, 0x491e04
	}
	w.round(item.dc, item.area, fill, fill, 8)
	label := ""
	if item.itemID != 0xffffffff {
		n, _, _ := sendMessage.Call(c.hwnd, 0x18a, uintptr(item.itemID), 0)
		if int64(n) >= 0 && n < 65536 {
			buf := make([]uint16, n+1)
			sendMessage.Call(c.hwnd, 0x189, uintptr(item.itemID), uintptr(unsafe.Pointer(&buf[0])))
			label = windows.UTF16ToString(buf)
		}
	}
	r := item.area
	r.left += int32(w.px(10))
	r.right -= int32(w.px(8))
	old, _, _ := gdi.NewProc("SelectObject").Call(item.dc, w.body)
	gdi.NewProc("SetBkMode").Call(item.dc, 1)
	gdi.NewProc("SetTextColor").Call(item.dc, ink)
	user32.NewProc("DrawTextW").Call(item.dc, uintptr(unsafe.Pointer(wide(label))), ^uintptr(0), uintptr(unsafe.Pointer(&r)), 0x8824)
	gdi.NewProc("SelectObject").Call(item.dc, old)
	return true
}

func (w *window) inputMessage(h uintptr, msg uint32, a, b uintptr) uintptr {
	c := w.children[h]
	def := func() uintptr { v, _, _ := comctl.NewProc("DefSubclassProc").Call(h, uintptr(msg), a, b); return v }
	if c == nil {
		return def()
	}
	switch msg {
	case 0x200: // hover
		if !c.hover {
			c.hover = true
			w.invalidateField(c)
			track := mouseTrack{flags: 2, hwnd: h}
			track.size = uint32(unsafe.Sizeof(track))
			user32.NewProc("TrackMouseEvent").Call(uintptr(unsafe.Pointer(&track)))
		}
	case 0x2a3:
		c.hover = false
		w.invalidateField(c)
	case 0x7, 0x8, 0xa, 0x14e, 0x14f, 0x143, 0x14b:
		result := def()
		w.invalidateField(c)
		return result
	case 0x85: // native combo non-client border
		if c.combo {
			return 0
		}
	case 0x14:
		if c.combo || c.toggle {
			return 1
		}
	case 0xf1, 0xf3, 0x128: // BM_SETCHECK, BM_SETSTATE, WM_UPDATEUISTATE
		if c.toggle {
			result := def()
			w.invalidateField(c)
			return result
		}
	case 0xf:
		if c.combo || c.toggle {
			var ps paintState
			dc, _, _ := user32.NewProc("BeginPaint").Call(h, uintptr(unsafe.Pointer(&ps)))
			w.paintSelector(c, dc)
			user32.NewProc("EndPaint").Call(h, uintptr(unsafe.Pointer(&ps)))
			return 0
		}
		if c.placeholder != "" {
			result := def()
			focus, _, _ := user32.NewProc("GetFocus").Call()
			if focus != h && c.text() == "" {
				dc, _, _ := user32.NewProc("GetDC").Call(h)
				var r rect
				user32.NewProc("GetClientRect").Call(h, uintptr(unsafe.Pointer(&r)))
				w.inputCaption(dc, r, c.placeholder, materialMuted)
				user32.NewProc("ReleaseDC").Call(h, dc)
			}
			return result
		}
	case 0x318: // WM_PRINTCLIENT
		if c.combo || c.toggle {
			w.paintSelector(c, a)
			return 0
		}
	}
	return def()
}

func (w *window) inputCaption(dc uintptr, r rect, label string, ink uintptr) {
	old, _, _ := gdi.NewProc("SelectObject").Call(dc, w.body)
	gdi.NewProc("SetBkMode").Call(dc, 1)
	gdi.NewProc("SetTextColor").Call(dc, ink)
	user32.NewProc("DrawTextW").Call(dc, uintptr(unsafe.Pointer(wide(label))), ^uintptr(0), uintptr(unsafe.Pointer(&r)), 0x8824)
	gdi.NewProc("SelectObject").Call(dc, old)
}

// The native auto-checkbox retains keyboard and accessibility behavior.
// Read its actual state so mouse, Space and programmatic checks stay in sync.
func (w *window) paintSelector(c *control, dc uintptr) {
	if !c.toggle {
		w.paintCombo(c, dc)
		return
	}
	var r rect
	user32.NewProc("GetClientRect").Call(c.hwnd, uintptr(unsafe.Pointer(&r)))
	user32.NewProc("FillRect").Call(dc, uintptr(unsafe.Pointer(&r)), w.headerBrush)
	state, _, _ := sendMessage.Call(c.hwnd, 0xf2, 0, 0)
	enabled, _, _ := user32.NewProc("IsWindowEnabled").Call(c.hwnd)
	track, edge, knob, ink := uintptr(0xeee8e3), uintptr(0x80766e), uintptr(0x786b61), uintptr(materialText)
	x, size := 13, 14
	if state&1 != 0 {
		track, edge, knob = materialPrimary, materialPrimary, 0xffffff
		x, size = 33, 18
	}
	if enabled == 0 {
		track, edge, knob, ink = 0xf1edea, 0xe5dfd9, 0xb7ada5, 0x918d89
	}
	if enabled != 0 && (state&8 != 0 || c.hover) {
		border := uintptr(materialInput)
		if state&8 != 0 {
			border = materialPrimary
		}
		w.round(dc, r, materialInput, border, 16)
	}
	p := func(n int) int32 { return int32(w.px(n)) }
	cy := r.bottom / 2
	w.round(dc, rect{p(2), cy - p(12), p(44), cy + p(12)}, track, edge, 24)
	if state&4 != 0 {
		size = 20
	}
	d := p(size / 2)
	w.round(dc, rect{p(x) - d, cy - d, p(x) + d, cy + d}, knob, knob, size)
	r.left = p(55)
	w.inputCaption(dc, r, c.text(), ink)
}

func (w *window) fieldColors(c *control) (uintptr, uintptr, uintptr) {
	fill, border, ink := uintptr(materialInput), uintptr(materialOutline), uintptr(materialText)
	enabled, _, _ := user32.NewProc("IsWindowEnabled").Call(c.hwnd)
	focus, _, _ := user32.NewProc("GetFocus").Call()
	if enabled == 0 {
		ink = 0x928f89
		fill = 0xf1edea
		border = fill
	} else if focus == c.hwnd {
		border = materialPrimary
	} else if c.hover {
		border = 0x80776f
	}
	return fill, border, ink
}

func (w *window) paintCombo(c *control, dc uintptr) {
	var r rect
	user32.NewProc("GetClientRect").Call(c.hwnd, uintptr(unsafe.Pointer(&r)))
	fill, border, ink := w.fieldColors(c)
	// The native combo still handles hit testing, keyboard selection and its
	// accessible list; its closed surface and arrow are painted consistently.
	user32.NewProc("FillRect").Call(dc, uintptr(unsafe.Pointer(&r)), w.headerBrush)
	r.right--
	r.bottom--
	w.round(dc, r, fill, border, 12)
	text := r
	text.left += int32(w.px(12))
	text.right -= int32(w.px(34))
	old, _, _ := gdi.NewProc("SelectObject").Call(dc, w.body)
	gdi.NewProc("SetBkMode").Call(dc, 1)
	gdi.NewProc("SetTextColor").Call(dc, ink)
	label := c.text()
	user32.NewProc("DrawTextW").Call(dc, uintptr(unsafe.Pointer(wide(label))), ^uintptr(0), uintptr(unsafe.Pointer(&text)), 0x8824)
	gdi.NewProc("SelectObject").Call(dc, old)
	pen, _, _ := gdi.NewProc("CreatePen").Call(0, uintptr(w.px(2)), ink)
	prev, _, _ := gdi.NewProc("SelectObject").Call(dc, pen)
	x, y := int(r.right)-w.px(21), int(r.bottom)/2-w.px(2)
	gdi.NewProc("MoveToEx").Call(dc, uintptr(x-w.px(4)), uintptr(y), 0)
	gdi.NewProc("LineTo").Call(dc, uintptr(x), uintptr(y+w.px(4)))
	gdi.NewProc("LineTo").Call(dc, uintptr(x+w.px(4)), uintptr(y))
	gdi.NewProc("SelectObject").Call(dc, prev)
	gdi.NewProc("DeleteObject").Call(pen)
}

func (w *window) drawComboItem(item *drawItem) bool {
	c := w.children[item.hwnd]
	if c == nil || !c.combo || item.controlType != 3 {
		return false
	}
	fill, ink := uintptr(0xffffff), uintptr(materialText)
	if item.state&1 != 0 {
		fill, ink = materialSelected, 0x491e04
	}
	w.round(item.dc, item.area, fill, fill, 8)
	label := ""
	if item.itemID != 0xffffffff {
		n, _, _ := sendMessage.Call(c.hwnd, 0x149, uintptr(item.itemID), 0)
		if int64(n) >= 0 && n < 65536 {
			buf := make([]uint16, n+1)
			sendMessage.Call(c.hwnd, 0x148, uintptr(item.itemID), uintptr(unsafe.Pointer(&buf[0])))
			label = windows.UTF16ToString(buf)
		}
	}
	r := item.area
	r.left += int32(w.px(12))
	r.right -= int32(w.px(10))
	old, _, _ := gdi.NewProc("SelectObject").Call(item.dc, w.body)
	gdi.NewProc("SetBkMode").Call(item.dc, 1)
	gdi.NewProc("SetTextColor").Call(item.dc, ink)
	user32.NewProc("DrawTextW").Call(item.dc, uintptr(unsafe.Pointer(wide(label))), ^uintptr(0), uintptr(unsafe.Pointer(&r)), 0x8824)
	gdi.NewProc("SelectObject").Call(item.dc, old)
	return true
}
