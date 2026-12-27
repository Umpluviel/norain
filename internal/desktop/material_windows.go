package desktop

// Material-inspired native surfaces. Controls retain Win32 keyboard, focus and
// accessibility behavior; owner drawing only supplies their visual treatment.
import (
	"strings"
	"unsafe"
)

const (
	materialSurface  = 0xfdfaf8 // #F8FAFD, GDI COLORREF is BGR
	materialRail     = 0xfcf6f3
	materialPrimary  = 0xd0570b
	materialText     = 0x1f1f1f
	materialMuted    = 0x5e5e5e
	materialOutline  = 0xe5dfd9
	materialTonal    = 0xf6eee9
	materialSelected = 0xfde3d3
)

type drawItem struct {
	controlType, controlID, itemID, action, state uint32
	hwnd, dc                                      uintptr
	area                                          rect
	data                                          uintptr
}

func (w *window) round(dc uintptr, r rect, fill, border uintptr, radius int) {
	brush, _, _ := gdi.NewProc("CreateSolidBrush").Call(fill)
	pen, _, _ := gdi.NewProc("CreatePen").Call(0, 1, border)
	oldBrush, _, _ := gdi.NewProc("SelectObject").Call(dc, brush)
	oldPen, _, _ := gdi.NewProc("SelectObject").Call(dc, pen)
	gdi.NewProc("RoundRect").Call(dc, uintptr(r.left), uintptr(r.top), uintptr(r.right), uintptr(r.bottom), uintptr(w.px(radius)), uintptr(w.px(radius)))
	gdi.NewProc("SelectObject").Call(dc, oldBrush)
	gdi.NewProc("SelectObject").Call(dc, oldPen)
	gdi.NewProc("DeleteObject").Call(brush)
	gdi.NewProc("DeleteObject").Call(pen)
}

func (w *window) materialSurfaces(dc uintptr) {
	card := func(x, y, width, height int, color uintptr) {
		r := rect{int32(w.px(x + w.inset)), int32(w.px(y)), int32(w.px(x + width + w.inset)), int32(w.px(y + height))}
		w.round(dc, r, color, color, 24)
	}
	card(12, 80, 310, 104, 0xffffff)
	card(332, 80, 296, 104, 0xffffff)
	card(638, 80, 310, 104, 0xffffff)
	card(12, 192, 454, 394, 0xffffff)
	card(488, 192, 460, 394, 0xffffff)
	card(12, 590, 936, 129, materialRail)
	for _, c := range w.children {
		if !c.field && !c.list && !c.infoSurface {
			continue
		}
		visible, _, _ := user32.NewProc("IsWindowVisible").Call(c.hwnd)
		if visible != 0 {
			fill, border, _ := w.fieldColors(c)
			w.round(dc, c.fieldArea, fill, border, 12)
		}
	}
}

func (w *window) drawButton(item *drawItem) bool {
	if item.controlType != 4 {
		return false
	}
	c := w.children[item.hwnd]
	if c == nil {
		return false
	}
	fill, ink := uintptr(materialTonal), uintptr(materialText)
	label := c.text()
	if c.primary {
		fill, ink = materialPrimary, 0xffffff
	}
	if strings.Contains(label, "断开") || label == "停止代理" {
		fill, ink = 0xede9fc, 0x201b60
	}
	if label == "预览设置" {
		fill, ink = materialSelected, 0x491e04
	}
	if c.navigation {
		fill, ink = materialRail, materialMuted
		if item.state&4 != 0 {
			fill, ink = materialSelected, 0x491e04
		}
	}
	if !c.navigation && item.state&4 != 0 {
		fill, ink = 0xebe6e1, 0x918d89
	}
	if item.state&1 != 0 {
		if c.primary {
			fill = 0xa74408
		} else {
			fill = 0xe7d8c8
		}
	}
	w.round(item.dc, item.area, fill, fill, 20)
	gdi.NewProc("SetBkMode").Call(item.dc, 1)
	gdi.NewProc("SetTextColor").Call(item.dc, ink)
	old, _, _ := gdi.NewProc("SelectObject").Call(item.dc, w.body)
	r := item.area
	flags := uintptr(0x25) // centered, vertically centered, single line
	if c.navigation {
		w.navIcon(item.dc, c.navIndex, rect{r.left + int32(w.px(21)), r.top + int32(w.px(8)), r.right - int32(w.px(21)), r.top + int32(w.px(31))}, ink)
		r.top += int32(w.px(33))
		flags = 0x25
	}
	user32.NewProc("DrawTextW").Call(item.dc, uintptr(unsafe.Pointer(wide(label))), uintptr(len([]rune(label))), uintptr(unsafe.Pointer(&r)), flags)
	gdi.NewProc("SelectObject").Call(item.dc, old)
	if item.state&0x10 != 0 {
		r = item.area
		r.left += 3
		r.top += 3
		r.right -= 3
		r.bottom -= 3
		user32.NewProc("DrawFocusRect").Call(item.dc, uintptr(unsafe.Pointer(&r)))
	}
	return true
}

func (w *window) navIcon(dc uintptr, index int, r rect, color uintptr) {
	pen, _, _ := gdi.NewProc("CreatePen").Call(0, uintptr(w.px(2)), color)
	old, _, _ := gdi.NewProc("SelectObject").Call(dc, pen)
	stroke := func(points [][2]int) {
		for i, p := range points {
			fn := "LineTo"
			if i == 0 {
				fn = "MoveToEx"
			}
			gdi.NewProc(fn).Call(dc, uintptr(int(r.left)+w.px(p[0])), uintptr(int(r.top)+w.px(p[1])), 0)
		}
	}
	switch index {
	case 0:
		stroke([][2]int{{0, 10}, {11, 0}, {22, 10}})
		stroke([][2]int{{3, 9}, {3, 22}, {19, 22}, {19, 9}})
	case 1:
		stroke([][2]int{{0, 1}, {22, 1}, {22, 16}, {0, 16}, {0, 1}})
		stroke([][2]int{{11, 16}, {11, 22}, {3, 22}, {19, 22}})
	case 2:
		stroke([][2]int{{5, 0}, {5, 21}, {0, 16}})
		stroke([][2]int{{5, 21}, {10, 16}})
		stroke([][2]int{{17, 22}, {17, 1}, {12, 6}})
		stroke([][2]int{{17, 1}, {22, 6}})
	case 3:
		stroke([][2]int{{0, 5}, {22, 5}})
		stroke([][2]int{{0, 16}, {22, 16}})
		stroke([][2]int{{7, 0}, {7, 10}})
		stroke([][2]int{{16, 11}, {16, 22}})
	case 4:
		stroke([][2]int{{1, 1}, {7, 1}, {7, 7}, {1, 7}, {1, 1}})
		stroke([][2]int{{15, 15}, {21, 15}, {21, 21}, {15, 21}, {15, 15}})
		stroke([][2]int{{7, 4}, {18, 4}, {18, 15}})
		stroke([][2]int{{15, 18}, {4, 18}, {4, 7}})
	}
	gdi.NewProc("SelectObject").Call(dc, old)
	gdi.NewProc("DeleteObject").Call(pen)
}

func (w *window) navigation(title string, index int, click func()) *control {
	w.railControl = true
	c := w.add("BUTTON", title, 0x1000b, 0, 8, 105+index*88, 64, 68, w.body)
	w.railControl = false
	c.onClick, c.navigation, c.navIndex = click, true, index
	return c
}
