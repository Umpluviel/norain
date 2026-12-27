package desktop

import (
	"unsafe"

	"golang.org/x/sys/windows"
)

const trayMessage = 0x8002

// NOTIFYICONDATAW. Use the legacy callback layout (wParam=id, lParam=event).
type trayData struct {
	size                uint32
	hwnd                uintptr
	id, flags, callback uint32
	icon                uintptr
	tip                 [128]uint16
	state, mask         uint32
	info                [256]uint16
	version             uint32
	title               [64]uint16
	infoFlags           uint32
	guid                windows.GUID
	balloon             uintptr
}

var notifyIcon = windows.NewLazySystemDLL("shell32.dll").NewProc("Shell_NotifyIconW")

func (w *window) notify(op uintptr) bool {
	d := trayData{hwnd: w.hwnd, id: 1}
	d.size = uint32(unsafe.Sizeof(d))
	if op == 0 {
		d.icon = w.smallIcon
		if d.icon == 0 {
			d.icon, _, _ = user32.NewProc("LoadIconW").Call(0, 32512)
		}
		if d.icon == 0 {
			return false
		}
		d.callback = trayMessage
		d.flags = 1 | 2 | 4
		tip, _ := windows.UTF16FromString("Norain · 正在后台运行，点击返回主窗口")
		copy(d.tip[:], tip)
	}
	ok, _, _ := notifyIcon.Call(op, uintptr(unsafe.Pointer(&d)))
	return ok != 0
}

// Never hide the only UI if Explorer cannot create the notification icon.
func (w *window) minimizeToTray() bool {
	if w.inTray {
		return true
	}
	msg, _, _ := user32.NewProc("RegisterWindowMessageW").Call(uintptr(unsafe.Pointer(wide("TaskbarCreated"))))
	if msg == 0 || !w.notify(0) {
		return false
	}
	w.taskbarCreated = uint32(msg)
	w.inTray = true
	user32.NewProc("ShowWindow").Call(w.hwnd, 0)
	return true
}

func (w *window) removeTray() {
	if w.inTray {
		w.inTray = false
		w.notify(2)
	}
}

func (w *window) restoreTray() {
	w.removeTray()
	user32.NewProc("ShowWindow").Call(w.hwnd, 9)
	user32.NewProc("SetForegroundWindow").Call(w.hwnd)
}

func (w *window) confirmExit() bool {
	if w.confirming {
		return false
	}
	w.confirming = true
	defer func() { w.confirming = false }()
	answer, _ := windows.MessageBox(windows.HWND(w.hwnd),
		wide("是否保留后台运行？\\n\\n是　隐藏到托盘，保留本窗口的节点、代理和传输。\\n否　停止本窗口的服务并退出。\\n取消　返回主窗口。"),
		wide("Norain · 关闭窗口"), windows.MB_YESNOCANCEL|windows.MB_ICONQUESTION|windows.MB_DEFBUTTON3)
	switch answer {
	case 6:
		if !w.minimizeToTray() {
			windows.MessageBox(windows.HWND(w.hwnd), wide("无法创建托盘图标，主窗口将保持打开。"), wide("Norain"), windows.MB_ICONWARNING)
		}
	case 7:
		return true
	}
	return false
}
