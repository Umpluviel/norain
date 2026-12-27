package desktop

import (
	"unsafe"
)

func (ui *widgets) selectedInterface() string {
	i, _, _ := sendMessage.Call(ui.inputs["outboundInterface"].hwnd, 0x147, 0, 0)
	if i < uintptr(len(ui.interfaces)) {
		return ui.interfaces[i].Name
	}
	// Invalid selection must not silently become default routing.
	return "norain-unselected-interface"
}

func (ui *widgets) refreshInterfaces(selected string) {
	ui.interfaces = outboundInterfaces(selected)
	h := ui.inputs["outboundInterface"].hwnd
	sendMessage.Call(h, 0x14b, 0, 0)
	for i, choice := range ui.interfaces {
		sendMessage.Call(h, 0x143, 0, uintptr(unsafe.Pointer(wide(choice.Label))))
		if choice.Name == selected {
			sendMessage.Call(h, 0x14e, uintptr(i), 0)
		}
	}
}
