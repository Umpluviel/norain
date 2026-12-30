package main

import (
	"context"
	"fmt"

	"golang.org/x/sys/windows"
)

func sharedFailure(err error) { dialog("共享网卡", err.Error(), 0x30) }

// Only the launching window has these randomly named, per-slot events.
// An address can stay configured on the NIC after its own core has exited.
func notifySharedLink(token string, slot byte, up bool) {
	name, err := windows.UTF16PtrFromString(fmt.Sprintf("Local\\Norain3.MultiLink.%s.%d", token, slot))
	if err != nil {
		return
	}
	event, err := windows.OpenEvent(windows.EVENT_MODIFY_STATE, false, name)
	if err != nil {
		return
	}
	defer windows.CloseHandle(event)
	if up {
		windows.SetEvent(event)
	} else {
		windows.ResetEvent(event)
	}
}

// Both handles are pinned before touching the adapter. Closing the dialog
// alone doesn't detach it, but the owning desktop exiting always does.
func watchSharedDesktop(ctx context.Context, token string, pid uint32) (context.Context, func(), error) {
	name, err := windows.UTF16PtrFromString("Local\\Norain3.MultiStop." + token)
	if err != nil {
		return nil, nil, err
	}
	event, err := windows.OpenEvent(windows.SYNCHRONIZE, false, name)
	if err != nil {
		return nil, nil, fmt.Errorf("无法打开共享网卡停止事件: %w", err)
	}
	parent, err := windows.OpenProcess(windows.SYNCHRONIZE, false, pid)
	if err != nil {
		windows.CloseHandle(event)
		return nil, nil, fmt.Errorf("无法确认桌面进程: %w", err)
	}
	ctx, cancel := context.WithCancel(ctx)
	done := make(chan struct{})
	go func() {
		defer close(done)
		defer windows.CloseHandle(event)
		defer windows.CloseHandle(parent)
		defer cancel()
		for ctx.Err() == nil {
			state, err := windows.WaitForMultipleObjects([]windows.Handle{event, parent}, false, 250)
			if err != nil || state != uint32(windows.WAIT_TIMEOUT) {
				return
			}
		}
	}()
	return ctx, func() { cancel(); <-done }, nil
}
