package main

import (
	"context"
	"errors"
)

func sharedFailure(error)                 {}
func notifySharedLink(string, byte, bool) {}
func watchSharedDesktop(context.Context, string, uint32) (context.Context, func(), error) {
	return nil, nil, errors.New("Linux 请在终端运行共享网卡，不指定桌面会话")
}
