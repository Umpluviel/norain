package main

import (
	"fmt"
	"golang.org/x/sys/windows"
)

// Check the complete set before removing the first item. Windows may let
// us read the roster even though another process denies delete access.
func checkRemovable(files []string) error {
	for _, file := range files {
		path, err := windows.UTF16PtrFromString(file)
		if err != nil {
			return err
		}
		h, err := windows.CreateFile(path, windows.DELETE, windows.FILE_SHARE_READ|windows.FILE_SHARE_WRITE|windows.FILE_SHARE_DELETE, nil, windows.OPEN_EXISTING, windows.FILE_FLAG_OPEN_REPARSE_POINT, 0)
		if err != nil {
			return fmt.Errorf("文件被占用或没有删除权限，已取消清理 %s: %w", file, err)
		}
		windows.CloseHandle(h)
	}
	return nil
}
