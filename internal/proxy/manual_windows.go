package proxy

import (
	"errors"
	"golang.org/x/sys/windows"
	"golang.org/x/sys/windows/registry"
)

const internetSettings = `Software\Microsoft\Windows\CurrentVersion\Internet Settings`

func notifyInternetSettings() {
	option := windows.NewLazySystemDLL("wininet.dll").NewProc("InternetSetOptionW")
	// INTERNET_OPTION_SETTINGS_CHANGED and INTERNET_OPTION_REFRESH.
	option.Call(0, 39, 0, 0)
	option.Call(0, 37, 0, 0)
}

// PauseManualProxy changes only the current user's manual proxy enable bit.
// The existing server, exclusions, automatic settings and process stay intact.
func PauseManualProxy() (func() error, error) {
	return pauseManual(internetSettings, notifyInternetSettings)
}
func pauseManual(path string, notify func()) (func() error, error) {
	open := func() (registry.Key, error) {
		return registry.OpenKey(registry.CURRENT_USER, path, registry.QUERY_VALUE|registry.SET_VALUE)
	}
	k, err := open()
	if err != nil {
		return nil, err
	}
	defer k.Close()
	enabled, _, err := k.GetIntegerValue("ProxyEnable")
	if errors.Is(err, registry.ErrNotExist) || err == nil && enabled == 0 {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	server, _, err := k.GetStringValue("ProxyServer")
	if err != nil {
		return nil, err
	}
	if err = k.SetDWordValue("ProxyEnable", 0); err != nil {
		return nil, err
	}
	notify()
	return func() error {
		key, e := open()
		if e != nil {
			return e
		}
		defer key.Close()
		current, _, e := key.GetStringValue("ProxyServer")
		if errors.Is(e, registry.ErrNotExist) {
			return nil
		}
		if e != nil {
			return e
		}
		if current != server {
			return nil
		}
		v, _, e := key.GetIntegerValue("ProxyEnable")
		if errors.Is(e, registry.ErrNotExist) {
			return nil
		}
		if e != nil {
			return e
		}
		if v != 0 {
			return nil
		}
		if e = key.SetDWordValue("ProxyEnable", uint32(enabled)); e != nil {
			return e
		}
		notify()
		return nil
	}, nil
}
