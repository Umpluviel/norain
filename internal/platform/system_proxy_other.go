//go:build !windows

package platform

import "errors"

func RecoverProxy() error                              { return errors.New("UNSUPPORTED") }
func ProxyGuardMain([]string) bool                     { return false }
func EnableProxy(string, func()) (func() error, error) { return nil, errors.New("UNSUPPORTED") }
