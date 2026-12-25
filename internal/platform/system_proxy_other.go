//go:build !windows

package platform

import "errors"

func RecoverProxy() error                      { return errors.New("UNSUPPORTED") }
func EnableProxy(string) (func() error, error) { return nil, errors.New("UNSUPPORTED") }
