//go:build !linux

package upgrade

import "errors"

// The cross-platform file transaction tests never manage host processes.
func (o Options) running() (*launch, error)      { return nil, nil }
func (o Options) stop(launch) error              { return errors.New("Linux only") }
func (o Options) start(launch) error             { return errors.New("Linux only") }
func (o Options) pause(launch) error             { return errors.New("Linux only") }
func (o Options) servicePreflight(*launch) error { return errors.New("Linux only") }
func (l launch) validate() error {
	if l.PID <= 1 || l.Service != "" && l.Service != "user" && l.Service != "system" {
		return errors.New("invalid process")
	}
	return nil
}
