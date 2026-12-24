//go:build nogui

package gui

import (
	"context"
	"errors"
)

type ExecFunc func(args []string) (map[string]any, error)

type Options struct {
	Listen   string
	Role     string
	Home     string
	Config   string
	Open     bool
	Executor ExecFunc
}

// Serve returns MODULE_DISABLED when built with `-tags nogui` (headless build).
func Serve(ctx context.Context, opt Options, ready func(url string, token string)) error {
	return errors.New("MODULE_DISABLED")
}
