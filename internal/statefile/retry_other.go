//go:build !windows

package statefile

func retry(fn func() error) error {
	return fn()
}
