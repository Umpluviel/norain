//go:build windows && norain_setup

package main

import (
	"slices"
	"testing"
)

func TestSetupWindowsPathIndex(t *testing.T) {
	const dir = `C:\Test Root\Norain\bin`
	for _, tc := range []struct {
		name   string
		parts  []string
		expand bool
		want   int
	}{
		{"absent", nil, false, -1},
		{"quoted and normalized", []string{"", `  "c:/TEST Root/norain/./BIN/"  `}, true, 1},
		{"last duplicate", []string{dir, `C:\other`, dir, ""}, false, 2},
		{"whole entry only", []string{dir + "2", dir + `\tools`}, false, -1},
		{"uninstall leaves variables", []string{dir, `%TEST_ROOT%\Norain\bin`}, false, 0},
		{"do not expand recursive PATH", []string{`%pAtH%\Norain\bin`}, true, -1},
	} {
		t.Run(tc.name, func(t *testing.T) {
			original := slices.Clone(tc.parts)
			if got := setupWindowsPathIndex(tc.parts, dir, tc.expand); got != tc.want {
				t.Errorf("index = %d, want %d", got, tc.want)
			}
			if !slices.Equal(tc.parts, original) {
				t.Errorf("PATH entries changed: %q", tc.parts)
			}
		})
	}
}
