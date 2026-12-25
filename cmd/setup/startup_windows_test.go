//go:build windows && (norain_setup || norain_settings)

package main

import (
	"slices"
	"strings"
	"testing"
	"unicode/utf16"
)

func TestConsoleCommandCompatibility(t *testing.T) {
	const dir = `C:\测试 用户\Norain\bin`
	for _, tc := range []struct{ binary, args string }{
		{"norain.exe", "gui"},
		{"norain-server.exe", "gui"},
		{"norains.exe", "gui"},
		{"norain-settings.exe", "--login"},
	} {
		t.Run(tc.binary, func(t *testing.T) {
			got, err := consoleCommand(dir, tc.binary)
			if err != nil {
				t.Fatal(err)
			}
			// managedRunValue compares the complete UTF-16 value including its terminator.
			want := utf16.Encode([]rune(`"` + dir + `\` + tc.binary + `" ` + tc.args + "\x00"))
			if !slices.Equal(got, want) {
				t.Fatalf("command = %q, want %q", string(utf16.Decode(got)), string(utf16.Decode(want)))
			}
		})
	}
}

func TestConsoleCommandInvalidInput(t *testing.T) {
	const dir, client = `C:\Norain\bin`, "norain.exe"
	for _, tc := range []struct{ name, dir, binary string }{
		{"empty path", "", client},
		{"relative path", `Norain\bin`, client},
		{"drive relative path", `C:Norain\bin`, client},
		{"quote", dir + `"`, client},
		{"carriage return", dir + "\r", client},
		{"line feed", dir + "\n", client},
		{"NUL", dir + "\x00", client},
		{"empty binary", dir, ""},
		{"unknown binary", dir, "other.exe"},
		{"binary with path", dir, `sub\norain.exe`},
		{"binary with arguments", dir, "norain-settings.exe --login"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if got, err := consoleCommand(tc.dir, tc.binary); err == nil || got != nil {
				t.Fatalf("expected rejection, got (%v, %v)", got, err)
			}
		})
	}
}

func TestConsoleCommandUTF16Limit(t *testing.T) {
	for _, tc := range []struct{ binary, args string }{
		{"norain.exe", "gui"},
		{"norain-settings.exe", "--login"},
	} {
		t.Run(tc.binary, func(t *testing.T) {
			// The non-BMP character takes two UTF-16 units. The trailing NUL is extra.
			const prefix = `C:\目录🚀`
			base := `"` + prefix + `\` + tc.binary + `" ` + tc.args
			dir := prefix + strings.Repeat("a", 260-len(utf16.Encode([]rune(base))))
			got, err := consoleCommand(dir, tc.binary)
			if err != nil || len(got) != 261 || got[260] != 0 {
				t.Fatalf("at limit: length including terminator = %d, err = %v", len(got), err)
			}
			if got, err := consoleCommand(dir+"a", tc.binary); err == nil || got != nil {
				t.Fatalf("expected rejection at 261 UTF-16 units, got (%v, %v)", got, err)
			}
		})
	}
}
