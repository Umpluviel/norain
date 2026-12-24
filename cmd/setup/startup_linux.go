//go:build norain_setup && linux

package main

import (
	"errors"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"unicode"
	"unicode/utf8"
)

var consolePrograms = []string{"norain", "norain-server", "norains"}

func consoleDesktopPath() (string, error) {
	config, err := os.UserConfigDir()
	if err != nil {
		return "", err
	}
	if !filepath.IsAbs(config) {
		return "", errors.New("用户配置目录必须是绝对路径")
	}
	return filepath.Join(config, "autostart", "norain-console.desktop"), nil
}

func consoleDesktopEntry(dir, binary string) (string, error) {
	if !slices.Contains(consolePrograms, binary) || !filepath.IsAbs(dir) || !utf8.ValidString(dir) ||
		strings.Contains(dir, "=") || strings.IndexFunc(dir, unicode.IsControl) >= 0 {
		return "", errors.New("无效的控制台自启路径或程序")
	}
	// Quote one literal Exec argument, then escape backslashes for the desktop
	// entry string layer. Only the local GUI command is passed to the program.
	exe := strings.NewReplacer("\\", "\\\\", "\"", "\\\"", "$", "\\$", "\x60", "\\\x60", "%", "%%").
		Replace(filepath.Join(dir, binary))
	exe = strings.ReplaceAll(exe, "\\", "\\\\")
	return "[Desktop Entry]\nType=Application\nName=Norain Console\nExec=\"" + exe + "\" gui\nTerminal=false\n", nil
}

func readDesktopEntry(path, dir string) (string, error) {
	info, err := os.Lstat(path)
	if os.IsNotExist(err) {
		return "", nil
	}
	if err != nil {
		return "", err
	}
	if !info.Mode().IsRegular() || info.Size() > 32<<10 {
		return "", errors.New("控制台自启文件不是受管的普通文件")
	}
	data, err := os.ReadFile(path)
	if err != nil {
		return "", err
	}
	for _, binary := range consolePrograms {
		entry, err := consoleDesktopEntry(dir, binary)
		if err == nil && string(data) == entry {
			return binary, nil
		}
	}
	return "", errors.New("控制台自启文件不属于此安装目录，已保留原文件")
}

func readStartup(dir string) (string, error) {
	path, err := consoleDesktopPath()
	if err != nil {
		return "", err
	}
	return readDesktopEntry(path, dir)
}

func updateStartup(dir, binary string) error {
	path, err := consoleDesktopPath()
	if err != nil {
		return err
	}
	current, err := readDesktopEntry(path, dir)
	if err != nil || current == binary {
		return err
	}
	if binary == "" {
		return os.Remove(path)
	}
	entry, err := consoleDesktopEntry(dir, binary)
	if err != nil {
		return err
	}
	parent := filepath.Dir(path)
	if err := os.MkdirAll(parent, 0700); err != nil {
		return err
	}
	f, err := os.CreateTemp(parent, ".norain-console-*")
	if err != nil {
		return err
	}
	defer os.Remove(f.Name())
	_, err = f.WriteString(entry)
	if err == nil {
		err = f.Sync()
	}
	closeErr := f.Close()
	if err != nil {
		return err
	}
	if closeErr != nil {
		return closeErr
	}
	if current == "" {
		// A concurrently created entry belongs to someone else.
		return os.Link(f.Name(), path)
	}
	previous, err := readDesktopEntry(path, dir)
	if err != nil {
		return err
	}
	if previous != current {
		return errors.New("控制台自启文件在安装时已更改，未覆盖")
	}
	return os.Rename(f.Name(), path)
}
