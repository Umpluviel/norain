package upgrade

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
)

// Keep existing service arguments, even when --startup is specified again.
// Never replace a file or link belonging to another installation.
func (c *Changes) managed(path, target, body string, mode os.FileMode) error {
	if err := os.MkdirAll(filepath.Dir(path), 0755); err != nil {
		return err
	}
	if info, err := os.Lstat(path); err == nil {
		if !info.Mode().IsRegular() {
			return fmt.Errorf("保留现有文件 %s", path)
		}
		b, err := os.ReadFile(path)
		if err != nil {
			return err
		}
		if !strings.Contains(string(b), "\n# Norain 3 installer\n") || !strings.Contains(string(b), "\""+target+"\"") {
			return fmt.Errorf("保留其他安装或用户的文件 %s", path)
		}
		return nil
	} else if !os.IsNotExist(err) {
		return err
	}
	f, err := os.CreateTemp(filepath.Dir(path), ".norain-*")
	if err != nil {
		return err
	}
	defer os.Remove(f.Name())
	if _, err = f.WriteString(body); err == nil {
		err = f.Chmod(mode)
	}
	if err == nil {
		err = f.Sync()
	}
	if e := f.Close(); e != nil {
		return e
	}
	if err != nil {
		return err
	}
	if err = c.plan(path, "", sum(body)); err != nil {
		return err
	}
	if err = linkAndSync(f.Name(), path); err != nil {
		return err
	}
	if err = os.Remove(f.Name()); err != nil {
		return err
	}
	if err = syncInode(path); err != nil {
		return err
	}
	return syncDirectory(filepath.Dir(path))
}

func (c *Changes) link(target, name string) error {
	if dst, err := os.Readlink(name); err == nil && dst == target {
		return nil
	}
	if _, err := os.Lstat(name); !os.IsNotExist(err) {
		return fmt.Errorf("保留现有文件或链接 %s", name)
	}
	if err := os.MkdirAll(filepath.Dir(name), 0755); err != nil {
		return err
	}
	if err := c.plan(name, "", sum("link:"+target)); err != nil {
		return err
	}
	if err := os.Symlink(target, name); err != nil {
		return err
	}
	return syncDirectory(filepath.Dir(name))
}

const line = "export PATH=\"$HOME/.local/bin:$PATH\""
const addition = "\n# Norain 3 installer\n" + line + "\n"

func (o Options) addPath(c *Changes, bin string) error {
	dir := filepath.Join(o.Home, ".local/bin")
	if err := c.link(bin, filepath.Join(dir, "norain3")); err != nil {
		return err
	}
	for _, p := range filepath.SplitList(os.Getenv("PATH")) {
		if p == dir {
			return nil
		}
	}
	file := filepath.Join(o.Home, ".profile")
	info, err := os.Lstat(file)
	if os.IsNotExist(err) {
		return c.managed(file, "$HOME/.local/bin:$PATH", addition, 0644)
	}
	if err != nil {
		return err
	}
	if !info.Mode().IsRegular() {
		return fmt.Errorf("保留现有文件 %s", file)
	}
	b, err := os.ReadFile(file)
	if err != nil {
		return err
	}
	if strings.Contains(string(b), line) {
		return nil
	}
	// Append last so subsequent operations cannot require restoring a user's
	// shell profile. On a failed write only truncate our own partial append.
	f, err := os.OpenFile(file, os.O_WRONLY|os.O_APPEND, 0)
	if err != nil {
		return err
	}
	defer f.Close()
	current, err := f.Stat()
	if err != nil {
		return err
	}
	if !os.SameFile(info, current) || current.Size() != int64(len(b)) {
		return fmt.Errorf("文件已变更 %s", file)
	}
	if err = c.plan(file, sum(string(b)), sum(string(b)+addition)); err != nil {
		return err
	}
	n, err := f.WriteString(addition)
	if err == nil {
		err = f.Sync()
	}
	if err != nil {
		if after, e := f.Stat(); e == nil && after.Size() == int64(len(b)+n) {
			return errors.Join(err, f.Truncate(int64(len(b))))
		}
		return fmt.Errorf("请检查 %s 的末尾: %w", file, err)
	}
	return nil
}

func (o Options) integrate(c *Changes, bin string) error {
	if o.Startup {
		dir := filepath.Join(o.Home, ".config/systemd/user")
		unit := filepath.Join(dir, "norain3.service")
		text := "[Unit]\n# Norain 3 installer\nDescription=Norain 3\nConditionPathExists=" + filepath.Join(o.Profile, "network.nri") + "\n[Service]\nExecStart=\"" + bin + "\" up\nRestart=on-failure\nRestartSec=10\n[Install]\nWantedBy=default.target\n"
		if err := c.managed(unit, bin, text, 0644); err != nil {
			return err
		}
		if err := c.link(unit, filepath.Join(dir, "default.target.wants/norain3.service")); err != nil {
			return err
		}
	}

	if o.Shortcut {
		launcher := filepath.Join(o.Dir, "status.sh")
		if err := c.managed(launcher, bin, "#!/bin/sh\n# Norain 3 installer\n\""+bin+"\" status || \""+bin+"\" -help\nprintf '\\n按回车关闭窗口 '\nread -r answer\n", 0755); err != nil {
			return err
		}
		file := filepath.Join(o.Home, ".local/share/applications/norain3.desktop")
		if err := c.managed(file, launcher, "[Desktop Entry]\n# Norain 3 installer\nName=Norain 3\nType=Application\nCategories=Network;\nExec=\""+launcher+"\"\nTerminal=true\nIcon=network-workgroup\n", 0644); err != nil {
			return err
		}
	}
	if o.Path {
		return o.addPath(c, bin)
	}
	return nil
}
