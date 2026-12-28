//go:build linux && installer

package main

import (
	"archive/zip"
	"bufio"
	"bytes"
	_ "embed"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
)

//go:embed payload.zip
var payload []byte

type options struct {
	dir, profile, home      string
	startup, path, shortcut bool
}
type progress func(int, string)

func main() {
	home, err := os.UserHomeDir()
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
	o := options{home: home}
	cli := flag.Bool("cli", false, "使用命令行")
	gui := flag.Bool("gui", false, "使用图形界面（需要 Zenity）")
	yes := flag.Bool("yes", false, "按参数安装，不交互")
	flag.StringVar(&o.dir, "dir", filepath.Join(home, ".local/opt/norain3"), "安装目录")
	flag.StringVar(&o.profile, "profile", filepath.Join(home, ".local/share/norain3"), "设备配置目录")
	flag.BoolVar(&o.startup, "startup", false, "登录时通过 systemd 用户服务启动")
	flag.BoolVar(&o.path, "path", true, "在 ~/.local/bin 创建命令并按需更新 ~/.profile")
	flag.BoolVar(&o.shortcut, "shortcut", false, "添加应用菜单快捷方式")
	flag.Parse()
	if flag.NArg() != 0 || *gui && (*cli || *yes) {
		flag.Usage()
		os.Exit(2)
	}
	desktop := os.Getenv("DISPLAY") != "" || os.Getenv("WAYLAND_DISPLAY") != ""
	_, zerr := exec.LookPath("zenity")
	graphical := *gui || desktop && !*cli && !*yes && zerr == nil
	if graphical && (zerr != nil || !desktop) {
		fmt.Fprintln(os.Stderr, "图形安装需要桌面环境和 Zenity，可用 --cli 安装")
		os.Exit(1)
	}
	var errInstall error
	if graphical {
		errInstall = o.graphical()
	} else {
		if desktop && !*yes && !*cli {
			fmt.Println("未找到 Zenity，使用命令行安装。")
		}
		if !*yes && !o.confirm() {
			return
		}
		errInstall = o.install(func(n int, s string) { fmt.Printf("%3d%%  %s\n", n, s) })
	}
	if errInstall != nil {
		fmt.Fprintln(os.Stderr, errInstall)
		if graphical {
			exec.Command("zenity", "--error", "--no-markup", "--text="+errInstall.Error()).Run()
		}
		os.Exit(1)
	}
}
func (o *options) confirm() bool {
	fmt.Printf("Norain 3.0   当前用户安装\n程序  %s\n配置  %s\n", o.dir, o.profile)
	reader := bufio.NewScanner(os.Stdin)
	ask := func(label string, def bool) bool {
		for {
			fmt.Printf("%s [%s] ", label, map[bool]string{true: "Y/n", false: "y/N"}[def])
			if !reader.Scan() {
				return false
			}
			switch strings.ToLower(strings.TrimSpace(reader.Text())) {
			case "":
				return def
			case "y", "yes", "是":
				return true
			case "n", "no", "否":
				return false
			}
		}
	}
	o.startup = ask("登录时启动组网", o.startup)
	o.path = ask("加入 PATH", o.path)
	o.shortcut = ask("创建应用菜单快捷方式", o.shortcut)
	return ask("开始安装", true)
}
func (o *options) graphical() error {
	check := func(v bool) string {
		if v {
			return "TRUE"
		}
		return "FALSE"
	}
	b, err := exec.Command("zenity", "--list", "--checklist", "--no-markup", "--title=安装 Norain 3.0", "--width=560", "--height=340", "--text=安装目录  "+o.dir+"\n设备配置  "+o.profile, "--column=启用", "--column=代号", "--column=安装选项", "--hide-column=2", "--print-column=2", "--separator=|", "--ok-label=开始安装", check(o.startup), "startup", "登录时启动组网（systemd 用户服务）", check(o.path), "path", "将 norain3 命令加入 PATH", check(o.shortcut), "shortcut", "创建应用菜单快捷方式").Output()
	if err != nil {
		if e, ok := err.(*exec.ExitError); ok && e.ExitCode() == 1 {
			return nil
		}
		return err
	}
	result := string(b)
	o.startup, o.path, o.shortcut = strings.Contains(result, "startup"), strings.Contains(result, "path"), strings.Contains(result, "shortcut")
	bar := exec.Command("zenity", "--progress", "--title=安装 Norain 3.0", "--width=450", "--no-cancel", "--auto-close")
	pipe, err := bar.StdinPipe()
	if err != nil {
		return err
	}
	if err = bar.Start(); err != nil {
		return err
	}
	err = o.install(func(n int, s string) { fmt.Fprintf(pipe, "# %s\n%d\n", s, n) })
	pipe.Close()
	bar.Wait()
	if err == nil {
		exec.Command("zenity", "--info", "--no-markup", "--text=安装完成\n"+o.dir+"/norain3 -help").Run()
	}
	return err
}

func saveManaged(path, body string, mode os.FileMode) error {
	if err := os.MkdirAll(filepath.Dir(path), 0755); err != nil {
		return err
	}
	if b, err := os.ReadFile(path); err == nil {
		if !strings.Contains(string(b), "\n# Norain 3 installer\n") {
			return fmt.Errorf("保留现有文件 %s", path)
		}
	} else if !os.IsNotExist(err) {
		return err
	}
	f, err := os.CreateTemp(filepath.Dir(path), ".norain-*")
	if err != nil {
		return err
	}
	defer os.Remove(f.Name())
	defer f.Close()
	if _, err = f.WriteString(body); err != nil {
		return err
	}
	if err = f.Chmod(mode); err != nil {
		return err
	}
	if err = f.Close(); err != nil {
		return err
	}
	return os.Rename(f.Name(), path)
}
func link(target, name string) error {
	if dst, err := os.Readlink(name); err == nil && dst == target {
		return nil
	}
	if err := os.MkdirAll(filepath.Dir(name), 0755); err != nil {
		return err
	}
	return os.Symlink(target, name)
}
func (o options) addPath(bin string) error {
	dir := filepath.Join(o.home, ".local/bin")
	if err := link(bin, filepath.Join(dir, "norain3")); err != nil {
		return err
	}
	for _, p := range filepath.SplitList(os.Getenv("PATH")) {
		if p == dir {
			return nil
		}
	}
	file := filepath.Join(o.home, ".profile")
	const line = "export PATH=\"$HOME/.local/bin:$PATH\""
	b, err := os.ReadFile(file)
	if err != nil && !os.IsNotExist(err) {
		return err
	}
	if strings.Contains(string(b), line) {
		return nil
	}
	f, err := os.OpenFile(file, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0644)
	if err != nil {
		return err
	}
	defer f.Close()
	_, err = fmt.Fprintln(f, "\n# Norain 3 installer\n"+line)
	return err
}
func (o options) install(report progress) error {
	report(2, "检查安装目录")
	for _, p := range []*string{&o.dir, &o.profile} {
		abs, err := filepath.Abs(*p)
		if err != nil || *p == "" || abs == "/" || strings.ContainsAny(abs, "\r\n\t\\\"%$"+string(rune(96))) || abs != strings.TrimSpace(abs) {
			return fmt.Errorf("无效目录 %q", *p)
		}
		*p = abs
	}
	if err := os.MkdirAll(o.dir, 0755); err != nil {
		return err
	}
	root, err := os.OpenRoot(o.dir)
	if err != nil {
		return err
	}
	defer root.Close()
	entries, err := os.ReadDir(o.dir)
	if err != nil {
		return err
	}
	if len(entries) > 0 {
		if _, err = root.Stat("norain.profile"); err != nil {
			return errors.New("请使用空目录或已有 Norain 3 安装目录")
		}
	}
	z, err := zip.NewReader(bytes.NewReader(payload), int64(len(payload)))
	if err != nil {
		return err
	}
	temp, err := os.MkdirTemp(o.dir, ".install-*")
	if err != nil {
		return err
	}
	defer os.RemoveAll(temp)
	names := []string{}
	for i, f := range z.File {
		if !filepath.IsLocal(f.Name) || !f.Mode().IsRegular() {
			return fmt.Errorf("安装包条目无效 %s", f.Name)
		}
		report(5+60*i/len(z.File), "解压 "+f.Name)
		src, err := f.Open()
		if err != nil {
			return err
		}
		data, err := io.ReadAll(src)
		src.Close()
		if err != nil {
			return err
		}
		mode := os.FileMode(0644)
		if f.Name == "norain3" {
			mode = 0755
		}
		name := filepath.Join(temp, f.Name)
		if err = os.MkdirAll(filepath.Dir(name), 0755); err != nil {
			return err
		}
		if err = os.WriteFile(name, data, mode); err != nil {
			return err
		}
		names = append(names, f.Name)
	}
	if err = os.WriteFile(filepath.Join(temp, "norain.profile"), []byte(o.profile+"\n"), 0600); err != nil {
		return err
	}
	if err = root.MkdirAll("docs", 0755); err != nil {
		return err
	}
	for _, name := range append(names, "norain.profile") {
		if err = root.Rename(filepath.Join(filepath.Base(temp), name), name); err != nil {
			return err
		}
	}
	bin := filepath.Join(o.dir, "norain3")
	report(72, "配置命令行")
	if o.path {
		if err = o.addPath(bin); err != nil {
			return err
		}
	}
	report(82, "配置登录启动")
	if o.startup {
		dir := filepath.Join(o.home, ".config/systemd/user")
		unit := filepath.Join(dir, "norain3.service")
		text := "[Unit]\n# Norain 3 installer\nDescription=Norain 3\nConditionPathExists=" + filepath.Join(o.profile, "network.nri") + "\n[Service]\nExecStart=\"" + bin + "\" up\nRestart=on-failure\nRestartSec=10\n[Install]\nWantedBy=default.target\n"
		if err = saveManaged(unit, text, 0644); err != nil {
			return err
		}
		if err = link(unit, filepath.Join(dir, "default.target.wants/norain3.service")); err != nil {
			return err
		}
	}
	report(93, "配置应用菜单")
	if o.shortcut {
		launcher := filepath.Join(o.dir, "status.sh")
		if err = saveManaged(launcher, "#!/bin/sh\n# Norain 3 installer\n\""+bin+"\" status || \""+bin+"\" -help\nprintf '\\n按回车关闭窗口 '\nread -r answer\n", 0755); err != nil {
			return err
		}
		file := filepath.Join(o.home, ".local/share/applications/norain3.desktop")
		if err = saveManaged(file, "[Desktop Entry]\n# Norain 3 installer\nName=Norain 3\nType=Application\nCategories=Network;\nExec=\""+launcher+"\"\nTerminal=true\nIcon=network-workgroup\n", 0644); err != nil {
			return err
		}
	}
	report(100, "安装完成。PATH 变更在重新登录后生效。")
	return nil
}
