//go:build linux && installer

package main

import (
	"bufio"
	"crypto/sha256"
	_ "embed"
	"flag"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"

	"golang.org/x/sys/unix"
	"norain.local/norain/installer/linux/internal/upgrade"
)

//go:embed payload.zip
var payload []byte

var payloadSHA256 string

type options struct{ upgrade.Options }

func (o options) install(report func(int, string)) error {
	if len(payloadSHA256) != 2*sha256.Size || !strings.EqualFold(fmt.Sprintf("%x", sha256.Sum256(payload)), payloadSHA256) {
		return fmt.Errorf("安装数据摘要不匹配")
	}
	if o.Recover && !o.Existing {
		if _, err := os.Stat(o.Dir); err != nil {
			return err
		}
	}
	if !o.Existing {
		if err := os.MkdirAll(o.Dir, 0755); err != nil {
			return err
		}
	}
	f, err := os.Open(o.Dir)
	if err != nil {
		return err
	}
	defer f.Close()
	if err = unix.Flock(int(f.Fd()), unix.LOCK_EX|unix.LOCK_NB); err != nil {
		return fmt.Errorf("无法独占安装目录: %w", err)
	}
	return o.Options.Install(payload, report)
}

func (o *options) prepare() error {
	var explicitProfile, explicitPath bool
	flag.Visit(func(f *flag.Flag) {
		if f.Name == "profile" {
			explicitProfile = true
		}
		if f.Name == "path" {
			explicitPath = true
		}
	})
	requested := ""
	if explicitProfile {
		requested = o.Profile
	}
	saved, exists, err := upgrade.Resolve(o.Dir, requested)
	if err != nil {
		return err
	}
	if saved != "" {
		o.Profile = saved
	}
	if exists && !explicitPath {
		o.Path = false
	}
	o.Existing = exists
	for _, p := range []*string{&o.Dir, &o.Profile} {
		abs, err := filepath.Abs(*p)
		if err != nil || *p == "" || abs == "/" || strings.ContainsAny(abs, "\r\n\t\\\"%$"+string(rune(96))) || abs != strings.TrimSpace(abs) {
			return fmt.Errorf("无效目录 %q", *p)
		}
		*p = abs
	}
	return nil
}

func main() {
	home, err := os.UserHomeDir()
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
	o := options{upgrade.Options{Home: home}}
	cli := flag.Bool("cli", false, "使用命令行")
	gui := flag.Bool("gui", false, "使用图形界面（需要 Zenity）")
	yes := flag.Bool("yes", false, "按参数安装，不交互")
	flag.BoolVar(&o.Recover, "recover", false, "只恢复未完成的安装事务，不执行新的升级")
	flag.StringVar(&o.Dir, "dir", filepath.Join(home, ".local/opt/norain3"), "安装目录")
	flag.StringVar(&o.Profile, "profile", filepath.Join(home, ".local/share/norain3"), "设备配置目录，升级时沿用原值")
	flag.BoolVar(&o.Startup, "startup", false, "登录时通过 systemd 用户服务启动")
	flag.BoolVar(&o.Path, "path", true, "在 ~/.local/bin 创建命令并按需更新 ~/.profile，升级时默认保留现状")
	flag.BoolVar(&o.Shortcut, "shortcut", false, "添加应用菜单快捷方式")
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
	errInstall := o.prepare()
	if errInstall == nil && graphical {
		errInstall = o.graphical()
	} else if errInstall == nil {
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
	fmt.Printf("Norain 3.0.2-dev.2   当前用户安装\n程序  %s\n配置  %s\n运行中的本安装节点将短暂中断，随后按原参数恢复。\n", o.Dir, o.Profile)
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
	if o.Recover {
		return ask("只恢复上次中断的安装", true)
	}
	o.Startup = ask("启用登录时自动组网", o.Startup)
	o.Path = ask("添加到 PATH", o.Path)
	o.Shortcut = ask("创建应用菜单快捷方式", o.Shortcut)
	return ask("开始安装", true)
}
func (o *options) chooseOptions() error {
	if o.Recover {
		return exec.Command("zenity", "--question", "--no-markup", "--title=恢复 Norain", "--text=只恢复上次中断的安装？\n安装目录  "+o.Dir+"\n设备配置  "+o.Profile).Run()
	}
	check := func(v bool) string {
		if v {
			return "TRUE"
		}
		return "FALSE"
	}
	b, err := exec.Command("zenity", "--list", "--checklist", "--no-markup", "--title=安装 Norain 3.0.2-dev.2", "--width=560", "--height=340", "--text=安装目录  "+o.Dir+"\n设备配置  "+o.Profile+"\n运行中的本安装节点将短暂中断，随后按原参数恢复。", "--column=启用", "--column=代号", "--column=安装选项", "--hide-column=2", "--print-column=2", "--separator=|", "--ok-label=开始安装", check(o.Startup), "startup", "启用登录时自动组网（systemd 用户服务）", check(o.Path), "path", "将 norain3 命令添加到 PATH", check(o.Shortcut), "shortcut", "创建应用菜单快捷方式").Output()
	if err != nil {
		return err
	}
	result := string(b)
	o.Startup, o.Path, o.Shortcut = strings.Contains(result, "startup"), strings.Contains(result, "path"), strings.Contains(result, "shortcut")
	return nil
}

func (o *options) graphical() error {
	if err := o.chooseOptions(); err != nil {
		if e, ok := err.(*exec.ExitError); ok && e.ExitCode() == 1 {
			return nil
		}
		return err
	}
	bar := exec.Command("zenity", "--progress", "--title=安装 Norain 3.0.2-dev.2", "--width=450", "--no-cancel", "--auto-close")
	pipe, err := bar.StdinPipe()
	if err != nil {
		return err
	}
	if err = bar.Start(); err != nil {
		return err
	}
	var outcome string
	err = o.install(func(n int, s string) {
		if n == 100 {
			outcome = s
		}
		fmt.Fprintf(pipe, "# %s\n%d\n", s, n)
	})
	pipe.Close()
	bar.Wait()
	if err == nil {
		exec.Command("zenity", "--info", "--no-markup", "--text="+outcome+"\n"+o.Dir+"/norain3 -help").Run()
	}
	return err
}
