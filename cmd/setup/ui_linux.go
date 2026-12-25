//go:build norain_setup && linux

package main

import (
	"bufio"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"syscall"
)

const pathBackend = "linux-shell-profile"

func confirm(action, dir string) bool {
	switch action {
	case "install":
		fmt.Fprintf(os.Stderr, "将 Norain 安装到 %s 并按需配置用户 PATH？[y/N] ", dir)
	case "uninstall":
		fmt.Fprintf(os.Stderr, "从 %s 卸载 Norain 并移除安装器添加的 PATH 项？[y/N] ", dir)
	default:
		return false
	}
	line, err := bufio.NewReader(os.Stdin).ReadString('\n')
	if err != nil && err != io.EOF {
		return false
	}
	switch strings.ToLower(strings.TrimSpace(line)) {
	case "y", "yes", "确认":
		return true
	}
	return false
}

func notify(msg string, failed bool) {
	if failed {
		fmt.Fprintln(os.Stderr, msg)
		return
	}
	fmt.Fprintln(os.Stdout, msg)
}

const (
	profileBegin     = "# >>> norain path >>>"
	profileEnd       = "# <<< norain path <<<"
	profileSeparator = "# norain: added preceding newline"
)

// Bash may source more than one profile. Guard the export at shell startup
// and keep its literal form readable by internal/platform/path_shell.go.
func editProfile(text, dir string, add bool) (string, bool, error) {
	export := "export PATH=\"" + dir + ":$PATH\""
	guard := "case \":$PATH:\" in\n  *\":" + dir + ":\"*) ;;\n  *)\n" + export + "\n    ;;\nesac\n"
	first, last := -1, -1
	lines := strings.SplitAfter(text, "\n")
	for i, line := range lines {
		switch strings.TrimRight(line, "\r\n") {
		case profileBegin:
			if first != -1 {
				return "", false, errors.New("Norain PATH 标记重复")
			}
			first = i
		case profileEnd:
			if last != -1 || first < 0 {
				return "", false, errors.New("Norain PATH 标记顺序错误")
			}
			last = i
		}
	}
	if first < 0 {
		if !add {
			return text, false, nil
		}
		// Remember whether the separator is ours for an exact uninstall.
		if text != "" && !strings.HasSuffix(text, "\n") {
			text += "\n"
			guard = profileSeparator + "\n" + guard
		}
		return text + profileBegin + "\n" + guard + profileEnd + "\n", false, nil
	}
	if last < 0 {
		return "", false, errors.New("Norain PATH 标记不完整")
	}
	body := strings.Join(lines[first+1:last], "")
	found := false
	for _, line := range lines[first+1 : last] {
		if strings.TrimSpace(line) == export {
			found = true
		}
	}
	if add == found {
		return text, found, nil
	}
	if add {
		body += guard
	} else {
		// Remove only our complete guard or an exact legacy export. Preserve
		// other installation directories and all user content outside it.
		body = strings.ReplaceAll(body, guard, "")
		body = strings.ReplaceAll(body, strings.ReplaceAll(guard, "\n", "\r\n"), "")
		var keep strings.Builder
		for _, line := range strings.SplitAfter(body, "\n") {
			if strings.TrimSpace(line) != export {
				keep.WriteString(line)
			}
		}
		body = keep.String()
	}
	prefix := strings.Join(lines[:first], "")
	suffix := strings.Join(lines[last+1:], "")
	if body == profileSeparator+"\n" || body == profileSeparator+"\r\n" {
		body = ""
		// Later user additions must still start on their own line.
		if suffix == "" {
			prefix = strings.TrimSuffix(prefix, "\n")
		}
	}
	if body != "" {
		body = lines[first] + body + lines[last]
	}
	return prefix + body + suffix, found, nil
}

type profileFile struct {
	path string
	info os.FileInfo
	text string
}

func readProfile(path string) (profileFile, error) {
	p := profileFile{path: path}
	f, err := os.OpenFile(path, os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
	if os.IsNotExist(err) {
		return p, nil
	}
	if err != nil {
		return p, err
	}
	defer f.Close()
	p.info, err = f.Stat()
	if err != nil {
		return p, err
	}
	st := p.info.Sys().(*syscall.Stat_t)
	if !p.info.Mode().IsRegular() || st.Nlink != 1 || int(st.Uid) != os.Geteuid() {
		return p, fmt.Errorf("仅可更新当前用户的独立常规文件 %s", path)
	}
	data, err := io.ReadAll(f)
	p.text = string(data)
	return p, err
}

// Stage beside the original and verify its identity and contents again before
// replacing it. A newly created profile uses a no-replace link.
func (p profileFile) replace(text string, remove bool) (profileFile, error) {
	next := profileFile{path: p.path, text: text}
	var temp string
	if !remove {
		f, err := os.CreateTemp(filepath.Dir(p.path), ".norain-profile-*")
		if err != nil {
			return next, err
		}
		temp = f.Name()
		defer os.Remove(temp)
		_, err = f.WriteString(text)
		if err == nil && p.info != nil {
			gid := int(p.info.Sys().(*syscall.Stat_t).Gid)
			if gid != os.Getegid() {
				err = f.Chown(-1, gid)
			}
			if err == nil {
				err = f.Chmod(p.info.Mode().Perm())
			}
		}
		if err == nil {
			err = f.Sync()
		}
		if err == nil {
			next.info, err = f.Stat()
		}
		if err = errors.Join(err, f.Close()); err != nil {
			return next, err
		}
	}
	current, err := readProfile(p.path)
	if err != nil {
		return next, err
	}
	if (current.info == nil) != (p.info == nil) || current.text != p.text ||
		(p.info != nil && (!os.SameFile(current.info, p.info) || p.info.Mode() != current.info.Mode())) {
		return next, fmt.Errorf("配置已变动，未覆盖 %s", p.path)
	}
	if remove {
		return next, os.Remove(p.path)
	}
	if p.info == nil {
		return next, os.Link(temp, p.path)
	}
	return next, os.Rename(temp, p.path)
}

type profileChange struct {
	before profileFile
	after  string
}

func planProfiles(dir string, add, inspectOnly bool) ([]profileChange, bool, error) {
	home, err := os.UserHomeDir()
	if err != nil {
		return nil, false, err
	}
	if !filepath.IsAbs(home) || dir != filepath.Join(home, ".local", "bin") {
		return nil, false, errors.New("仅支持当前用户的默认目录 ~/.local/bin，路径须可安全写入 shell 配置")
	}
	if strings.ContainsAny(dir, ":\\\"$!\r\n\x60") {
		if inspectOnly {
			return nil, false, nil
		}
		return nil, false, errors.New("当前目录无法安全写入 shell 配置，请用 --no-path 跳过 PATH 配置")
	}
	root, err := os.Lstat(filepath.Clean(home))
	if err != nil {
		return nil, false, err
	}
	if !root.IsDir() || int(root.Sys().(*syscall.Stat_t).Uid) != os.Geteuid() {
		return nil, false, errors.New("用户主目录必须为当前用户拥有的实际目录")
	}
	if add {
		for _, entry := range filepath.SplitList(os.Getenv("PATH")) {
			if filepath.Clean(entry) == dir {
				return nil, true, nil
			}
		}
	}
	var changes []profileChange
	available := false
	// Login Bash reads only the first existing file in its priority list.
	// On removal also check an older .bash_login that may have been superseded.
	for _, name := range []string{".profile", ".bashrc", ".zshrc", ".bash_profile", ".bash_login"} {
		p, err := readProfile(filepath.Join(home, name))
		if err != nil {
			// A linked or unreadable profile cannot establish that a path
			// exists. It must not block an installation with --no-path.
			// The write pass always checks every affected file strictly.
			if inspectOnly {
				continue
			}
			return nil, false, err
		}
		if p.info == nil && name != ".profile" {
			continue
		}
		text, found, err := editProfile(p.text, dir, add)
		if err != nil {
			if inspectOnly {
				continue
			}
			return nil, false, fmt.Errorf("%s: %w", p.path, err)
		}
		available = available || found
		if p.text != text {
			changes = append(changes, profileChange{before: p, after: text})
		}
		if add && name == ".bash_profile" {
			break
		}
	}
	if add && available {
		// An existing marker belongs to the previous installer.
		return nil, true, nil
	}
	return changes, available, nil
}

func pathAvailable(dir string) (bool, error) {
	_, found, err := planProfiles(dir, true, true)
	return found, err
}

// Restore the exact snapshots rather than doing an inverse PATH edit.
// The inherited process PATH does not reflect edits made in this session.
func changePath(dir string, add bool) (bool, func() error, error) {
	changes, _, err := planProfiles(dir, add, false)
	if err != nil {
		return false, nil, err
	}
	var written []profileFile
	undo := func() error {
		var result error
		for i := len(written) - 1; i >= 0; i-- {
			old := changes[i].before
			_, restoreErr := written[i].replace(old.text, old.info == nil)
			result = errors.Join(result, restoreErr)
		}
		return result
	}
	for _, ch := range changes {
		next, err := ch.before.replace(ch.after, false)
		if err != nil {
			return false, nil, errors.Join(err, undo())
		}
		written = append(written, next)
	}
	return len(written) > 0, undo, nil
}
