package upgrade

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"slices"
	"strings"
)

// Persist intent before each rename. On retry, both an already restored
// original and an unapplied pending operation are valid stopping points.
type edit struct {
	Name string
	Old  string
	New  string
}

type journal struct {
	Dir, Profile, Home string
	Existing           bool
	Phase              string
	OldCore            string
	Launch             *launch
	Before             health
	Files              []edit
	stage              string
}

func (j *journal) save(phase string) error {
	j.Phase = phase
	b, err := json.Marshal(j)
	if err != nil {
		return err
	}
	f, err := os.CreateTemp(j.stage, ".pending-*")
	if err != nil {
		return err
	}
	defer os.Remove(f.Name())
	_, err = f.Write(b)
	if err == nil {
		err = f.Sync()
	}
	// Before publishing a replacement journal, its inode and data blocks
	// must already be reserved on disk, even if recovery itself loses power.
	if err == nil {
		err = syncAllocation(f)
	}
	if err = errors.Join(err, f.Close()); err != nil {
		return err
	}
	if err = os.Rename(f.Name(), filepath.Join(j.stage, "journal.json")); err != nil {
		return err
	}
	return syncDirectory(j.stage)
}

func loadJournal(dir string) (*journal, error) {
	entries, err := os.ReadDir(dir)
	if err != nil {
		return nil, err
	}
	var stage string
	for _, e := range entries {
		if !strings.HasPrefix(e.Name(), ".install-") {
			continue
		}
		if stage != "" || !e.IsDir() {
			return nil, errors.New("存在无法安全识别的恢复目录，请人工核对")
		}
		stage = filepath.Join(dir, e.Name())
	}
	if stage == "" {
		return nil, errors.New("没有可恢复的安装事务")
	}
	if err := trustedStage(dir, stage); err != nil {
		return nil, err
	}
	path := filepath.Join(stage, "journal.json")
	info, err := os.Lstat(path)
	if err != nil || !info.Mode().IsRegular() || info.Size() > 1<<20 {
		return nil, fmt.Errorf("缺少可信的升级日志，请保留恢复目录 %s", stage)
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	var j journal
	if err = json.Unmarshal(raw, &j); err != nil || !slices.Contains([]string{"prepared", "stopping", "locked", "switching", "starting", "restoring", "restarting", "committed"}, j.Phase) {
		return nil, fmt.Errorf("恢复日志异常或存在冲突，请核对 %s", stage)
	}
	j.stage = stage
	abs, err := filepath.Abs(dir)
	if err != nil || j.Dir != abs || !filepath.IsAbs(j.Profile) || filepath.Clean(j.Profile) != j.Profile || !filepath.IsAbs(j.Home) || filepath.Clean(j.Home) != j.Home {
		return nil, errors.New("原安装路径与恢复日志不一致")
	}
	if j.Launch != nil && (!j.Existing || j.Launch.validate() != nil || j.Before.Device == "") {
		return nil, errors.New("无法安全恢复原启动参数")
	}
	if j.Before.PolicySHA256 != "" {
		if raw, e := hex.DecodeString(j.Before.PolicySHA256); e != nil || len(raw) != sha256.Size || j.Launch == nil {
			return nil, errors.New("恢复日志中的代理配置摘要无效")
		}
	}
	if j.Existing {
		marker, err := os.ReadFile(filepath.Join(dir, "norain.profile"))
		if err != nil || strings.TrimSpace(string(marker)) != j.Profile {
			return nil, errors.New("原设备配置指针发生变化，暂停恢复")
		}
	}
	seen := map[string]bool{}
	for _, change := range j.Files {
		_, ok := j.target(change.Name)
		if !ok || seen[change.Name] || len(change.New) != 64 || change.Old != "" && len(change.Old) != 64 {
			return nil, errors.New("升级日志中的文件记录无效")
		}
		seen[change.Name] = true
	}
	return &j, nil
}

func digest(path string) (string, error) {
	info, err := os.Lstat(path)
	if os.IsNotExist(err) {
		return "", nil
	}
	if err != nil {
		return "", err
	}
	if info.Mode()&os.ModeSymlink != 0 {
		dst, err := os.Readlink(path)
		return sum("link:" + dst), err
	}
	if !info.Mode().IsRegular() {
		return "", fmt.Errorf("不是普通文件 %s", path)
	}
	f, err := os.Open(path)
	if err != nil {
		return "", err
	}
	defer f.Close()
	h := sha256.New()
	if _, err = io.Copy(h, f); err != nil {
		return "", err
	}
	return hex.EncodeToString(h.Sum(nil)), nil
}
func sum(data string) string { return fmt.Sprintf("%x", sha256.Sum256([]byte(data))) }

func (j *journal) target(name string) (string, bool) {
	// Journal records carry logical names. Never use an arbitrary persisted
	// path for deletion or restoration, even with a valid directory marker.
	switch name {
	case "@unit":
		return filepath.Join(j.Home, ".config/systemd/user/norain3.service"), true
	case "@enable":
		return filepath.Join(j.Home, ".config/systemd/user/default.target.wants/norain3.service"), true
	case "@link":
		return filepath.Join(j.Home, ".local/bin/norain3"), true
	case "@profile":
		return filepath.Join(j.Home, ".profile"), true
	case "@launcher":
		return filepath.Join(j.Dir, "status.sh"), true
	case "@menu":
		return filepath.Join(j.Home, ".local/share/applications/norain3.desktop"), true
	case "norain.profile":
		return filepath.Join(j.Dir, name), !j.Existing
	}
	if !filepath.IsLocal(name) || filepath.Clean(name) != name || !allowedPayload(filepath.ToSlash(name)) {
		return "", false
	}
	return filepath.Join(j.Dir, name), true
}

type Changes struct{ *journal }

func (c Changes) plan(path, old, next string) error {
	if c.journal == nil {
		return nil
	}
	for _, k := range []string{"@unit", "@enable", "@link", "@profile", "@launcher", "@menu"} {
		if expected, _ := c.target(k); path == expected {
			c.Files = append(c.Files, edit{k, old, next})
			return c.save("switching")
		}
	}
	return errors.New("拒绝修改非本安装管理的文件")
}

func linkAndSync(src, dst string) error {
	if err := os.Link(src, dst); err != nil {
		return err
	}
	if err := syncInode(dst); err != nil {
		return err
	}
	return syncDirectory(filepath.Dir(dst))
}

func (j *journal) discardStage() error {
	// The health probe shares the candidate inode. Persist the last unlink
	// on the surviving executable, including after resuming a committed run.
	bin := filepath.Join(j.Dir, "norain3")
	tool, _ := os.Lstat(filepath.Join(j.stage, "check-core"))
	installed, _ := os.Lstat(bin)
	shared := tool != nil && tool.Mode().IsRegular() && installed != nil && os.SameFile(tool, installed)
	err := os.RemoveAll(j.stage)
	if shared {
		err = errors.Join(err, syncInode(bin))
	}
	return errors.Join(err, syncDirectory(j.Dir))
}

// All installation moves stay on one filesystem, including nested docs.
// Persist the destination before retiring the old directory entry.
func moveAndSync(src, dst string) error {
	if err := os.Rename(src, dst); err != nil {
		return err
	}
	if err := syncInode(dst); err != nil {
		return err
	}
	if err := syncDirectory(filepath.Dir(dst)); err != nil {
		return err
	}
	if filepath.Dir(src) != filepath.Dir(dst) {
		return syncDirectory(filepath.Dir(src))
	}
	return nil
}

func (j *journal) switchFiles(names []string) error {
	for _, name := range names {
		name = filepath.FromSlash(name)
		dst, ok := j.target(name)
		if !ok {
			return errors.New("不是允许的程序文件")
		}
		src := filepath.Join(j.stage, name)
		old, err := digest(dst)
		if err != nil {
			return err
		}
		if old != "" {
			info, err := os.Lstat(dst)
			if err != nil || !info.Mode().IsRegular() {
				return fmt.Errorf("拒绝替换非普通文件 %s", name)
			}
			// Preserve restricted install permissions when replacing a file.
			if err = os.Chmod(src, info.Mode().Perm()); err != nil {
				return err
			}
			backup := filepath.Join(j.stage, "previous", name)
			if err = os.MkdirAll(filepath.Dir(backup), 0700); err != nil {
				return err
			}
			if err = linkAndSync(dst, backup); err != nil {
				return err
			}
			if err = syncDirectory(filepath.Join(j.stage, "previous")); err != nil {
				return err
			}
		}
		next, err := digest(src)
		if err != nil || next == "" {
			return errors.Join(errors.New("暂存文件不可用"), err)
		}
		j.Files = append(j.Files, edit{name, old, next})
		if err = j.save("switching"); err != nil {
			return err
		}
		if check, e := digest(dst); e != nil || check != old {
			return fmt.Errorf("切换期间文件被修改，保留 %s", name)
		}
		if err = moveAndSync(src, dst); err != nil {
			return err
		}
		if old != "" {
			// Replacing dst decrements the original inode's link count.
			if err = syncInode(filepath.Join(j.stage, "previous", name)); err != nil {
				return err
			}
		}
	}
	return nil
}

func (j *journal) undo(change edit) error {
	dst, ok := j.target(change.Name)
	if !ok {
		return errors.New("非法恢复路径")
	}
	current, err := digest(dst)
	if err != nil {
		return err
	}
	if current == change.Old {
		return nil
	}
	if current != change.New {
		return fmt.Errorf("文件已由其他进程修改，保留 %s", dst)
	}
	switch {
	case change.Old == "":
		err = os.Remove(dst)
	case change.Name == "@profile":
		b, e := os.ReadFile(dst)
		if e != nil || !strings.HasSuffix(string(b), addition) || sum(strings.TrimSuffix(string(b), addition)) != change.Old {
			return errors.New("用户 PATH 配置已变更")
		}
		f, e := os.OpenFile(dst, os.O_WRONLY, 0)
		if e != nil {
			return e
		}
		err = errors.Join(f.Truncate(int64(len(b)-len(addition))), f.Sync(), f.Close())
	case strings.HasPrefix(change.Name, "@"):
		return errors.New("非预期的用户文件覆盖记录")
	default:
		backup := filepath.Join(j.stage, "previous", change.Name)
		if hash, e := digest(backup); e != nil || hash != change.Old {
			return fmt.Errorf("无法验证原程序备份 %s", change.Name)
		}
		return moveAndSync(backup, dst)
	}
	if err != nil {
		return err
	}
	return syncDirectory(filepath.Dir(dst))
}

func (j *journal) rollbackFiles() error {
	var result error
	for i := len(j.Files) - 1; i >= 0; i-- {
		result = errors.Join(result, j.undo(j.Files[i]))
	}
	return result
}
