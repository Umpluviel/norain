package upgrade

import (
	"archive/zip"
	"bytes"
	"errors"
	"fmt"
	"io"
	"os"
	"path"
	"path/filepath"
	"strings"
	"time"

	"norain.local/norain/internal/instancelock"
)

type Options struct {
	audit                                      *resultRecord
	Dir, Profile, Home                         string
	Existing, Startup, Path, Shortcut, Recover bool
}

func allowedPayload(name string) bool {
	return name == "norain3" || name == "README.md" || name == "THIRD-PARTY-NOTICES.txt" || name == "Norain3.0开发目标.md" || path.Dir(name) == "docs" && path.Ext(name) == ".md"
}

func extract(payload []byte, temp string, report func(int, string)) ([]string, error) {
	z, err := zip.NewReader(bytes.NewReader(payload), int64(len(payload)))
	if err != nil {
		return nil, err
	}
	names := []string{}
	seen := map[string]bool{}
	needed := uint64(2 << 20)
	for _, f := range z.File {
		name := f.Name
		if !allowedPayload(name) || !filepath.IsLocal(name) || path.Clean(name) != name || strings.Contains(name, "\\") || !f.Mode().IsRegular() || seen[name] || f.UncompressedSize64 > 1<<30 {
			return nil, fmt.Errorf("安装包条目无效 %s", name)
		}
		seen[name] = true
		needed += f.UncompressedSize64
	}
	if !seen["norain3"] {
		return nil, errors.New("安装包缺少 norain3")
	}
	if err = checkSpace(temp, needed); err != nil {
		return nil, err
	}
	for i, f := range z.File {
		name := f.Name
		report(5+45*i/len(z.File), "解压 "+name)
		mode := os.FileMode(0644)
		if name == "norain3" {
			mode = 0755
		}
		dst := filepath.Join(temp, name)
		if err = os.MkdirAll(filepath.Dir(dst), 0755); err != nil {
			return nil, err
		}
		src, e := f.Open()
		if e != nil {
			return nil, e
		}
		target, e := os.OpenFile(dst, os.O_CREATE|os.O_EXCL|os.O_WRONLY, mode)
		if e != nil {
			src.Close()
			return nil, e
		}
		_, e = io.Copy(target, src)
		if e = errors.Join(e, src.Close(), target.Sync(), target.Close()); e != nil {
			return nil, e
		}
		if name != "norain3" {
			names = append(names, name)
		}
	}
	return names, nil
}

func (o Options) Install(payload []byte, report func(int, string)) error {
	started := time.Now()
	o.audit = &resultRecord{At: started.UTC(), Target: "3.0.2-dev.2", From: "unknown", Rollback: "none", Verification: "failed"}
	err := o.transaction(payload, func(n int, s string) { o.audit.Stage = n; report(n, s) }, o.operations())
	o.audit.Duration = time.Since(started).Milliseconds()
	if (o.Existing || err == nil) && trustedStage(o.Dir) == nil {
		if e := o.audit.write(o.Dir); e != nil {
			report(o.audit.Stage, "本次结果报告未能保存，安装事务结果不变。")
		}
	}
	return err
}

// The caller owns an exclusive flock on the installation directory throughout
// preflight, handoff, health verification and (if needed) rollback.
func (o Options) transaction(payload []byte, report func(int, string), op operations) (result error) {
	report(2, "检查原配置目录与恢复记录")
	_, existing, err := Resolve(o.Dir, o.Profile)
	if err != nil {
		return err
	}
	if existing != o.Existing {
		return errors.New("安装目录状态已改变，请重新运行安装器")
	}
	if err = trustedStage(o.Dir); err != nil {
		return err
	}
	entries, err := os.ReadDir(o.Dir)
	if err != nil {
		return err
	}
	for _, entry := range entries {
		if strings.HasPrefix(entry.Name(), ".install-") {
			return o.recover(payload, op, report)
		}
	}
	if o.Recover {
		return errors.New("没有可恢复的安装事务")
	}
	// Never conflate product files with the profile to be preserved.
	if o.Profile == o.Dir {
		return errors.New("程序和设备配置需要独立的目录")
	}
	temp, err := os.MkdirTemp(o.Dir, ".install-*")
	if err != nil {
		return err
	}
	j := &journal{Dir: o.Dir, Home: o.Home, Profile: o.Profile, Existing: o.Existing, stage: temp}
	preserve := false
	defer func() {
		if !preserve {
			result = errors.Join(result, j.discardStage())
		}
	}()
	// A legacy launcher can leave a new log inode dirty for the lifetime
	// of the old process. Make it durable before publishing any handoff
	// intent, including the interval between "stopping" and lock acquisition.
	if existing {
		if err = j.syncRuntimeLog(); err != nil {
			return err
		}
	}
	if err = j.save("prepared"); err != nil {
		return err
	}
	names, err := extract(payload, temp, report)
	if err != nil {
		return err
	}
	report(53, "检查原设备身份、空间与正在运行的节点")
	staged := filepath.Join(temp, "norain3")
	tool := filepath.Join(temp, "check-core")
	if err = linkAndSync(staged, tool); err != nil {
		return err
	}
	bin := filepath.Join(o.Dir, "norain3")
	if existing {
		if err = trustedExecutable(bin); err != nil {
			return err
		}
		if j.OldCore, err = digest(bin); err != nil {
			return err
		}
		if o.audit != nil {
			o.audit.From = knownCore(j.OldCore)
		}
		if j.Launch, err = op.running(); err != nil {
			return err
		}
		if op.preflight != nil {
			if err = op.preflight(j.Launch); err != nil {
				return err
			}
		}
	}
	if j.Launch != nil {
		if err = j.captureHealth(op, tool); err != nil {
			return err
		}
		report(54, fmt.Sprintf("准备交接原实例，当前可达成员 %d，文件任务 %d", j.Before.Peers, j.Before.Jobs))
	} else if err = op.check(staged, o.Profile, true); err != nil {
		return err
	}
	if !existing {
		if err = os.MkdirAll(o.Profile, 0700); err != nil {
			return err
		}
		marker := filepath.Join(temp, "norain.profile")
		if err = os.WriteFile(marker, []byte(o.Profile+"\n"), 0600); err != nil {
			return err
		}
		if err = syncInode(marker); err != nil {
			return err
		}
		names = append(names, "norain.profile")
	}
	if err = o.preflightSpace(temp); err != nil {
		return err
	}
	// Leave enough room for rollback journal writes if a subsequent
	// configuration copy or system integration exhausts the filesystem.
	reserve := filepath.Join(temp, ".reserve")
	if err = os.WriteFile(reserve, make([]byte, 128<<10), 0600); err != nil {
		return err
	}
	if err = syncInode(reserve); err != nil {
		return err
	}
	if err = j.save("prepared"); err != nil {
		return err
	}
	if err = syncDirectory(o.Dir); err != nil {
		return err
	}
	var lock *os.File
	defer func() {
		if result != nil {
			_ = os.Remove(reserve)
			report(95, "安装未完成，正在恢复原程序")
			if err := j.restore(op, tool, lock); err != nil {
				preserve = true
				if o.audit != nil {
					o.audit.Rollback = "incomplete"
				}
				result = errors.Join(result, fmt.Errorf("未能完全恢复，已保留恢复目录 %s: %w", temp, err))
			} else if j.Launch != nil {
				report(99, "原程序已恢复并通过本地健康检查")
			}
			if !preserve && o.audit != nil {
				o.audit.Rollback = "restored"
			}
		}
	}()
	if j.Launch != nil {
		if err = j.save("stopping"); err != nil {
			return err
		}
		report(55, "等待原节点正常退出并释放资源")
		if err = op.stop(*j.Launch); err != nil {
			return err
		}
	}
	if lock, err = j.acquire(); err != nil {
		return err
	}
	// Recheck under both locks in case shutdown created or replaced the log.
	if err = j.syncRuntimeLog(); err != nil {
		return err
	}
	if err = j.save("locked"); err != nil {
		return err
	}
	if err = op.check(staged, o.Profile, false); err != nil {
		return err
	}
	report(60, "在私有恢复目录校验配置副本")
	if err = op.snapshot(tool, o.Profile, filepath.Join(temp, "profile")); err != nil {
		return err
	}
	report(65, "备份原文件并切换程序")
	if err = checkDocs(o.Dir); err != nil {
		return err
	}
	if err = j.switchFiles(append(names, "norain3")); err != nil {
		return err
	}
	report(76, "验证新程序和原设备配置")
	if _, _, err = installed(o.Dir, o.Profile); err != nil {
		return err
	}
	if j.Launch != nil {
		err = op.identity(bin, j.Before)
	} else {
		err = op.check(bin, o.Profile, false)
	}
	if err != nil {
		return err
	}
	report(85, "检查登录启动、应用菜单和 PATH")
	if err = o.integrate(&Changes{j}, bin); err != nil {
		return err
	}
	if err = j.save("starting"); err != nil {
		return err
	}
	err = j.release(lock)
	lock = nil
	if err != nil {
		return err
	}
	message := "安装完成，保留原离线状态。PATH 变更在重新登录后生效。"
	verification := "offline"
	if j.Launch != nil {
		report(90, "按原参数启动并验证设备、网络及文件任务")
		if err = op.start(*j.Launch); err != nil {
			return err
		}
		pending, err := op.waitForNode(tool, j)
		if err != nil {
			return err
		}
		message = "升级完成，原节点已恢复并通过本地健康检查。"
		verification = "ready"
		if pending {
			verification = "pending"
			message = "本机已恢复，部分外部连接或出口仍待验证，请检查网络状态。"
		}
	}
	if err = j.save("committed"); err != nil {
		return err
	}
	if o.audit != nil {
		o.audit.Verification = verification
	}
	report(100, message)
	return nil
}

func checkDocs(dir string) error {
	docs := filepath.Join(dir, "docs")
	if err := os.Mkdir(docs, 0755); err != nil && !os.IsExist(err) {
		return err
	}
	info, err := os.Lstat(docs)
	if err != nil || !info.IsDir() {
		return errors.New("安装目录中的 docs 不是普通目录")
	}
	return nil
}

func (o Options) preflightSpace(stage string) error {
	required := uint64(2 << 20)
	dirs := []string{o.Profile}
	networks := filepath.Join(o.Profile, "networks")
	if info, err := os.Lstat(networks); err == nil {
		if !info.IsDir() {
			return errors.New("子网络目录异常")
		}
		children, err := os.ReadDir(networks)
		if err != nil {
			return err
		}
		for _, child := range children {
			if child.IsDir() {
				dirs = append(dirs, filepath.Join(networks, child.Name()))
			}
		}
	} else if !os.IsNotExist(err) {
		return err
	}
	for _, dir := range dirs {
		n, err := profileBytes(dir)
		if err != nil {
			return err
		}
		required += n
	}
	if err := checkSpace(o.Profile, 1<<20); err != nil {
		return err
	}
	return checkSpace(stage, required)
}

func profileBytes(dir string) (uint64, error) {
	required := uint64(16 << 10) // manifest and directory entries
	entries, err := os.ReadDir(dir)
	if err != nil {
		return 0, err
	}
	for _, entry := range entries {
		if !entry.Type().IsRegular() {
			continue
		}
		info, e := entry.Info()
		if e != nil {
			return 0, e
		}
		if strings.HasSuffix(entry.Name(), ".json") || strings.HasSuffix(entry.Name(), ".key") || strings.HasSuffix(entry.Name(), ".nri") || strings.HasSuffix(entry.Name(), ".txt") || strings.HasSuffix(entry.Name(), ".guard") {
			required += uint64(info.Size())
		}
	}
	return required, nil
}

func (j *journal) lockFiles() (string, string) {
	return filepath.Join(j.Profile, ".norain-lock-"+filepath.Base(j.stage)), filepath.Join(j.Profile, "write.lock")
}

func (j *journal) syncRuntimeLog() error {
	path := filepath.Join(j.Profile, "node-errors.log")
	info, err := os.Lstat(path)
	if os.IsNotExist(err) {
		return nil
	}
	if err != nil || !info.Mode().IsRegular() {
		return errors.Join(errors.New("无法确认原节点日志文件，请核对 node-errors.log"), err)
	}
	if err := syncInode(path); err != nil {
		return fmt.Errorf("无法同步原节点日志: %w", err)
	}
	return syncDirectory(j.Profile)
}

// A hard link records ownership even if power fails midway. A lock created
// by an older process must never be removed merely because it looks stale.
func (j *journal) acquire() (*os.File, error) {
	return j.acquireWith(false, (*os.File).Sync, syncDirectory)
}

// Directory fsync does not persist a new inode or its link count on all
// filesystems. Hold the kernel lock across every legacy lock transition,
// including recovery after a hard power cut. The two callbacks let tests
// fail individual durability boundaries without replacing the filesystem.
func (j *journal) acquireWith(resume bool, syncFile func(*os.File) error, syncDir func(string) error) (*os.File, error) {
	core, err := instancelock.Acquire(j.Profile)
	if err != nil {
		return nil, err
	}
	if err = syncFile(core); err != nil {
		return nil, errors.Join(err, core.Close())
	}
	token, lock := j.lockFiles()
	existing, err := os.Lstat(token)
	if err != nil && !os.IsNotExist(err) {
		return nil, errors.Join(err, core.Close())
	}
	if existing != nil && (!resume || !existing.Mode().IsRegular() || existing.Size() != 0) {
		return nil, errors.Join(errors.New("无法确认事务写入锁的归属"), core.Close())
	}
	current, err := os.Lstat(lock)
	if err != nil && !os.IsNotExist(err) {
		return nil, errors.Join(err, core.Close())
	}
	if current != nil && (existing == nil || !os.SameFile(existing, current)) {
		return nil, errors.Join(errors.New("设备配置写入锁属于其他操作"), core.Close())
	}
	flags := os.O_WRONLY
	if existing == nil {
		flags |= os.O_CREATE | os.O_EXCL
	}
	f, err := openLockToken(token, flags)
	if err != nil {
		return nil, errors.Join(err, core.Close())
	}
	opened, statErr := f.Stat()
	ensure := func() error {
		if statErr != nil || !opened.Mode().IsRegular() || opened.Size() != 0 || existing != nil && !os.SameFile(existing, opened) {
			return errors.New("设备配置写入锁已被替换")
		}
		if current == nil {
			// First persist a single, recognisable owner. A crash between
			// these steps leaves a token-only state that we can resume.
			if err := syncFile(f); err != nil {
				return err
			}
			if err := syncDir(j.Profile); err != nil {
				return err
			}
			if info, e := os.Lstat(token); e != nil || !os.SameFile(opened, info) || info.Size() != 0 {
				return errors.New("设备配置写入锁在建立硬链接之前发生变化")
			}
			if err := os.Link(token, lock); err != nil {
				return err
			}
		}
		// Never unlink a surviving pair merely to acquire it again.
		if err := syncFile(f); err != nil {
			return err
		}
		if err := syncDir(j.Profile); err != nil {
			return err
		}
		for _, name := range []string{token, lock} {
			info, e := os.Lstat(name)
			if e != nil || !os.SameFile(opened, info) || info.Size() != 0 {
				return errors.New("设备配置写入锁在交接期间发生变化")
			}
		}
		return nil
	}
	if err = errors.Join(ensure(), f.Close()); err != nil {
		if info, e := os.Lstat(token); existing == nil && statErr == nil && e == nil && os.SameFile(opened, info) {
			err = errors.Join(err, j.removeOwnLock())
		}
		return nil, errors.Join(fmt.Errorf("无法独占设备配置: %w", err), core.Close())
	}
	return core, nil
}

// Even before the first file switch, a crashed installer may have created
// both names. Do not remove either while another process has the core lock.
func (j *journal) releaseInterruptedLock() error {
	token, _ := j.lockFiles()
	if _, err := os.Lstat(token); os.IsNotExist(err) {
		return nil
	} else if err != nil {
		return err
	}
	core, err := instancelock.Acquire(j.Profile)
	if err != nil {
		return err
	}
	return j.release(core)
}

func (j *journal) removeOwnLock() error {
	token, lock := j.lockFiles()
	info, err := os.Lstat(token)
	if os.IsNotExist(err) {
		return nil
	}
	if err != nil {
		return fmt.Errorf("无法验证原写入锁: %w", err)
	}
	if !info.Mode().IsRegular() || info.Size() != 0 {
		return errors.New("无法验证原写入锁")
	}
	current, err := os.Lstat(lock)
	if err == nil && os.SameFile(info, current) {
		if err = os.Remove(lock); err != nil {
			return err
		}
		// Flush unlink before removing the evidence of ownership. Recovery
		// can safely finish a partially released lock after a power cut.
		if err = syncInode(token); err != nil {
			return err
		}
		if err = syncDirectory(j.Profile); err != nil {
			return err
		}
	} else if err != nil && !os.IsNotExist(err) {
		return err
	}
	if next, e := os.Lstat(token); e != nil || !os.SameFile(info, next) {
		return errors.New("写入锁已变化，请核对原事务")
	}
	if err = os.Remove(token); err != nil {
		return err
	}
	return syncDirectory(j.Profile)
}

func (j *journal) release(core *os.File) error {
	return errors.Join(j.removeOwnLock(), core.Close())
}
