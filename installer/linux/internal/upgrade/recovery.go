package upgrade

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
)

// Recovery always uses a fresh copy of the embedded candidate for validation.
// Never execute a tool from a previous transaction's recovery directory.
func (o Options) recover(payload []byte, op operations, report func(int, string)) error {
	j, err := loadJournal(o.Dir)
	if err != nil {
		return err
	}
	if j.Profile != o.Profile || j.Home != o.Home || j.Existing != o.Existing {
		return errors.New("原安装用户或配置已改变，无法自动恢复")
	}
	if o.audit != nil {
		o.audit.From = knownCore(j.OldCore)
	}
	// Before the first stop or write lock, staging has no live effects.
	if j.Phase == "prepared" {
		if err = j.releaseInterruptedLock(); err != nil {
			return err
		}
	} else if j.Phase != "committed" {
		if err = checkDocs(o.Dir); err != nil {
			return err
		}
		// Keep fresh recovery tools inside the private transaction so a
		// second interruption cannot leave them in the installation.
		temp, err := os.MkdirTemp(j.stage, ".recover-check-*")
		if err != nil {
			return err
		}
		defer os.RemoveAll(temp)
		if _, err = extract(payload, temp, report); err != nil {
			return err
		}
		report(55, "检测到未完成的安装，正在恢复原程序")
		if o.audit != nil {
			o.audit.Rollback = "incomplete"
		}
		if err = j.restore(op, filepath.Join(temp, "norain3"), nil); err != nil {
			return fmt.Errorf("恢复未完成，保留 %s: %w", j.stage, err)
		}
		if o.audit != nil {
			o.audit.Rollback = "restored"
		}
	}
	if err = j.discardStage(); err != nil {
		return err
	}
	report(100, "已处理上次安装的恢复记录并完成清理。若要开始下一次升级，请重新运行安装器。")
	if o.audit != nil {
		o.audit.Verification = "recovered"
	}
	return nil
}

func (j *journal) restore(op operations, tool string, lock *os.File) (result error) {
	defer func() {
		if lock != nil {
			result = errors.Join(result, j.release(lock))
		}
	}()
	bin := filepath.Join(j.Dir, "norain3")
	if j.Phase == "prepared" || j.Launch == nil && len(j.Files) == 0 {
		if lock == nil {
			return j.releaseInterruptedLock()
		}
		return nil
	}
	if lock == nil {
		current, err := op.running()
		if err != nil {
			return err
		}
		if current != nil {
			if j.Launch == nil || !current.sameMode(*j.Launch) {
				return errors.New("遇到其他运行实例，保留现场")
			}
			hash, err := digest(bin)
			if err != nil {
				return err
			}
			if hash == j.OldCore && (j.Phase == "stopping" || j.Phase == "restarting") {
				// Original survived a rejected stop, or was restarted before
				// we lost power a second time.
				_, err := op.waitForNode(tool, j)
				return err
			}
			var candidate string
			for _, file := range j.Files {
				if file.Name == "norain3" {
					candidate = file.New
				}
			}
			if hash != candidate || candidate == "" {
				return errors.New("正在运行的程序不属于本次更新")
			}
			if err = op.stop(*current); err != nil {
				return err
			}
		} else if j.Launch != nil && j.Launch.Service != "" && (j.Phase == "starting" || j.Phase == "restarting" || j.Phase == "restoring") {
			if err = op.pause(*j.Launch); err != nil {
				return err
			}
		}
		lock, err = j.acquireWith(true, (*os.File).Sync, syncDirectory)
		if err != nil {
			return err
		}
	}
	if err := j.save("restoring"); err != nil {
		return err
	}
	if err := j.rollbackFiles(); err != nil {
		// A conflicting edit is not safe to retry automatically.
		_ = j.save("conflict")
		return err
	}
	if j.Launch != nil {
		if err := trustedExecutable(bin); err != nil {
			return err
		}
		hash, err := digest(bin)
		if err != nil || hash != j.OldCore {
			return errors.New("无法验证还原后的程序，已停止自动启动")
		}
		if err = op.identity(tool, j.Before); err != nil {
			return err
		}
		// The candidate may have crashed with proxy routes still active.
		// Only its trusted helper may remove them while the core lock is held.
		if j.Before.PolicySHA256 != "" && op.cleanupPolicy != nil {
			if err = j.verifyPolicy(); err != nil {
				return err
			}
			if err = op.cleanupPolicy(tool, j.policyPath(), j.Before.PolicySHA256); err != nil {
				return fmt.Errorf("恢复原节点前清理候选代理失败: %w", err)
			}
		}
		if err = j.save("restarting"); err != nil {
			return err
		}
	}
	err := j.release(lock)
	lock = nil
	if err != nil {
		return err
	}
	if j.Launch != nil {
		if err = op.start(*j.Launch); err != nil {
			return err
		}
		if _, err = op.waitForNode(tool, j); err != nil {
			return err
		}
	}
	return j.save("committed")
}
