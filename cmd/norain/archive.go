package main

import (
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"maps"
	"os"
	"path/filepath"
	"slices"
	"strings"

	"norain.local/norain/internal/instancelock"
	"norain.local/norain/internal/networks"
)

const archiveMarker = ".norain-archived"

// Only directories moved by this application can be restored or purged.
func (d profile) archivedNetworks() (map[string]profile, error) {
	dirs, err := networks.Archived(string(d))
	if err != nil {
		return nil, err
	}
	out := make(map[string]profile, len(dirs))
	for name, path := range dirs {
		p := profile(path)
		marker := p.path(archiveMarker)
		info, e := os.Lstat(marker)
		if os.IsNotExist(e) {
			continue
		} // Files kept after uninstall are not identities.
		if e != nil || !info.Mode().IsRegular() || info.Size() > 256 {
			return nil, fmt.Errorf("归档标记异常 %s", name)
		}
		data, e := os.ReadFile(marker)
		if e != nil || string(data) != name {
			return nil, fmt.Errorf("归档名称与标记不符 %s", name)
		}
		out[name] = p
	}
	return out, nil
}

func (d profile) listArchived(args []string) error {
	if len(args) > 2 || len(args) == 2 && args[1] != "-json" {
		return errors.New(networkCatalogUsage)
	}
	entries, err := d.archivedNetworks()
	if err != nil {
		return err
	}
	rows := make([]networkRow, 0, len(entries))
	for _, name := range slices.Sorted(maps.Keys(entries)) {
		row := entries[name].describeNetwork(name)
		rows = append(rows, row)
	}
	if len(args) == 2 {
		return json.NewEncoder(os.Stdout).Encode(rows)
	}
	for _, r := range rows {
		fmt.Printf("%-16s %-10s device=%s %s\n", r.Name, r.State, r.Device, r.Error)
	}
	return nil
}

func (d profile) checkNoLeases() error {
	for _, name := range []string{"dns-lease.json", "routes-recovery.json", "manual-proxy-lease.json"} {
		if _, err := os.Lstat(d.path(name)); !os.IsNotExist(err) {
			return fmt.Errorf("存在待恢复的网络记录 %s，请先在原网络执行恢复", name)
		}
	}
	return nil
}

func (d profile) changeArchive(args []string) error {
	if len(args) < 2 {
		return errors.New(networkCatalogUsage)
	}
	action, name := args[0], args[1]
	if action == "remove" {
		action = "archive"
	}
	if err := networks.Validate(name); err != nil {
		return err
	}
	f := flag.NewFlagSet(action, flag.ContinueOnError)
	apply := f.Bool("apply", false, "确认执行")
	id := f.String("device-id", "", "核对目标设备完整指纹，空网络使用 none")
	if err := f.Parse(args[2:]); err != nil {
		return err
	}
	if f.NArg() != 0 {
		return errors.New(networkCatalogUsage)
	}
	if action == "delete" && *apply && *id == "" {
		return errors.New("永久删除须先预览并提供 -device-id 完整设备指纹，空归档请指定 -device-id none")
	}
	change := func() error {
		src, dst := networks.Directory, networks.ArchiveDirectory
		if action != "archive" {
			src, dst = dst, src
		}
		active, err := d.childNetworks()
		if err != nil {
			return err
		}
		archived, err := d.archivedNetworks()
		if err != nil {
			return err
		}
		p, others := active[name], archived
		if action != "archive" {
			p, others = archived[name], active
		}
		if p == "" {
			return errors.New("找不到目标网络，请检查所在列表和别名大小写")
		}
		if action != "delete" {
			for alias := range others {
				if strings.EqualFold(alias, name) {
					return errors.New("目标列表已有同名网络，不能覆盖")
				}
			}
			if _, e := os.Lstat(d.path(filepath.Join(dst, name))); !os.IsNotExist(e) {
				return errors.New("目标目录已存在或无法检查，不会覆盖")
			}
		}
		var lock *os.File
		var writer *instancelock.Writer
		if *apply {
			var e error
			lock, e = instancelock.Acquire(string(p))
			if e != nil {
				return e
			}
			defer lock.Close()
			writer, e = instancelock.AcquireWriter(string(p))
			if e != nil {
				return errors.New("网络正在写入或升级，请稍后重试")
			}
			defer func() {
				if writer != nil {
					writer.Close()
				}
			}()
		} else {
			if busy, e := instancelock.Busy(string(p)); e != nil || busy {
				return instancelock.ErrBusy
			}
			if e := instancelock.CheckWriter(string(p)); e != nil {
				return errors.New("网络正在写入或升级")
			}
		}
		if busy, e := p.legacyRunning(); e != nil || busy {
			return errors.New("无法确认网络已停机，请先退出该网络的窗口和节点")
		}
		if err = p.checkNoLeases(); err != nil {
			return err
		}
		row := p.describeNetwork(name)
		if row.Error != "" {
			return errors.New(row.Error)
		}
		expected := row.DeviceID
		if expected == "" {
			expected = "none"
		}
		if *id != "" && *id != expected {
			return errors.New("所选网络的设备身份已变化，请刷新列表后核对")
		}
		switch action {
		case "archive":
			fmt.Printf("将从本机移除并归档 %s，保留身份、授权和文件，不会退出网络或影响其他成员。\n", name)
		case "restore":
			fmt.Printf("将恢复 %s 到网络列表，不自动启动。\n", name)
		case "delete":
			if row.State == "owner" {
				r, e := p.read()
				if e != nil {
					return e
				}
				if len(r.Members) > 1 {
					return errors.New("该建网者仍有其他成员，请先恢复归档并转移建网者或解散网络")
				}
			}
			if _, e := p.settingsFiles(true); e != nil {
				return e
			}
			fmt.Printf("将永久删除归档 %s 的本机身份、授权和记录，保留个人及收发文件，不撤销远端成员资格。设备指纹 %s\n", name, expected)
		default:
			return errors.New(networkCatalogUsage)
		}
		if !*apply {
			fmt.Println("仅预览。确认后追加 -apply -device-id", expected)
			return nil
		}
		// os.Root prevents traversing outside the checked configuration tree.
		root, e := os.OpenRoot(string(d))
		if e != nil {
			return e
		}
		defer root.Close()
		// Windows will not rename a folder with a locked file open in it.
		// The parent stays locked. Child writers check that lock both
		// before and after acquiring their own, including at startup.
		move := func(from, to string) error {
			err := writer.Close()
			writer = nil
			if err != nil {
				return err
			}
			if err := lock.Close(); err != nil {
				return err
			}
			return root.Rename(from, to)
		}
		if action == "delete" {
			files, err := p.settingsFiles(true)
			if err != nil {
				return err
			}
			if err = checkRemovable(files); err != nil {
				return err
			}
			// Keep payloads and unknown files together outside both catalogs.
			// The instance lock is a persistent file, never unlink a held lock.
			keep, e := os.MkdirTemp(string(d), "network-files-"+name+"-")
			if e != nil {
				return e
			}
			dest := filepath.Join(filepath.Base(keep), name)
			if e = move(filepath.Join(src, name), dest); e != nil {
				os.Remove(keep)
				return fmt.Errorf("保留目录移动失败，原归档和身份已保留: %w", e)
			}
			p = profile(d.path(dest))
			for i, file := range files {
				files[i] = p.path(filepath.Base(file))
			}
			if err = clearKnown(files); err != nil {
				if back := root.Rename(dest, filepath.Join(src, name)); back != nil {
					return fmt.Errorf("清理未完成，剩余身份和文件保存在 %s，请妥善保管: %w", p, errors.Join(err, back))
				}
				p = profile(d.path(filepath.Join(src, name)))
				os.Remove(keep)
				return fmt.Errorf("清理未完成，请核对原归档: %w", err)
			}
			if e = os.Remove(p.path(archiveMarker)); e != nil {
				return e
			}
			fmt.Printf("已删除归档，保留文件位置 %s\n", p)
			if err := d.releaseSharedSlot(row.DeviceID); err != nil {
				return fmt.Errorf("已删除归档，未能释放共享网卡编号: %w", err)
			}
			return nil
		}
		if e = root.Mkdir(dst, 0700); e != nil && !os.IsExist(e) {
			return e
		}
		if action == "archive" {
			h, e := os.OpenFile(p.path(archiveMarker), os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0600)
			if e != nil {
				return fmt.Errorf("无法创建归档标记: %w", e)
			}
			_, err = h.WriteString(name)
			if err = errors.Join(err, h.Sync(), h.Close()); err != nil {
				os.Remove(p.path(archiveMarker))
				return err
			}
		}
		target := filepath.Join(dst, name)
		if e = move(filepath.Join(src, name), target); e != nil {
			if action == "archive" {
				os.Remove(p.path(archiveMarker))
			}
			return fmt.Errorf("移动网络失败，原目录保留: %w", e)
		}
		p = profile(d.path(target))
		if action == "restore" {
			if e = os.Remove(p.path(archiveMarker)); e != nil {
				return fmt.Errorf("已恢复，无法清理归档标记: %w", e)
			}
		}
		fmt.Println("已完成", name)
		return nil
	}
	if !*apply {
		return change()
	}
	if _, err := os.Stat(string(d)); err != nil {
		return err
	}
	return d.locked(change)
}
