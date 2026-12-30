// Package networks manages the single-level catalog of independent profiles.
// The original directory is always the default network. A name is a selector,
// never a path supplied by another peer or a link to an external identity.
package networks

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"strings"
)

const Default = "default"
const Directory = "networks"
const ArchiveDirectory = "networks-archive"

var validName = regexp.MustCompile(`^[a-zA-Z0-9_一-鿿][a-zA-Z0-9_一-鿿-]{0,31}$`)
var reservedName = regexp.MustCompile(`^(DEFAULT|CON|PRN|AUX|NUL|COM[1-9]|LPT[1-9])$`)

func Validate(name string) error {
	if !validName.MatchString(name) || reservedName.MatchString(strings.ToUpper(name)) {
		return errors.New("网络名称需为 1 至 32 个汉字、英文字母、数字、下划线或非首位短横线，不能用 default 或系统保留名")
	}
	return nil
}

func realDirectory(path string) error {
	info, err := os.Lstat(path)
	if err != nil {
		return err
	}
	if linked(info) || !info.IsDir() {
		return fmt.Errorf("网络目录无效或指向链接 %q", path)
	}
	return nil
}

// Parent also recognizes a child passed via a junction or symlink as -dir.
// An alternative spelling must not bypass the root upgrade or login guard.
func Parent(dir string) (string, bool) {
	path, err := filepath.Abs(dir)
	if err != nil {
		return "", false
	}
	container := filepath.Dir(path)
	if !strings.EqualFold(filepath.Base(container), Directory) {
		if resolved, err := ResolveDirectory(path); err == nil {
			container = filepath.Dir(resolved)
		} else if os.IsNotExist(err) {
			// A new child may not exist yet, even if its parent is a link.
			container, _ = ResolveDirectory(container)
		}
		if !strings.EqualFold(filepath.Base(container), Directory) {
			return "", false
		}
	}
	return filepath.Dir(container), true
}

// CheckRoot also covers callers that passed a subnetwork path directly as
// -dir. Accessing its own network is fine, nesting another catalog is not.
func CheckRoot(base string) error {
	if _, nested := Parent(base); nested {
		return errors.New("请在主配置目录管理网络，不能嵌套创建子网络")
	}
	if err := realDirectory(base); err != nil && !os.IsNotExist(err) {
		return err
	}
	return nil
}

// A subdirectory can itself be valid while containing a link to another
// profile's control token, private key or state. Reject those before use.
func checkFiles(dir string) error {
	entries, err := os.ReadDir(dir)
	if err != nil {
		return err
	}
	for _, entry := range entries {
		name := strings.ToLower(entry.Name())
		if name == Directory {
			return errors.New("检测到嵌套网络目录")
		}
		// Users may keep other files and folders in a profile. Only names
		// the application opens as state have to be regular files.
		switch name {
		case "device.key", "provider.key", "app-proxy.key", "acme.key", "control.key", "network.nri", "membership.guard",
			"core.lock", "write.lock", "write.guard", "node-errors.log", "status.json", "networks-run.json", "shared-adapter-slots.json",
			"proxy-settings.json", "transfers.json", "manual-proxy-lease.json", "dns-lease.json",
			"routes-recovery.json", "desktop-reconnect", "desktop-tray-exit", "provider-paused", "control-cache.json", "desktop-retry", "tun-name.txt", "enhanced-rules.txt":
		default:
			continue
		}
		info, err := entry.Info()
		if errors.Is(err, os.ErrNotExist) {
			continue // A lock or retired API endpoint can disappear during a scan.
		}
		if err != nil {
			return err
		}
		if linked(info) || !info.Mode().IsRegular() {
			return fmt.Errorf("拒绝非普通网络配置文件 %q", name)
		}
		// A hard link looks like a regular file. A shared control.key can
		// direct commands at a different profile, while the log is appended
		// in place and could write through to an unrelated file.
		switch name {
		case "device.key", "control.key", "provider.key", "app-proxy.key", "acme.key", "node-errors.log":
			shared, err := hardLinked(filepath.Join(dir, entry.Name()), info)
			if errors.Is(err, os.ErrNotExist) {
				continue
			}
			if err != nil || shared {
				return fmt.Errorf("无法确认网络文件 %q 独立，拒绝使用硬链接", name)
			}
		}
	}
	return nil
}

// Children validates the complete catalog before exposing any profile. On a
// case-sensitive filesystem it is possible to create names that collide after
// copying the installation to Windows, so reject ambiguous catalogs everywhere.
func Children(base string) (map[string]string, error) {
	return catalog(base, Directory)
}

func Archived(base string) (map[string]string, error) {
	return catalog(base, ArchiveDirectory)
}

// Archive entries must never be loaded as a live -dir profile.
func IsArchived(path string) bool {
	under := func(p string) bool {
		return strings.EqualFold(filepath.Base(filepath.Dir(filepath.Clean(p))), ArchiveDirectory)
	}
	abs, err := filepath.Abs(path)
	if err != nil || under(abs) {
		return true
	}
	resolved, err := ResolveDirectory(abs)
	return err == nil && under(resolved)
}

func catalog(base, folder string) (map[string]string, error) {
	result := make(map[string]string)
	dir := filepath.Join(base, folder)
	if err := realDirectory(dir); err != nil {
		if os.IsNotExist(err) {
			return result, nil
		}
		return nil, err
	}
	if err := realDirectory(base); err != nil {
		return nil, err
	}
	entries, err := os.ReadDir(dir)
	if err != nil {
		return nil, err
	}
	seen := map[string]bool{}
	for _, entry := range entries {
		name := entry.Name()
		info, err := entry.Info()
		if err != nil {
			return nil, err
		}
		if linked(info) {
			return nil, fmt.Errorf("拒绝链接形式的网络目录 %q", name)
		}
		if !info.IsDir() {
			continue
		}
		if err := Validate(name); err != nil {
			return nil, fmt.Errorf("%q: %w", name, err)
		}
		key := strings.ToUpper(name)
		if seen[key] {
			return nil, fmt.Errorf("网络名称存在大小写冲突 %q", name)
		}
		seen[key] = true
		child := filepath.Join(dir, name)
		if err := checkFiles(child); err != nil {
			return nil, fmt.Errorf("%q: %w", name, err)
		}
		result[name] = child
	}
	return result, nil
}

// Add requires the caller to hold the existing root profile write lock. It
// only reserves a private directory. Enrollment generates keys separately.
func Add(base, name string) error {
	if err := CheckRoot(base); err != nil {
		return err
	}
	if err := Validate(name); err != nil {
		return err
	}
	if err := realDirectory(base); err != nil {
		return err
	}
	children, err := Children(base)
	if err != nil {
		return err
	}
	for registered := range children {
		if strings.EqualFold(name, registered) {
			return errors.New("网络名称已存在或仅大小写不同")
		}
	}
	root, err := os.OpenRoot(base)
	if err != nil {
		return err
	}
	defer root.Close()
	if err = root.Mkdir(Directory, 0700); err != nil && !os.IsExist(err) {
		return err
	}
	if err = realDirectory(filepath.Join(base, Directory)); err != nil {
		return err
	}
	return root.Mkdir(filepath.Join(Directory, name), 0700)
}
