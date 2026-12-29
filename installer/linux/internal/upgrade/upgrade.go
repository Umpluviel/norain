package upgrade

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
)

// Resolve reads the installed pointer before prompting and again under the
// installer lock. An existing installation must never fall back to a new path.
func Resolve(dir, requested string) (profile string, existing bool, err error) {
	entries, err := os.ReadDir(dir)
	if os.IsNotExist(err) || err == nil && len(entries) == 0 {
		return requested, false, nil
	}
	if err != nil {
		return "", false, err
	}
	for _, entry := range entries {
		if strings.HasPrefix(entry.Name(), ".install-") {
			j, err := loadJournal(dir)
			if err != nil {
				return "", false, err
			}
			if requested != "" {
				abs, err := filepath.Abs(requested)
				if err != nil || abs != j.Profile {
					return "", false, errors.New("未完成的升级属于其他配置目录")
				}
			}
			return j.Profile, j.Existing, nil
		}
	}
	return installed(dir, requested)
}

func installed(dir, requested string) (profile string, existing bool, err error) {
	marker := filepath.Join(dir, "norain.profile")
	for _, path := range []string{marker, filepath.Join(dir, "norain3")} {
		info, err := os.Lstat(path)
		if err != nil || !info.Mode().IsRegular() {
			return "", false, fmt.Errorf("请使用空目录或完整的 Norain 3 安装目录，检查 %s", path)
		}
	}
	b, err := os.ReadFile(marker)
	if err != nil {
		return "", false, err
	}
	profile = strings.TrimSuffix(strings.TrimSuffix(string(b), "\n"), "\r")
	if !filepath.IsAbs(profile) || filepath.Clean(profile) != profile || strings.ContainsAny(profile, "\r\n") || strings.TrimSpace(profile) != profile {
		return "", false, errors.New("原 norain.profile 不是单行绝对路径，已取消升级")
	}
	info, err := os.Stat(profile)
	if err != nil || !info.IsDir() {
		return "", false, fmt.Errorf("原配置目录不可用，已取消升级 %s", profile)
	}
	if requested != "" {
		abs, err := filepath.Abs(requested)
		if err != nil || abs != profile {
			return "", false, fmt.Errorf("原位升级不能更换配置目录，原目录为 %s", profile)
		}
	}
	return profile, true, nil
}
