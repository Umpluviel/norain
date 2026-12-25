package platform

import (
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"time"
)

type PathStore interface {
	GetPath() (string, error)
	SetPath(value string) error
	Backend() string
}

type InstallOptions struct {
	BinaryName     string // "norain" or "norain-server"
	Mode           string // "offline" (default) or "online"
	DownloadURL    string // required when Mode == "online" (HTTPS TLS 1.3 only)
	ExpectedSHA256 string // required when Mode == "online" (64-char hex)
	SourceBinary   string // defaults to os.Executable() in offline mode
	InstallDir     string // defaults to DefaultInstallDir()
	DryRun         bool
	SkipPath       bool
	Store          PathStore // nil uses OS default (HKCU Registry on Windows, ~/.profile on Linux)
}

type Manifest struct {
	Dir         string    `json:"dir"`
	Binaries    []string  `json:"binaries"`
	PathAdded   bool      `json:"path_added"`
	PathBackend string    `json:"path_backend"`
	UpdatedAt   time.Time `json:"updated_at"`
}

type InstallResult struct {
	Action       string `json:"action"`
	Mode         string `json:"mode"`
	Binary       string `json:"binary"`
	InstallDir   string `json:"install_dir"`
	TargetPath   string `json:"target_path"`
	PathBackend  string `json:"path_backend"`
	PathChanged  bool   `json:"path_changed"`
	PathContains bool   `json:"path_contains"`
	Applied      bool   `json:"applied"`
	Note         string `json:"note"`
}

func normalizeDir(p string) string {
	c := filepath.Clean(strings.TrimSpace(p))
	if runtime.GOOS == "windows" {
		return strings.ToLower(c)
	}
	return c
}

func splitPathList(raw string) []string {
	sep := string(os.PathListSeparator)
	var out []string
	for _, part := range strings.Split(raw, sep) {
		part = strings.TrimSpace(part)
		if part != "" {
			out = append(out, part)
		}
	}
	return out
}

func pathContains(raw, dir string) bool {
	want := normalizeDir(dir)
	for _, entry := range splitPathList(raw) {
		if normalizeDir(entry) == want {
			return true
		}
	}
	return false
}

func addToPathString(raw, dir string) (string, bool) {
	if pathContains(raw, dir) {
		return raw, false
	}
	parts := splitPathList(raw)
	parts = append(parts, filepath.Clean(dir))
	return strings.Join(parts, string(os.PathListSeparator)), true
}

func removeFromPathString(raw, dir string) (string, bool) {
	want := normalizeDir(dir)
	parts := splitPathList(raw)
	out := make([]string, 0, len(parts))
	removed := false
	for _, entry := range parts {
		if normalizeDir(entry) == want {
			removed = true
			continue
		}
		out = append(out, entry)
	}
	return strings.Join(out, string(os.PathListSeparator)), removed
}

func binaryFilename(name string) string {
	if runtime.GOOS == "windows" && !strings.HasSuffix(strings.ToLower(name), ".exe") {
		return name + ".exe"
	}
	return name
}

type binaryChange struct {
	target, backup, staged string
	publishedDigest        [sha256.Size]byte
}

func (c *binaryChange) saveOriginal() error {
	dir, err := os.MkdirTemp(filepath.Dir(c.target), ".norain-backup-*")
	if err != nil {
		return err
	}
	backup := filepath.Join(dir, filepath.Base(c.target))
	if err := os.Rename(c.target, backup); err != nil {
		_ = os.Remove(dir)
		return err
	}
	c.backup = backup
	return nil
}

// Keep both files until the manifest commits. Never restore over a replacement.
func (c *binaryChange) finish(result *error) {
	if c.staged != "" {
		defer os.Remove(c.staged)
		if *result != nil {
			staged, err := os.Lstat(c.staged)
			current, statErr := os.Lstat(c.target)
			if err == nil && statErr == nil && os.SameFile(staged, current) {
				// A write through either hard link changes both. File identity
				// alone cannot tell whether a user edited the new binary.
				data, readErr := os.ReadFile(c.target)
				if readErr != nil || sha256.Sum256(data) != c.publishedDigest {
					*result = errors.Join(*result, fmt.Errorf("无法确认文件未变动，保留 %s", c.target), readErr)
				} else {
					*result = errors.Join(*result, os.Remove(c.target))
				}
			}
		}
	}
	if c.backup == "" {
		return
	}
	if *result != nil {
		if err := os.Link(c.backup, c.target); err != nil {
			*result = errors.Join(*result, fmt.Errorf("无法恢复原程序，备份保留在 %s：%w", c.backup, err))
			return
		}
	}
	if err := os.Remove(c.backup); err != nil {
		*result = errors.Join(*result, fmt.Errorf("无法清理备份 %s：%w", c.backup, err))
		return
	}
	_ = os.Remove(filepath.Dir(c.backup))
}

func (c *binaryChange) publish(src string, replace bool) error {
	in, err := os.Open(src)
	if err != nil {
		return err
	}
	defer in.Close()
	f, err := os.CreateTemp(filepath.Dir(c.target), ".norain-bin-*")
	if err != nil {
		return err
	}
	c.staged = f.Name()
	digest := sha256.New()
	if _, err := io.Copy(io.MultiWriter(f, digest), in); err != nil {
		f.Close()
		return err
	}
	copy(c.publishedDigest[:], digest.Sum(nil))
	if err := f.Sync(); err != nil {
		f.Close()
		return err
	}
	if err := f.Close(); err != nil {
		return err
	}
	if runtime.GOOS != "windows" {
		if err := os.Chmod(c.staged, 0755); err != nil {
			return err
		}
	}
	if replace {
		if err := c.saveOriginal(); err != nil {
			return err
		}
	}
	return os.Link(c.staged, c.target)
}

func manifestPath(dir string) string {
	return filepath.Join(dir, "install-manifest.json")
}

func loadManifest(dir string) (Manifest, bool, error) {
	b, err := os.ReadFile(manifestPath(dir))
	if err != nil {
		if os.IsNotExist(err) {
			return Manifest{Dir: dir}, false, nil
		}
		return Manifest{Dir: dir}, false, err
	}
	var m struct {
		Manifest
		SetupVersion json.RawMessage `json:"setup_version"`
	}
	if err := json.Unmarshal(b, &m); err != nil {
		return Manifest{Dir: dir}, false, err
	}
	if m.SetupVersion != nil {
		return Manifest{Dir: dir}, true, errors.New("该目录由 Norain 安装器管理，请使用同版本安装器更改组件或卸载")
	}
	if m.Dir == "" || normalizeDir(m.Dir) != normalizeDir(dir) {
		return Manifest{Dir: dir}, true, errors.New("安装清单与目标目录不匹配，请先核对文件归属")
	}
	return m.Manifest, true, nil
}

func checkInstallTarget(dir, bin string) (Manifest, bool, error) {
	m, _, err := loadManifest(dir)
	if err != nil {
		return m, false, err
	}
	info, err := os.Lstat(filepath.Join(dir, bin))
	if os.IsNotExist(err) {
		return m, false, nil
	}
	if err != nil {
		return m, false, err
	}
	if !slices.Contains(m.Binaries, bin) || !info.Mode().IsRegular() {
		return m, false, fmt.Errorf("保留未登记或非普通文件 %s，请先核对归属或选择其他安装目录", bin)
	}
	return m, true, nil
}

// Share cmd/setup's lock from the final manifest check through all writes.
func lockInstallDir(dir string) (func(), error) {
	lock := filepath.Join(dir, ".norain-setup.lock")
	if err := os.Mkdir(lock, 0700); err != nil {
		return nil, fmt.Errorf("无法独占安装目录，请关闭其他安装器或设置窗口后重试：%w", err)
	}
	return func() { _ = os.Remove(lock) }, nil
}

func writeManifest(dir string, m Manifest) error {
	m.UpdatedAt = time.Now().UTC()
	b, err := json.MarshalIndent(m, "", "  ")
	if err != nil {
		return err
	}
	f, err := os.CreateTemp(dir, ".norain-manifest-*")
	if err != nil {
		return err
	}
	defer os.Remove(f.Name())
	if _, err := f.Write(b); err != nil {
		f.Close()
		return err
	}
	if err := f.Close(); err != nil {
		return err
	}
	return os.Rename(f.Name(), manifestPath(dir))
}

func Install(opt InstallOptions) (result InstallResult, resultErr error) {
	if opt.BinaryName == "" {
		return InstallResult{}, errors.New("INVALID_ARGUMENT")
	}
	mode := strings.ToLower(strings.TrimSpace(opt.Mode))
	if mode == "" {
		mode = "offline"
	}
	if mode != "offline" && mode != "online" {
		return InstallResult{}, errors.New("INVALID_ARGUMENT")
	}
	if mode == "online" {
		if !strings.HasPrefix(strings.ToLower(strings.TrimSpace(opt.DownloadURL)), "https://") || len(strings.TrimSpace(opt.ExpectedSHA256)) != 64 {
			return InstallResult{}, errors.New("INVALID_ARGUMENT")
		}
	}
	if opt.InstallDir == "" {
		d, err := DefaultInstallDir()
		if err != nil {
			return InstallResult{}, err
		}
		opt.InstallDir = d
	}
	absDir, err := filepath.Abs(opt.InstallDir)
	if err != nil {
		return InstallResult{}, err
	}
	if mode == "offline" && opt.SourceBinary == "" {
		exe, err := os.Executable()
		if err != nil {
			return InstallResult{}, err
		}
		opt.SourceBinary = exe
	}
	store := opt.Store
	if store == nil {
		store = defaultPathStore()
	}

	binFile := binaryFilename(opt.BinaryName)
	targetPath := filepath.Join(absDir, binFile)

	// Reject managed directories before downloading, then recheck under lock.
	m, replace, err := checkInstallTarget(absDir, binFile)
	if err != nil {
		return InstallResult{}, err
	}
	if !opt.DryRun {
		if mode == "online" {
			dlPath, err := DownloadVerified(opt.DownloadURL, opt.ExpectedSHA256)
			if err != nil {
				return InstallResult{}, err
			}
			defer os.Remove(dlPath)
			opt.SourceBinary = dlPath
		}
		if err := os.MkdirAll(absDir, 0755); err != nil {
			return InstallResult{}, err
		}
		unlock, err := lockInstallDir(absDir)
		if err != nil {
			return InstallResult{}, err
		}
		defer unlock()
		m, replace, err = checkInstallTarget(absDir, binFile)
		if err != nil {
			return InstallResult{}, err
		}
	}

	curPath, err := store.GetPath()
	if err != nil {
		return InstallResult{}, err
	}
	newPath, needPathAdd := addToPathString(curPath, absDir)
	if opt.SkipPath {
		needPathAdd = false
	}

	res := InstallResult{
		Action:       "install",
		Mode:         mode,
		Binary:       binFile,
		InstallDir:   absDir,
		TargetPath:   targetPath,
		PathBackend:  store.Backend(),
		PathChanged:  needPathAdd,
		PathContains: needPathAdd || pathContains(curPath, absDir),
		Applied:      !opt.DryRun,
		Note:         "已完成" + mode + "安装并将安装目录加入用户 PATH，新开终端即可直接运行",
	}
	if opt.SkipPath {
		res.Note = "已完成" + mode + "安装，按要求保留用户 PATH"
	} else if !needPathAdd {
		res.Note = "已完成" + mode + "安装（安装目录已在用户 PATH 中，无需重复添加）"
	}
	if opt.DryRun {
		res.PathContains = pathContains(curPath, absDir)
		res.Note = "干跑预览（" + mode + " 模式），未下载、未复制文件或修改环境变量"
		return res, nil
	}

	// Copy binary (skip copy if source == target)
	srcAbs, _ := filepath.Abs(opt.SourceBinary)
	if !replace || normalizeDir(srcAbs) != normalizeDir(targetPath) {
		change := binaryChange{target: targetPath}
		defer change.finish(&resultErr)
		if err := change.publish(opt.SourceBinary, replace); err != nil {
			return InstallResult{}, err
		}
	}

	m.Dir = absDir
	m.PathBackend = store.Backend()
	if !slices.Contains(m.Binaries, binFile) {
		m.Binaries = append(m.Binaries, binFile)
		slices.Sort(m.Binaries)
	}
	if needPathAdd {
		if err := store.SetPath(newPath); err != nil {
			return InstallResult{}, err
		}
		m.PathAdded = true
	}
	if err := writeManifest(absDir, m); err != nil {
		if needPathAdd {
			err = errors.Join(err, store.SetPath(curPath))
		}
		return InstallResult{}, err
	}
	return res, nil
}

func Uninstall(opt InstallOptions) (result InstallResult, resultErr error) {
	if opt.BinaryName == "" {
		return InstallResult{}, errors.New("INVALID_ARGUMENT")
	}
	if opt.InstallDir == "" {
		d, err := DefaultInstallDir()
		if err != nil {
			return InstallResult{}, err
		}
		opt.InstallDir = d
	}
	absDir, err := filepath.Abs(opt.InstallDir)
	if err != nil {
		return InstallResult{}, err
	}
	store := opt.Store
	if store == nil {
		store = defaultPathStore()
	}

	binFile := binaryFilename(opt.BinaryName)
	targetPath := filepath.Join(absDir, binFile)
	var m Manifest
	var manifestExists bool
	missingDir := false
	if !opt.DryRun {
		unlock, err := lockInstallDir(absDir)
		if errors.Is(err, os.ErrNotExist) {
			// A missing directory is a no-op. Never create it just to uninstall.
			missingDir = true
		} else if err != nil {
			return InstallResult{}, err
		} else {
			defer unlock()
		}
	}
	if !missingDir {
		m, manifestExists, err = loadManifest(absDir)
		if err != nil {
			return InstallResult{}, err
		}
	}

	curPath, err := store.GetPath()
	if err != nil {
		return InstallResult{}, err
	}

	if !manifestExists {
		res := InstallResult{
			Action:       "uninstall",
			Binary:       binFile,
			InstallDir:   absDir,
			TargetPath:   targetPath,
			PathBackend:  store.Backend(),
			PathChanged:  false,
			PathContains: pathContains(curPath, absDir),
			Applied:      false,
			Note:         "未找到安装清单（install-manifest.json），未删除未知文件或修改用户 PATH",
		}
		if opt.DryRun {
			res.Note = "干跑预览：未找到安装清单（install-manifest.json），不会删除文件或修改环境变量"
		}
		return res, nil
	}

	owned := false
	remaining := make([]string, 0, len(m.Binaries))
	for _, b := range m.Binaries {
		if b == binFile {
			owned = true
			continue
		}
		remaining = append(remaining, b)
	}

	newPath, wouldRemovePath := removeFromPathString(curPath, absDir)
	if !owned || !m.PathAdded || len(remaining) > 0 || opt.SkipPath {
		wouldRemovePath = false
	}

	note := "已移除程序并清理 Norain 添加的用户 PATH 条目"
	applied := !opt.DryRun
	if !owned && !wouldRemovePath {
		applied = false
		note = "安装清单中未记录该程序，未删除文件或修改用户 PATH"
	} else if !wouldRemovePath {
		note = "已移除程序（保留原有用户 PATH）"
	}

	res := InstallResult{
		Action:       "uninstall",
		Binary:       binFile,
		InstallDir:   absDir,
		TargetPath:   targetPath,
		PathBackend:  store.Backend(),
		PathChanged:  wouldRemovePath,
		PathContains: !wouldRemovePath && pathContains(curPath, absDir),
		Applied:      applied,
		Note:         note,
	}
	if opt.DryRun {
		res.Note = "干跑预览，未删除文件或修改环境变量"
		return res, nil
	}

	if !owned {
		return res, nil
	}
	if info, err := os.Lstat(targetPath); err == nil {
		if !info.Mode().IsRegular() {
			return InstallResult{}, fmt.Errorf("保留非普通文件 %s，请先核对文件归属", binFile)
		}
		change := binaryChange{target: targetPath}
		defer change.finish(&resultErr)
		if err := change.saveOriginal(); err != nil {
			return InstallResult{}, err
		}
	} else if !os.IsNotExist(err) {
		return InstallResult{}, err
	}
	if wouldRemovePath {
		if err := store.SetPath(newPath); err != nil {
			return InstallResult{}, err
		}
	}
	if len(remaining) == 0 {
		if err := os.Remove(manifestPath(absDir)); err != nil && !os.IsNotExist(err) {
			if wouldRemovePath {
				err = errors.Join(err, store.SetPath(curPath))
			}
			return InstallResult{}, err
		}
	} else {
		m.Binaries = remaining
		if err := writeManifest(absDir, m); err != nil {
			return InstallResult{}, err
		}
	}
	return res, nil
}
