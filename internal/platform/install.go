package platform

import (
	"encoding/json"
	"errors"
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

func copyAtomic(src, dst string) error {
	in, err := os.Open(src)
	if err != nil {
		return err
	}
	defer in.Close()
	if err := os.MkdirAll(filepath.Dir(dst), 0755); err != nil {
		return err
	}
	f, err := os.CreateTemp(filepath.Dir(dst), ".norain-bin-*")
	if err != nil {
		return err
	}
	tmp := f.Name()
	defer os.Remove(tmp)
	if _, err := io.Copy(f, in); err != nil {
		f.Close()
		return err
	}
	if err := f.Sync(); err != nil {
		f.Close()
		return err
	}
	if err := f.Close(); err != nil {
		return err
	}
	if runtime.GOOS != "windows" {
		_ = os.Chmod(tmp, 0755)
	}
	return os.Rename(tmp, dst)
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
	var m Manifest
	if err := json.Unmarshal(b, &m); err != nil {
		return Manifest{Dir: dir}, false, err
	}
	return m, true, nil
}

func writeManifest(dir string, m Manifest) error {
	m.UpdatedAt = time.Now().UTC()
	b, err := json.MarshalIndent(m, "", "  ")
	if err != nil {
		return err
	}
	return os.WriteFile(manifestPath(dir), b, 0644)
}

func Install(opt InstallOptions) (InstallResult, error) {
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
		PathContains: true,
		Applied:      !opt.DryRun,
		Note:         "已完成" + mode + "安装并将安装目录加入用户 PATH，新开终端即可直接运行",
	}
	if !needPathAdd {
		res.Note = "已完成" + mode + "安装（安装目录已在用户 PATH 中，无需重复添加）"
	}
	if opt.DryRun {
		res.PathContains = pathContains(curPath, absDir)
		res.Note = "干跑预览（" + mode + " 模式），未下载、未复制文件或修改环境变量"
		return res, nil
	}

	if mode == "online" {
		dlPath, err := DownloadVerified(opt.DownloadURL, opt.ExpectedSHA256)
		if err != nil {
			return InstallResult{}, err
		}
		defer os.Remove(dlPath)
		opt.SourceBinary = dlPath
	}

	// Copy binary (skip copy if source == target)
	srcAbs, _ := filepath.Abs(opt.SourceBinary)
	if normalizeDir(srcAbs) != normalizeDir(targetPath) {
		if err := copyAtomic(opt.SourceBinary, targetPath); err != nil {
			return InstallResult{}, err
		}
	}

	m, _, err := loadManifest(absDir)
	if err != nil {
		return InstallResult{}, err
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
		return InstallResult{}, err
	}
	return res, nil
}

func Uninstall(opt InstallOptions) (InstallResult, error) {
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
	m, manifestExists, err := loadManifest(absDir)
	if err != nil {
		return InstallResult{}, err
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
	if !m.PathAdded || len(remaining) > 0 || opt.SkipPath {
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

	if owned {
		if err := os.Remove(targetPath); err != nil && !os.IsNotExist(err) {
			return InstallResult{}, err
		}
	}
	if wouldRemovePath {
		if err := store.SetPath(newPath); err != nil {
			return InstallResult{}, err
		}
	}
	if len(remaining) == 0 {
		if err := os.Remove(manifestPath(absDir)); err != nil && !os.IsNotExist(err) {
			return InstallResult{}, err
		}
	} else if owned {
		m.Binaries = remaining
		if err := writeManifest(absDir, m); err != nil {
			return InstallResult{}, err
		}
	}
	return res, nil
}
