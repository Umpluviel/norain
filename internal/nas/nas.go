// Package nas implements a native, zero-dependency pure-Go NAS server supporting:
// - WebDAV (RFC 4918: mountable as a network drive on Windows/macOS/Linux)
// - Built-in Browser Web File Manager with filename search (?q=) and HTTP Range streaming
// - Multi-user per-subdirectory isolation, read-only permissions, and disk quota enforcement
// - Soft-delete recycle bin (.norain-trash/) preventing accidental data loss
// - Chunked resumable upload endpoint (/_norain/chunk) with SHA-256 verification
package nas

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"crypto/tls"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"encoding/xml"
	"errors"
	"fmt"
	"html"
	"io"
	"io/fs"
	"net"
	"net/http"
	"net/url"
	"os"
	"path"
	"path/filepath"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"norain.local/norain/internal/transfer"
)

var (
	errQuotaExceeded = errors.New("QUOTA_EXCEEDED")
	nasOpSeq         atomic.Uint64
	targetLocksMu    sync.Mutex
	targetLocks      = map[string]*targetLockEntry{}
)

type targetLockEntry struct {
	mu   sync.Mutex
	refs int
}

func lockTarget(key string) func() {
	targetLocksMu.Lock()
	e, ok := targetLocks[key]
	if !ok {
		e = &targetLockEntry{}
		targetLocks[key] = e
	}
	e.refs++
	targetLocksMu.Unlock()

	e.mu.Lock()
	return func() {
		e.mu.Unlock()
		targetLocksMu.Lock()
		e.refs--
		if e.refs == 0 {
			delete(targetLocks, key)
		}
		targetLocksMu.Unlock()
	}
}

func nasRandHex(nBytes int) string {
	b := make([]byte, nBytes)
	if _, err := rand.Read(b); err != nil {
		return fmt.Sprintf("%08x", time.Now().UTC().UnixNano())
	}
	return hex.EncodeToString(b)
}

func isTruthyParam(v string) bool {
	switch strings.ToLower(strings.TrimSpace(v)) {
	case "1", "true", "yes":
		return true
	default:
		return false
	}
}

type trashMeta struct {
	ID           string `json:"id"`
	TrashName    string `json:"trash_name"`
	OriginalPath string `json:"original_path"`
	DeletedAt    string `json:"deleted_at"`
}

func moveNoReplace(src, dst string, isDir bool) error {
	if !isDir {
		return transfer.CommitNoReplace(src, dst)
	}
	if _, err := os.Lstat(dst); err == nil {
		return transfer.ErrTargetExists
	}
	if runtime.GOOS == "windows" {
		return transfer.CommitNoReplace(src, dst)
	}
	return os.Rename(src, dst)
}

type UserRule struct {
	Username   string `json:"username"`
	Password   string `json:"password"`
	SubDir     string `json:"subdir,omitempty"`
	ReadOnly   bool   `json:"read_only,omitempty"`
	QuotaBytes int64  `json:"quota_bytes,omitempty"` // 0 = unlimited
}

type Options struct {
	RootDir    string
	Listen     string
	Username   string
	Password   string
	ReadOnly   bool
	QuotaBytes int64
	Users      []UserRule
	TLSConfig  *tls.Config
}

type authedUser struct {
	name       string
	root       string
	readOnly   bool
	quotaBytes int64
}

func isStagingPath(urlPath string) bool {
	normalized := strings.ReplaceAll(urlPath, "\\", "/")
	cleaned := path.Clean("/" + normalized)
	for _, seg := range strings.Split(strings.TrimPrefix(cleaned, "/"), "/") {
		if strings.EqualFold(seg, ".norain-staging") {
			return true
		}
	}
	return false
}

func resolveSafe(root, urlPath string) (string, error) {
	cleaned := path.Clean("/" + urlPath)
	rel := strings.TrimPrefix(cleaned, "/")
	if rel == "" {
		return filepath.Abs(root)
	}
	return transfer.SafePath(root, rel)
}

func dirSize(root string) int64 {
	absRoot, err := filepath.Abs(root)
	if err != nil {
		absRoot = root
	}
	stagingDir := filepath.Join(absRoot, ".norain-staging")
	trashMetaDir := filepath.Join(absRoot, ".norain-trash", ".meta")
	var total int64
	_ = filepath.WalkDir(absRoot, func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			return nil
		}
		if d.IsDir() {
			if p == trashMetaDir {
				return fs.SkipDir
			}
			return nil
		}
		if filepath.Dir(p) == stagingDir && strings.HasSuffix(d.Name(), ".meta.json") {
			return nil
		}
		if fi, e := d.Info(); e == nil {
			total += fi.Size()
		}
		return nil
	})
	return total
}

func authenticate(r *http.Request, opt Options, absRoot string) (authedUser, bool) {
	h := r.Header.Get("Authorization")
	if !strings.HasPrefix(h, "Basic ") {
		return authedUser{}, false
	}
	raw, err := base64.StdEncoding.DecodeString(strings.TrimSpace(h[6:]))
	if err != nil {
		return authedUser{}, false
	}
	u, p, ok := strings.Cut(string(raw), ":")
	if !ok {
		return authedUser{}, false
	}
	if opt.Username != "" &&
		subtle.ConstantTimeCompare([]byte(u), []byte(opt.Username)) == 1 &&
		subtle.ConstantTimeCompare([]byte(p), []byte(opt.Password)) == 1 {
		return authedUser{name: u, root: absRoot, readOnly: opt.ReadOnly, quotaBytes: opt.QuotaBytes}, true
	}
	for _, rule := range opt.Users {
		if subtle.ConstantTimeCompare([]byte(u), []byte(rule.Username)) == 1 &&
			subtle.ConstantTimeCompare([]byte(p), []byte(rule.Password)) == 1 {
			uRoot := absRoot
			if rule.SubDir != "" {
				safe, err := transfer.SafePath(absRoot, rule.SubDir)
				if err != nil {
					return authedUser{}, false
				}
				_ = os.MkdirAll(safe, 0700)
				uRoot = safe
			}
			return authedUser{name: u, root: uRoot, readOnly: rule.ReadOnly || opt.ReadOnly, quotaBytes: rule.QuotaBytes}, true
		}
	}
	return authedUser{}, false
}

// Serve runs the native WebDAV + Browser NAS server.
func Serve(ctx context.Context, opt Options, ready func(addr string)) error {
	if opt.RootDir == "" || (opt.Username == "" && len(opt.Users) == 0) {
		return errors.New("INVALID_ARGUMENT")
	}
	if opt.Listen == "" {
		opt.Listen = "127.0.0.1:18088"
	}
	absRoot, err := filepath.Abs(opt.RootDir)
	if err != nil {
		return err
	}
	if err := os.MkdirAll(absRoot, 0700); err != nil {
		return err
	}
	// SafePath resolves the root too. Use the same spelling when computing
	// relative paths for trash metadata, including on Windows 8.3 paths.
	absRoot, err = filepath.EvalSymlinks(absRoot)
	if err != nil {
		return err
	}

	ln, err := net.Listen("tcp", opt.Listen)
	if err != nil {
		return errors.New("LOCAL_CONFLICT")
	}
	if opt.TLSConfig != nil {
		cfg := opt.TLSConfig.Clone()
		cfg.MinVersion = tls.VersionTLS13
		cfg.MaxVersion = tls.VersionTLS13
		ln = tls.NewListener(ln, cfg)
	}

	handler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		user, ok := authenticate(r, opt, absRoot)
		if !ok {
			w.Header().Set("WWW-Authenticate", `Basic realm="Norain NAS"`)
			http.Error(w, "Unauthorized", http.StatusUnauthorized)
			return
		}
		if r.URL.Path == "/_norain/chunk" && r.Method == http.MethodPost {
			if user.readOnly {
				http.Error(w, "Read-only NAS", http.StatusForbidden)
				return
			}
			handleChunkUpload(w, r, user)
			return
		}
		switch r.Method {
		case http.MethodOptions:
			w.Header().Set("DAV", "1")
			w.Header().Set("Allow", "OPTIONS, GET, HEAD, PUT, DELETE, MKCOL, MOVE, PROPFIND")
			w.WriteHeader(http.StatusOK)
		case "PROPFIND":
			if isStagingPath(r.URL.Path) {
				http.Error(w, "Forbidden", http.StatusForbidden)
				return
			}
			handlePropfind(w, r, user.root)
		case http.MethodGet, http.MethodHead:
			if isStagingPath(r.URL.Path) {
				http.Error(w, "Forbidden", http.StatusForbidden)
				return
			}
			handleGet(w, r, user)
		case http.MethodPost:
			if user.readOnly || isStagingPath(r.URL.Path) {
				http.Error(w, "Forbidden", http.StatusForbidden)
				return
			}
			handleWebUpload(w, r, user)
		case http.MethodPut:
			if user.readOnly {
				http.Error(w, "Read-only NAS", http.StatusForbidden)
				return
			}
			if isStagingPath(r.URL.Path) {
				http.Error(w, "Forbidden", http.StatusForbidden)
				return
			}
			handlePut(w, r, user)
		case "MKCOL":
			if user.readOnly {
				http.Error(w, "Read-only NAS", http.StatusForbidden)
				return
			}
			if isStagingPath(r.URL.Path) {
				http.Error(w, "Forbidden", http.StatusForbidden)
				return
			}
			full, err := resolveSafe(user.root, r.URL.Path)
			if err != nil {
				http.Error(w, "Forbidden", http.StatusForbidden)
				return
			}
			if err := os.Mkdir(full, 0700); err != nil {
				http.Error(w, err.Error(), http.StatusConflict)
				return
			}
			w.WriteHeader(http.StatusCreated)
		case http.MethodDelete:
			if user.readOnly {
				http.Error(w, "Read-only NAS", http.StatusForbidden)
				return
			}
			if isStagingPath(r.URL.Path) {
				http.Error(w, "Forbidden", http.StatusForbidden)
				return
			}
			handleSoftDelete(w, r, user.root)
		case "MOVE":
			if user.readOnly {
				http.Error(w, "Read-only NAS", http.StatusForbidden)
				return
			}
			if isStagingPath(r.URL.Path) {
				http.Error(w, "Forbidden", http.StatusForbidden)
				return
			}
			src, err := resolveSafe(user.root, r.URL.Path)
			if err != nil || src == user.root {
				http.Error(w, "Forbidden", http.StatusForbidden)
				return
			}
			u, err := url.Parse(r.Header.Get("Destination"))
			if err != nil {
				http.Error(w, "Bad Destination", http.StatusBadRequest)
				return
			}
			if isStagingPath(u.Path) {
				http.Error(w, "Forbidden", http.StatusForbidden)
				return
			}
			dst, err := resolveSafe(user.root, u.Path)
			if err != nil {
				http.Error(w, "Forbidden", http.StatusForbidden)
				return
			}
			if err := os.Rename(src, dst); err != nil {
				http.Error(w, err.Error(), http.StatusConflict)
				return
			}
			w.WriteHeader(http.StatusCreated)
		default:
			http.Error(w, "Method Not Allowed", http.StatusMethodNotAllowed)
		}
	})

	srv := &http.Server{Handler: handler, ReadHeaderTimeout: 10 * time.Second}
	go func() {
		<-ctx.Done()
		_ = srv.Close()
	}()
	if ready != nil {
		ready(ln.Addr().String())
	}
	err = srv.Serve(ln)
	if errors.Is(err, http.ErrServerClosed) {
		return nil
	}
	return err
}

// handleSoftDelete moves deleted items into .norain-trash/ unless already inside .norain-trash/.
func handleSoftDelete(w http.ResponseWriter, r *http.Request, root string) {
	full, err := resolveSafe(root, r.URL.Path)
	if err != nil || full == root {
		http.Error(w, "Forbidden", http.StatusForbidden)
		return
	}
	trashDir := filepath.Join(root, ".norain-trash")
	metaDir := filepath.Join(trashDir, ".meta")
	if strings.HasPrefix(full, trashDir+string(os.PathSeparator)) || full == trashDir {
		if err := os.RemoveAll(full); err != nil {
			http.Error(w, err.Error(), http.StatusInternalServerError)
			return
		}
		if full != trashDir {
			_ = os.Remove(filepath.Join(metaDir, filepath.Base(full)+".json"))
		}
		w.WriteHeader(http.StatusNoContent)
		return
	}
	info, err := os.Lstat(full)
	if err != nil {
		if os.IsNotExist(err) {
			http.NotFound(w, r)
			return
		}
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	if err := os.MkdirAll(metaDir, 0700); err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	origRel := filepath.Base(full)
	if rel, err := filepath.Rel(root, full); err == nil {
		origRel = filepath.ToSlash(rel)
	}
	var opID, entryName, dst, metaPath string
	moved := false
	for attempt := 0; attempt < 8; attempt++ {
		opID = fmt.Sprintf("%d_%06d_%s", time.Now().UTC().UnixNano(), nasOpSeq.Add(1), nasRandHex(4))
		entryName = fmt.Sprintf("%s_%s", opID, filepath.Base(full))
		dst = filepath.Join(trashDir, entryName)
		metaPath = filepath.Join(metaDir, entryName+".json")
		metaBytes, err := json.Marshal(trashMeta{
			ID:           opID,
			TrashName:    entryName,
			OriginalPath: origRel,
			DeletedAt:    time.Now().UTC().Format(time.RFC3339Nano),
		})
		if err != nil {
			http.Error(w, err.Error(), http.StatusInternalServerError)
			return
		}
		mf, err := os.OpenFile(metaPath, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0600)
		if err != nil {
			if os.IsExist(err) {
				continue
			}
			http.Error(w, err.Error(), http.StatusInternalServerError)
			return
		}
		if _, err := mf.Write(metaBytes); err != nil {
			_ = mf.Close()
			_ = os.Remove(metaPath)
			http.Error(w, err.Error(), http.StatusInternalServerError)
			return
		}
		if err := transfer.SyncAndClose(mf); err != nil {
			_ = os.Remove(metaPath)
			http.Error(w, err.Error(), http.StatusInternalServerError)
			return
		}
		if err := moveNoReplace(full, dst, info.IsDir()); err == nil {
			moved = true
			break
		} else {
			_ = os.Remove(metaPath)
			if !errors.Is(err, transfer.ErrTargetExists) {
				http.Error(w, err.Error(), http.StatusInternalServerError)
				return
			}
		}
	}
	if !moved {
		http.Error(w, "TRASH_COLLISION", http.StatusConflict)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

const maxChunkUploadBytes int64 = 16 << 20

// handleChunkUpload supports resumable chunked uploads with strict chunk-size bounds,
// total-length verification, mandatory final SHA-256 verification, and atomic no-overwrite commit.
func handleChunkUpload(w http.ResponseWriter, r *http.Request, user authedUser) {
	rel := r.URL.Query().Get("path")
	if isStagingPath(rel) {
		http.Error(w, "Forbidden", http.StatusForbidden)
		return
	}
	taskID := strings.TrimSpace(r.URL.Query().Get("task_id"))
	offStr := strings.TrimSpace(r.URL.Query().Get("offset"))
	var off int64
	if offStr != "" {
		var err error
		off, err = strconv.ParseInt(offStr, 10, 64)
		if err != nil || off < 0 {
			http.Error(w, "Invalid offset", http.StatusBadRequest)
			return
		}
	}
	final := r.URL.Query().Get("final") == "1"
	overwrite := r.URL.Query().Get("overwrite") == "1"
	wantSHA := strings.ToLower(strings.TrimSpace(r.URL.Query().Get("sha256")))
	totalSizeStr := strings.TrimSpace(r.URL.Query().Get("total_size"))
	var wantTotalSize int64 = -1
	if totalSizeStr != "" {
		var err error
		wantTotalSize, err = strconv.ParseInt(totalSizeStr, 10, 64)
		if err != nil || wantTotalSize < 0 {
			http.Error(w, "Invalid total_size", http.StatusBadRequest)
			return
		}
	}
	if final && len(wantSHA) != 64 {
		http.Error(w, "sha256 (64 hex chars) required for final commit", http.StatusBadRequest)
		return
	}
	if r.ContentLength > maxChunkUploadBytes {
		http.Error(w, "Chunk exceeds 16 MiB limit", http.StatusRequestEntityTooLarge)
		return
	}
	full, err := resolveSafe(user.root, rel)
	if err != nil {
		http.Error(w, "Forbidden", http.StatusForbidden)
		return
	}
	if user.quotaBytes > 0 && r.ContentLength > 0 && r.ContentLength > user.quotaBytes {
		http.Error(w, "Quota Exceeded", http.StatusInsufficientStorage)
		return
	}
	stagingDir := filepath.Join(user.root, ".norain-staging")
	if err := os.MkdirAll(stagingDir, 0700); err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}

	// Stage the incoming chunk into a unique temporary file inside .norain-staging first
	// so oversize or over-quota unknown-length chunks never corrupt existing progress or user dirs.
	readLimit := maxChunkUploadBytes
	limitIsQuota := false
	if user.quotaBytes > 0 && user.quotaBytes < readLimit {
		readLimit = user.quotaBytes
		limitIsQuota = true
	}
	chunkTmp, err := os.CreateTemp(stagingDir, ".norain-chunk-*")
	if err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	chunkTmpName := chunkTmp.Name()
	defer os.Remove(chunkTmpName)

	// Read up to readLimit+1 so unknown Content-Length bodies exceeding the limit
	// are explicitly rejected instead of silently truncated.
	n, copyErr := io.Copy(chunkTmp, io.LimitReader(r.Body, readLimit+1))
	if n > readLimit {
		_ = chunkTmp.Close()
		if limitIsQuota {
			http.Error(w, "Quota Exceeded", http.StatusInsufficientStorage)
		} else {
			http.Error(w, "Chunk exceeds 16 MiB limit", http.StatusRequestEntityTooLarge)
		}
		return
	}
	if copyErr != nil {
		_ = chunkTmp.Close()
		http.Error(w, copyErr.Error(), http.StatusInternalServerError)
		return
	}
	if _, err := chunkTmp.Seek(0, io.SeekStart); err != nil {
		_ = chunkTmp.Close()
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}

	unlock := lockTarget(full)
	defer unlock()

	stageStore := transfer.NewStagingStore(stagingDir)
	normTarget := transfer.NormalizeTarget(strings.TrimPrefix(path.Clean("/"+rel), "/"))
	stageOpts := transfer.StagingAcquireOptions{
		TaskID:           taskID,
		Source:           user.name,
		NormalizedTarget: normTarget,
		ExpectedDigest:   wantSHA,
		TotalSize:        wantTotalSize,
	}
	if taskID == "" && off > 0 {
		// Legacy clients have no task ID. Only append to a unique matching prefix.
		stageOpts.AllowUnassignedResume = true
		stageOpts.ResumeOffset = off
	}
	stageHandle, err := stageStore.Acquire(stageOpts)
	if err != nil {
		_ = chunkTmp.Close()
		if errors.Is(err, transfer.ErrResumeConflict) {
			http.Error(w, err.Error(), http.StatusConflict)
			return
		}
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	defer func() {
		if stageHandle != nil {
			stageHandle.Release()
		}
	}()

	if user.quotaBytes > 0 {
		var partSize int64
		if fi, err := os.Lstat(stageHandle.PartPath); err == nil && fi.Mode().IsRegular() {
			partSize = fi.Size()
		}
		newPartSize := max(partSize, off+n)
		delta := newPartSize - partSize
		var replaceSize int64
		if final && overwrite {
			if fi, err := os.Lstat(full); err == nil && fi.Mode().IsRegular() {
				replaceSize = fi.Size()
			}
		}
		usedWithoutTmp := dirSize(user.root) - n
		if usedWithoutTmp+delta-replaceSize > user.quotaBytes {
			_ = chunkTmp.Close()
			if !stageHandle.Resumed {
				_ = stageStore.RemoveOwned(stageHandle)
			}
			http.Error(w, "Quota Exceeded", http.StatusInsufficientStorage)
			return
		}
	}

	f, err := stageHandle.OpenPartForWrite(off)
	if err != nil {
		_ = chunkTmp.Close()
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	if _, err := io.Copy(f, chunkTmp); err != nil {
		_ = f.Close()
		_ = chunkTmp.Close()
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	_ = chunkTmp.Close()
	_ = os.Remove(chunkTmpName)
	if err := transfer.SyncAndClose(f); err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	_ = stageStore.UpdateMeta(stageHandle, wantSHA, wantTotalSize)
	if final {
		if err := os.MkdirAll(filepath.Dir(full), 0700); err != nil {
			http.Error(w, err.Error(), http.StatusInternalServerError)
			return
		}
		expectedSize := wantTotalSize
		if expectedSize < 0 {
			expectedSize = off + n
		}
		if overwrite {
			_, _, err := transfer.VerifyPartDigest(stageHandle.PartPath, expectedSize, wantSHA)
			if err != nil {
				_ = stageStore.RemoveOwned(stageHandle)
				switch err.Error() {
				case "INVALID_LENGTH":
					http.Error(w, "Length mismatch", http.StatusConflict)
				case "INTEGRITY_MISMATCH":
					http.Error(w, "SHA-256 mismatch", http.StatusConflict)
				default:
					http.Error(w, err.Error(), http.StatusInternalServerError)
				}
				return
			}
			if err := os.Rename(stageHandle.PartPath, full); err != nil {
				http.Error(w, err.Error(), http.StatusInternalServerError)
				return
			}
			_ = stageStore.RemoveMetaOwned(stageHandle)
		} else {
			if _, _, err := transfer.VerifyAndCommitNoReplace(stageHandle.PartPath, full, expectedSize, wantSHA); err != nil {
				_ = stageStore.RemoveOwned(stageHandle)
				if errors.Is(err, transfer.ErrTargetExists) {
					http.Error(w, "TARGET_EXISTS", http.StatusConflict)
					return
				}
				http.Error(w, err.Error(), http.StatusConflict)
				return
			}
			_ = stageStore.RemoveMetaOwned(stageHandle)
		}
	}
	w.Header().Set("Content-Type", "application/json")
	fmt.Fprintf(w, `{"ok":true,"written":%d,"final":%v}`+"\n", n, final)
}

func handleGet(w http.ResponseWriter, r *http.Request, user authedUser) {
	if q := strings.TrimSpace(r.URL.Query().Get("q")); q != "" {
		handleSearch(w, user, q)
		return
	}
	full, err := resolveSafe(user.root, r.URL.Path)
	if err != nil {
		http.Error(w, "Forbidden", http.StatusForbidden)
		return
	}
	info, err := os.Stat(full)
	if err != nil {
		http.NotFound(w, r)
		return
	}
	if !info.IsDir() {
		http.ServeFile(w, r, full)
		return
	}
	entries, err := os.ReadDir(full)
	if err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	slices.SortFunc(entries, func(a, b os.DirEntry) int {
		if a.IsDir() != b.IsDir() {
			if a.IsDir() {
				return -1
			}
			return 1
		}
		return strings.Compare(a.Name(), b.Name())
	})
	curPath := path.Clean("/" + r.URL.Path)
	if !strings.HasSuffix(curPath, "/") {
		curPath += "/"
	}
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	var b strings.Builder
	fmt.Fprintf(&b, `<!DOCTYPE html><html lang="zh-CN"><head><meta charset="utf-8"><title>Norain NAS · %s</title>
<style>body{font-family:system-ui,sans-serif;background:#0d1326;color:#e6ecff;margin:24px}a{color:#7fb2ff;text-decoration:none}table{width:100%%;border-collapse:collapse;margin-top:14px}th,td{padding:8px 10px;border-bottom:1px solid #24335e;text-align:left}form{margin:10px 0;padding:12px;background:#141e3a;border-radius:10px;display:flex;gap:10px;align-items:center;flex-wrap:wrap}input{background:#0b1124;color:#e6ecff;border:1px solid #263464;border-radius:6px;padding:6px 10px}button{background:#4f8cff;color:#fff;border:none;border-radius:6px;padding:6px 12px;cursor:pointer}.muted{color:#8ea0cc;font-size:12px}</style></head><body>`, html.EscapeString(curPath))
	fmt.Fprintf(&b, `<h2>Norain NAS · %s <span class="muted">（用户：%s · 支持 WebDAV 挂载 / 回收站 / Range 流媒体）</span></h2>`, html.EscapeString(curPath), html.EscapeString(user.name))
	fmt.Fprintf(&b, `<form method="GET"><input name="q" placeholder="搜索文件名..."><button type="submit">搜索</button><a href="/.norain-trash/" style="margin-left:auto">打开回收站</a></form>`)
	if !user.readOnly {
		fmt.Fprintf(&b, `<form method="POST" enctype="multipart/form-data"><input type="file" name="file" required><button type="submit">上传文件到当前目录</button></form>`)
	}
	b.WriteString(`<table><thead><tr><th>名称</th><th>大小</th><th>修改时间</th></tr></thead><tbody>`)
	if curPath != "/" {
		parent := path.Dir(strings.TrimSuffix(curPath, "/"))
		if !strings.HasSuffix(parent, "/") {
			parent += "/"
		}
		fmt.Fprintf(&b, `<tr><td><a href="%s">.. (上一级)</a></td><td>-</td><td>-</td></tr>`, parent)
	}
	for _, e := range entries {
		if strings.EqualFold(e.Name(), ".norain-staging") {
			continue
		}
		eInfo, err := e.Info()
		if err != nil {
			continue
		}
		name := e.Name()
		href := curPath + url.PathEscape(name)
		sizeStr := fmt.Sprintf("%d B", eInfo.Size())
		if e.IsDir() {
			name += "/"
			href += "/"
			sizeStr = "目录"
		}
		fmt.Fprintf(&b, `<tr><td><a href="%s">%s</a></td><td>%s</td><td>%s</td></tr>`,
			href, html.EscapeString(name), sizeStr, eInfo.ModTime().Format("2006-01-02 15:04:05"))
	}
	b.WriteString(`</tbody></table></body></html>`)
	_, _ = io.WriteString(w, b.String())
}

func handleSearch(w http.ResponseWriter, user authedUser, q string) {
	ql := strings.ToLower(q)
	var matches []string
	_ = filepath.WalkDir(user.root, func(p string, d fs.DirEntry, err error) error {
		if err != nil || p == user.root {
			return nil
		}
		if strings.EqualFold(d.Name(), ".norain-staging") {
			if d.IsDir() {
				return fs.SkipDir
			}
			return nil
		}
		if strings.Contains(strings.ToLower(d.Name()), ql) {
			if rel, err := filepath.Rel(user.root, p); err == nil {
				matches = append(matches, "/"+filepath.ToSlash(rel))
			}
		}
		if len(matches) >= 200 {
			return fs.SkipAll
		}
		return nil
	})
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	var b strings.Builder
	fmt.Fprintf(&b, `<!DOCTYPE html><html lang="zh-CN"><head><meta charset="utf-8"><title>搜索: %s</title><style>body{font-family:system-ui,sans-serif;background:#0d1326;color:#e6ecff;margin:24px}a{color:#7fb2ff}</style></head><body><h2>搜索结果: %s (%d)</h2><p><a href="/">返回根目录</a></p><ul>`, html.EscapeString(q), html.EscapeString(q), len(matches))
	for _, m := range matches {
		fmt.Fprintf(&b, `<li><a href="%s">%s</a></li>`, m, html.EscapeString(m))
	}
	b.WriteString(`</ul></body></html>`)
	_, _ = io.WriteString(w, b.String())
}

func handleWebUpload(w http.ResponseWriter, r *http.Request, user authedUser) {
	if err := r.ParseMultipartForm(64 << 20); err != nil {
		http.Error(w, "Bad upload", http.StatusBadRequest)
		return
	}
	file, hdr, err := r.FormFile("file")
	if err != nil {
		http.Error(w, "Missing file", http.StatusBadRequest)
		return
	}
	defer file.Close()
	overwrite := isTruthyParam(r.URL.Query().Get("overwrite")) || isTruthyParam(r.FormValue("overwrite"))
	targetRel := path.Join(path.Clean("/"+r.URL.Path), filepath.Base(hdr.Filename))
	if isStagingPath(targetRel) {
		http.Error(w, "Forbidden", http.StatusForbidden)
		return
	}
	full, err := resolveSafe(user.root, targetRel)
	if err != nil {
		http.Error(w, "Forbidden", http.StatusForbidden)
		return
	}
	if _, err := writeAtomic(full, file, writeOptions{
		overwrite:     overwrite,
		quotaRoot:     user.root,
		quotaBytes:    user.quotaBytes,
		contentLength: hdr.Size,
	}); err != nil {
		if errors.Is(err, transfer.ErrTargetExists) {
			http.Error(w, "DEST_EXISTS", http.StatusConflict)
			return
		}
		if errors.Is(err, errQuotaExceeded) {
			http.Error(w, "Quota Exceeded", http.StatusInsufficientStorage)
			return
		}
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	http.Redirect(w, r, r.URL.Path, http.StatusSeeOther)
}

func handlePut(w http.ResponseWriter, r *http.Request, user authedUser) {
	full, err := resolveSafe(user.root, r.URL.Path)
	if err != nil {
		http.Error(w, "Forbidden", http.StatusForbidden)
		return
	}
	sum, err := writeAtomic(full, r.Body, writeOptions{
		overwrite:     true,
		quotaRoot:     user.root,
		quotaBytes:    user.quotaBytes,
		contentLength: r.ContentLength,
	})
	if err != nil {
		if errors.Is(err, errQuotaExceeded) {
			http.Error(w, "Quota Exceeded", http.StatusInsufficientStorage)
			return
		}
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	w.Header().Set("X-Norain-SHA256", sum)
	w.WriteHeader(http.StatusCreated)
}

type writeOptions struct {
	overwrite     bool
	quotaRoot     string
	quotaBytes    int64
	contentLength int64
}

func writeAtomic(dst string, src io.Reader, opts writeOptions) (string, error) {
	if err := os.MkdirAll(filepath.Dir(dst), 0700); err != nil {
		return "", err
	}
	var existingSize int64
	if opts.overwrite {
		if fi, err := os.Lstat(dst); err == nil && fi.Mode().IsRegular() {
			existingSize = fi.Size()
		}
	}
	var maxAllowed int64 = -1
	if opts.quotaBytes > 0 {
		used := dirSize(opts.quotaRoot)
		maxAllowed = opts.quotaBytes - (used - existingSize)
		if maxAllowed < 0 {
			return "", errQuotaExceeded
		}
		if opts.contentLength > 0 && opts.contentLength > maxAllowed {
			return "", errQuotaExceeded
		}
	}
	f, err := os.CreateTemp(filepath.Dir(dst), ".norain-nas-*")
	if err != nil {
		return "", err
	}
	tmp := f.Name()
	defer os.Remove(tmp)
	h := sha256.New()
	reader := src
	if maxAllowed >= 0 {
		reader = io.LimitReader(src, maxAllowed+1)
	}
	n, err := io.Copy(io.MultiWriter(f, h), reader)
	if err != nil {
		_ = f.Close()
		return "", err
	}
	if maxAllowed >= 0 && n > maxAllowed {
		_ = f.Close()
		return "", errQuotaExceeded
	}
	if err := transfer.SyncAndClose(f); err != nil {
		return "", err
	}
	if opts.quotaBytes > 0 {
		var curExisting int64
		if opts.overwrite {
			if fi, err := os.Lstat(dst); err == nil && fi.Mode().IsRegular() {
				curExisting = fi.Size()
			}
		}
		if dirSize(opts.quotaRoot)-curExisting > opts.quotaBytes {
			return "", errQuotaExceeded
		}
	}
	if opts.overwrite {
		return hex.EncodeToString(h.Sum(nil)), os.Rename(tmp, dst)
	}
	return hex.EncodeToString(h.Sum(nil)), transfer.CommitNoReplace(tmp, dst)
}

type davMultistatus struct {
	XMLName   xml.Name      `xml:"D:multistatus"`
	XmlnsD    string        `xml:"xmlns:D,attr"`
	Responses []davResponse `xml:"D:response"`
}

type davResponse struct {
	Href     string      `xml:"D:href"`
	Propstat davPropstat `xml:"D:propstat"`
}

type davPropstat struct {
	Prop   davProp `xml:"D:prop"`
	Status string  `xml:"D:status"`
}

type davProp struct {
	DisplayName   string     `xml:"D:displayname"`
	ResourceType  davResType `xml:"D:resourcetype"`
	ContentLength int64      `xml:"D:getcontentlength,omitempty"`
	LastModified  string     `xml:"D:getlastmodified"`
}

type davResType struct {
	Collection *struct{} `xml:"D:collection,omitempty"`
}

func handlePropfind(w http.ResponseWriter, r *http.Request, root string) {
	full, err := resolveSafe(root, r.URL.Path)
	if err != nil {
		http.Error(w, "Forbidden", http.StatusForbidden)
		return
	}
	info, err := os.Stat(full)
	if err != nil {
		http.NotFound(w, r)
		return
	}
	depth := r.Header.Get("Depth")
	baseHref := path.Clean("/" + r.URL.Path)
	if info.IsDir() && !strings.HasSuffix(baseHref, "/") {
		baseHref += "/"
	}
	makeResp := func(href string, fi os.FileInfo) davResponse {
		p := davProp{
			DisplayName:  fi.Name(),
			LastModified: fi.ModTime().UTC().Format(http.TimeFormat),
		}
		if fi.IsDir() {
			p.ResourceType.Collection = &struct{}{}
		} else {
			p.ContentLength = fi.Size()
		}
		return davResponse{
			Href:     href,
			Propstat: davPropstat{Prop: p, Status: "HTTP/1.1 200 OK"},
		}
	}
	ms := davMultistatus{XmlnsD: "DAV:", Responses: []davResponse{makeResp(baseHref, info)}}
	if info.IsDir() && depth != "0" {
		if entries, err := os.ReadDir(full); err == nil {
			for _, e := range entries {
				if strings.EqualFold(e.Name(), ".norain-staging") {
					continue
				}
				if fi, err := e.Info(); err == nil {
					href := baseHref + url.PathEscape(e.Name())
					if fi.IsDir() {
						href += "/"
					}
					ms.Responses = append(ms.Responses, makeResp(href, fi))
				}
			}
		}
	}
	w.Header().Set("Content-Type", "application/xml; charset=utf-8")
	w.WriteHeader(http.StatusMultiStatus)
	_, _ = w.Write([]byte(xml.Header))
	_ = xml.NewEncoder(w).Encode(ms)
}
