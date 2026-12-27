package transfer

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

const MaxChunkSize = 65536

var (
	partSeq atomic.Uint64
)

func randomHex(nBytes int) string {
	b := make([]byte, nBytes)
	if _, err := rand.Read(b); err != nil {
		return fmt.Sprintf("%08x", time.Now().UTC().UnixNano())
	}
	return hex.EncodeToString(b)
}

func uniqueTaskID() string {
	return fmt.Sprintf("tx-%s-%d-%s", time.Now().UTC().Format("150405.000000"), partSeq.Add(1), randomHex(4))
}

type TaskState struct {
	Queued        bool      `json:"queued,omitempty"`
	LimitMbps     int       `json:"limit_mbps,omitempty"`
	ID            string    `json:"task_id"`
	Direction     string    `json:"direction"` // send, get
	Source        string    `json:"source"`
	TargetRel     string    `json:"target"`
	Peer          string    `json:"peer,omitempty"`
	RemoteRel     string    `json:"remote_rel,omitempty"`
	LocalPath     string    `json:"local_path,omitempty"`
	OperationID   string    `json:"operation_id,omitempty"`
	TotalBytes    int64     `json:"total_bytes"`
	VerifiedBytes int64     `json:"verified_bytes"`
	ExpectedHash  string    `json:"expected_sha256"`
	Status        string    `json:"status"`              // pending, running, paused, committing, unknown, completed, cancelled, failed
	Path          string    `json:"path"`                // last actual path, empty until connected
	PathMode      string    `json:"path_mode,omitempty"` // requested auto, direct or relay
	Error         string    `json:"error,omitempty"`
	UpdatedAt     time.Time `json:"updated_at"`
}

// SafePath resolves relPath strictly inside rootDir, rejecting absolute paths,
// ".." traversal, Windows drive letters, and symlinks escaping rootDir.
func SafePath(rootDir, relPath string) (string, error) {
	if rootDir == "" || relPath == "" {
		return "", errors.New("INVALID_PATH")
	}
	if filepath.IsAbs(relPath) || strings.Contains(relPath, ":") || strings.HasPrefix(relPath, "\\") || strings.HasPrefix(relPath, "/") {
		return "", errors.New("PATH_ESCAPE")
	}
	cleanRel := filepath.Clean(filepath.FromSlash(relPath))
	if cleanRel == "." || cleanRel == ".." || strings.HasPrefix(cleanRel, ".."+string(filepath.Separator)) {
		return "", errors.New("PATH_ESCAPE")
	}
	absRoot, err := filepath.Abs(rootDir)
	if err != nil {
		return "", err
	}
	realRoot, err := filepath.EvalSymlinks(absRoot)
	if err != nil {
		realRoot = absRoot
	}
	target := filepath.Join(realRoot, cleanRel)
	rel, err := filepath.Rel(realRoot, target)
	if err != nil || rel == ".." || strings.HasPrefix(rel, ".."+string(filepath.Separator)) {
		return "", errors.New("PATH_ESCAPE")
	}
	// Check every existing parent/component for symlink escape.
	cur := realRoot
	for _, part := range strings.Split(cleanRel, string(filepath.Separator)) {
		cur = filepath.Join(cur, part)
		if info, err := os.Lstat(cur); err == nil {
			if info.Mode()&os.ModeSymlink != 0 {
				return "", errors.New("SYMLINK_ESCAPE")
			}
		}
	}
	return target, nil
}

// FileDigest computes the SHA-256 hex digest and byte length of a file.
func FileDigest(path string) (string, int64, error) {
	f, err := os.Open(path)
	if err != nil {
		return "", 0, err
	}
	defer f.Close()
	h := sha256.New()
	n, err := io.CopyBuffer(h, f, make([]byte, MaxChunkSize))
	if err != nil {
		return "", 0, err
	}
	return hex.EncodeToString(h.Sum(nil)), n, nil
}

// PrefixDigest computes the SHA-256 hex digest of the first limit bytes of path.
func PrefixDigest(path string, limit int64) (string, int64, error) {
	f, err := os.Open(path)
	if err != nil {
		return "", 0, err
	}
	defer f.Close()
	h := sha256.New()
	n, err := io.CopyBuffer(h, io.LimitReader(f, limit), make([]byte, MaxChunkSize))
	if err != nil {
		return "", 0, err
	}
	return hex.EncodeToString(h.Sum(nil)), n, nil
}

type Manager struct {
	mu    sync.Mutex
	tasks map[string]*TaskState
}

func NewManager() *Manager {
	return &Manager{tasks: map[string]*TaskState{}}
}

func (m *Manager) Get(id string) (TaskState, bool) {
	m.mu.Lock()
	defer m.mu.Unlock()
	t, ok := m.tasks[id]
	if !ok {
		return TaskState{}, false
	}
	return *t, true
}

func (m *Manager) set(t *TaskState) {
	m.mu.Lock()
	defer m.mu.Unlock()
	t.UpdatedAt = time.Now().UTC()
	cp := *t
	m.tasks[t.ID] = &cp
}

func (m *Manager) fail(state *TaskState, err error) (TaskState, error) {
	state.Status = "failed"
	if err != nil {
		state.Error = err.Error()
	}
	m.set(state)
	return *state, err
}

// TransferOptions controls bounded, resumable, no-overwrite file transfer.
type TransferOptions struct {
	TaskID         string
	SourcePath     string
	DestRoot       string
	DestRelPath    string
	StagingDir     string
	PathMode       string // direct or relay
	ChunkSize      int
	LimitMbps      float64 // optional transfer rate cap in Mbps
	MaxBytesPerRun int64   // >0 simulates pause/disconnect after N bytes for resume testing
	CheckGrant     func() error
}

// TransferFile copies a file with <= 64 KiB bounded chunks, prefix-verified resume,
// SHA-256 verification, and atomic no-overwrite commit into DestRoot/DestRelPath.
func (m *Manager) TransferFile(ctx context.Context, opt TransferOptions) (TaskState, error) {
	if opt.CheckGrant != nil {
		if err := opt.CheckGrant(); err != nil {
			return TaskState{}, err
		}
	}
	if opt.ChunkSize <= 0 || opt.ChunkSize > MaxChunkSize {
		opt.ChunkSize = MaxChunkSize
	}
	if opt.PathMode == "" {
		opt.PathMode = "direct"
	}
	if opt.TaskID == "" {
		opt.TaskID = uniqueTaskID()
	}

	finalPath, err := SafePath(opt.DestRoot, opt.DestRelPath)
	if err != nil {
		return TaskState{}, err
	}
	// Default: NEVER overwrite an existing target file!
	if _, err := os.Lstat(finalPath); err == nil {
		return TaskState{}, ErrTargetExists
	}

	expectedHash, totalSize, err := FileDigest(opt.SourcePath)
	if err != nil {
		return TaskState{}, err
	}

	if err := os.MkdirAll(filepath.Dir(finalPath), 0700); err != nil {
		return TaskState{}, err
	}
	stagingDir := opt.StagingDir
	if stagingDir == "" {
		stagingDir = filepath.Join(opt.DestRoot, ".norain-staging")
	}
	staging := NewStagingStore(stagingDir)
	normTarget := NormalizeTarget(opt.DestRelPath)
	normSource := NormalizeTarget(opt.SourcePath)
	handle, err := staging.Acquire(StagingAcquireOptions{
		TaskID:           opt.TaskID,
		Source:           normSource,
		NormalizedTarget: normTarget,
		ExpectedDigest:   expectedHash,
		TotalSize:        totalSize,
	})
	if err != nil {
		return TaskState{}, err
	}
	defer func() {
		if handle != nil {
			handle.Release()
		}
	}()

	state := &TaskState{
		ID:           opt.TaskID,
		Direction:    "send",
		Source:       opt.SourcePath,
		TargetRel:    opt.DestRelPath,
		TotalBytes:   totalSize,
		ExpectedHash: expectedHash,
		Status:       "running",
		Path:         opt.PathMode,
	}

	// Check if a resumed staging file exists and verify its prefix against source!
	var offset int64
	if handle.Resumed {
		if info, err := os.Lstat(handle.PartPath); err == nil && info.Mode().IsRegular() && info.Size() > 0 && info.Size() <= totalSize {
			partHash, partLen, err1 := PrefixDigest(handle.PartPath, info.Size())
			srcHash, srcLen, err2 := PrefixDigest(opt.SourcePath, info.Size())
			if err1 == nil && err2 == nil && partLen == srcLen && partHash == srcHash {
				offset = partLen
			}
		}
		if offset == 0 {
			_ = staging.RemoveOwned(handle)
			handle, err = staging.Acquire(StagingAcquireOptions{
				TaskID:           opt.TaskID,
				Source:           normSource,
				NormalizedTarget: normTarget,
				ExpectedDigest:   expectedHash,
				TotalSize:        totalSize,
				ForceNew:         true,
			})
			if err != nil {
				return TaskState{}, err
			}
		}
	}
	state.VerifiedBytes = offset
	m.set(state)

	src, err := os.Open(opt.SourcePath)
	if err != nil {
		_ = staging.RemoveOwned(handle)
		return m.fail(state, err)
	}
	defer src.Close()
	if offset > 0 {
		if _, err := src.Seek(offset, io.SeekStart); err != nil {
			_ = staging.RemoveOwned(handle)
			return m.fail(state, err)
		}
	}

	dst, err := handle.OpenPartForWrite(offset)
	if err != nil {
		_ = staging.RemoveOwned(handle)
		return m.fail(state, err)
	}

	buf := make([]byte, opt.ChunkSize)
	var writtenThisRun int64
	for offset < totalSize {
		select {
		case <-ctx.Done():
			_ = SyncAndClose(dst)
			_ = staging.RemoveOwned(handle)
			state.Status = "cancelled"
			state.Error = "CANCELLED"
			m.set(state)
			return *state, errors.New("CANCELLED")
		default:
		}
		if opt.CheckGrant != nil {
			if err := opt.CheckGrant(); err != nil {
				_ = SyncAndClose(dst)
				_ = staging.RemoveOwned(handle)
				return m.fail(state, err)
			}
		}
		toRead := len(buf)
		if opt.MaxBytesPerRun > 0 && int64(toRead) > opt.MaxBytesPerRun-writtenThisRun {
			toRead = int(opt.MaxBytesPerRun - writtenThisRun)
		}
		if toRead <= 0 {
			if err := SyncAndClose(dst); err != nil {
				_ = staging.RemoveOwned(handle)
				return m.fail(state, err)
			}
			_ = staging.UpdateMeta(handle, expectedHash, totalSize)
			state.Status = "paused"
			m.set(state)
			return *state, nil
		}
		n, rerr := src.Read(buf[:toRead])
		if n > 0 {
			if _, werr := dst.Write(buf[:n]); werr != nil {
				_ = dst.Close()
				_ = staging.RemoveOwned(handle)
				return m.fail(state, werr)
			}
			offset += int64(n)
			writtenThisRun += int64(n)
			state.VerifiedBytes = offset
			m.set(state)
			if opt.LimitMbps > 0 {
				time.Sleep(time.Duration(float64(n)*8.0/opt.LimitMbps) * time.Microsecond)
			}
		}
		if rerr == io.EOF {
			break
		}
		if rerr != nil {
			_ = dst.Close()
			_ = staging.RemoveOwned(handle)
			return m.fail(state, rerr)
		}
	}
	if err := SyncAndClose(dst); err != nil {
		_ = staging.RemoveOwned(handle)
		return m.fail(state, err)
	}

	// Verify final file length & SHA-256 on disk and atomically commit without overwriting.
	if _, _, err := VerifyPartDigest(handle.PartPath, totalSize, expectedHash); err != nil {
		_ = staging.RemoveOwned(handle)
		return m.fail(state, err)
	}
	if err := CommitNoReplaceCrossDevice(handle.PartPath, finalPath); err != nil {
		_ = staging.RemoveOwned(handle)
		return m.fail(state, err)
	}
	_ = staging.RemoveOwned(handle)
	state.Status = "completed"
	state.VerifiedBytes = totalSize
	m.set(state)
	return *state, nil
}
