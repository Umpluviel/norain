package transfer

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

var (
	// ErrResumeConflict means the requested append does not identify one part.
	ErrResumeConflict = errors.New("RESUME_CONFLICT")
	stageSeq          atomic.Uint64
	activeStagesMu    sync.Mutex
	activeStages      = map[string]struct{}{}
)

// StagingMeta records ownership metadata for a separated staging .part file.
type StagingMeta struct {
	StageID          string    `json:"stage_id"`
	TaskID           string    `json:"task_id,omitempty"`
	Source           string    `json:"source"`
	NormalizedTarget string    `json:"normalized_target"`
	ExpectedDigest   string    `json:"expected_digest,omitempty"`
	TotalSize        int64     `json:"total_size"`
	CreatedAt        time.Time `json:"created_at"`
	UpdatedAt        time.Time `json:"updated_at"`
}

// StagingAcquireOptions configures exclusive acquisition or ownership-verified resume
// of a staging file inside StagingStore.
type StagingAcquireOptions struct {
	TaskID                string
	Source                string
	NormalizedTarget      string
	ExpectedDigest        string
	TotalSize             int64 // < 0 means unknown
	AllowUnassignedResume bool  // allow resuming TaskID=="" entries when rules permit
	ResumeOffset          int64 // positive requires one matching part at this exact length; never create
	RequireDigestAndSize  bool  // when TaskID=="", require ExpectedDigest!="" && TotalSize>=0
	ForceNew              bool  // never reuse existing staging entries
}

// StagingHandle represents an in-process exclusively locked staging entry.
type StagingHandle struct {
	store    *StagingStore
	Meta     StagingMeta
	PartPath string
	MetaPath string
	Resumed  bool

	mu       sync.Mutex
	released bool
}

// StagingStore manages isolated staging .part and .meta.json files in a dedicated directory.
type StagingStore struct {
	dir string
}

// NewStagingStore returns a StagingStore rooted at dir.
func NewStagingStore(dir string) *StagingStore {
	return &StagingStore{dir: dir}
}

// Dir returns the store's staging directory path.
func (s *StagingStore) Dir() string {
	return s.dir
}

// NormalizeTarget normalizes a relative or absolute target path for staging ownership matching.
func NormalizeTarget(target string) string {
	if target == "" {
		return ""
	}
	p := filepath.Clean(filepath.FromSlash(target))
	// Older Windows download checkpoints may contain a short directory
	// alias. Resolve it on both sides of an ownership comparison. Never
	// resolve remote-relative targets, UNC paths, or the final file.
	if runtime.GOOS == "windows" && filepath.IsAbs(p) && len(filepath.VolumeName(p)) == 2 {
		if dir := filepath.Dir(p); strings.Contains(dir, "~") {
			if real, err := filepath.EvalSymlinks(dir); err == nil {
				p = filepath.Join(real, filepath.Base(p))
			}
		}
	}
	return filepath.ToSlash(p)
}

func tryLockStage(key string) bool {
	activeStagesMu.Lock()
	defer activeStagesMu.Unlock()
	if _, busy := activeStages[key]; busy {
		return false
	}
	activeStages[key] = struct{}{}
	return true
}

func unlockStage(key string) {
	activeStagesMu.Lock()
	delete(activeStages, key)
	activeStagesMu.Unlock()
}

func (s *StagingStore) absDir() (string, error) {
	if s == nil || strings.TrimSpace(s.dir) == "" {
		return "", errors.New("INVALID_PATH")
	}
	if err := os.MkdirAll(s.dir, 0700); err != nil {
		return "", err
	}
	abs, err := filepath.Abs(s.dir)
	if err != nil {
		return "", err
	}
	if realDir, err := filepath.EvalSymlinks(abs); err == nil {
		return realDir, nil
	}
	return abs, nil
}

func isValidStageID(id string) bool {
	if id == "" || id == "." || id == ".." {
		return false
	}
	return !strings.ContainsAny(id, "/\\:")
}

func readStagingMeta(metaPath string) (StagingMeta, error) {
	info, err := os.Lstat(metaPath)
	if err != nil {
		return StagingMeta{}, err
	}
	if !info.Mode().IsRegular() {
		return StagingMeta{}, errors.New("INVALID_STAGE_META")
	}
	b, err := os.ReadFile(metaPath)
	if err != nil {
		return StagingMeta{}, err
	}
	var m StagingMeta
	if err := json.Unmarshal(b, &m); err != nil {
		return StagingMeta{}, err
	}
	if !isValidStageID(m.StageID) {
		return StagingMeta{}, errors.New("INVALID_STAGE_META")
	}
	return m, nil
}

func writeMetaAtomic(absDir, metaPath string, meta StagingMeta) error {
	b, err := json.Marshal(meta)
	if err != nil {
		return err
	}
	for attempt := 0; attempt < 16; attempt++ {
		tmpName := fmt.Sprintf(".tmp-meta-%d-%s.json", stageSeq.Add(1), randomHex(4))
		tmpPath := filepath.Join(absDir, tmpName)
		f, err := os.OpenFile(tmpPath, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0600)
		if err != nil {
			if os.IsExist(err) {
				continue
			}
			return err
		}
		if _, err := f.Write(b); err != nil {
			_ = f.Close()
			_ = os.Remove(tmpPath)
			return err
		}
		if err := SyncAndClose(f); err != nil {
			_ = os.Remove(tmpPath)
			return err
		}
		if err := os.Rename(tmpPath, metaPath); err != nil {
			_ = os.Remove(tmpPath)
			return err
		}
		return nil
	}
	return errors.New("IO_FAILED")
}

func stageOwnershipMatches(meta StagingMeta, opt StagingAcquireOptions) bool {
	if meta.TaskID != opt.TaskID {
		return false
	}
	if meta.Source != opt.Source {
		return false
	}
	if NormalizeTarget(meta.NormalizedTarget) != opt.NormalizedTarget {
		return false
	}
	if opt.TaskID == "" && opt.RequireDigestAndSize {
		if opt.ExpectedDigest == "" || opt.TotalSize < 0 {
			return false
		}
		if meta.ExpectedDigest == "" || !strings.EqualFold(meta.ExpectedDigest, opt.ExpectedDigest) {
			return false
		}
		if meta.TotalSize < 0 || meta.TotalSize != opt.TotalSize {
			return false
		}
		return true
	}
	if meta.ExpectedDigest != "" && opt.ExpectedDigest != "" && !strings.EqualFold(meta.ExpectedDigest, opt.ExpectedDigest) {
		return false
	}
	if meta.TotalSize >= 0 && opt.TotalSize >= 0 && meta.TotalSize != opt.TotalSize {
		return false
	}
	return true
}

func resumePartMatches(partPath string, opt StagingAcquireOptions) bool {
	info, err := os.Lstat(partPath)
	return err == nil && info.Mode().IsRegular() &&
		(opt.TotalSize < 0 || info.Size() <= opt.TotalSize) &&
		(opt.ResumeOffset == 0 || info.Size() == opt.ResumeOffset)
}

// Acquire either resumes an ownership-verified existing staging entry or creates
// a brand new staging entry using O_CREATE|O_EXCL|O_WRONLY (0600).
func (s *StagingStore) Acquire(opt StagingAcquireOptions) (*StagingHandle, error) {
	absDir, err := s.absDir()
	if err != nil {
		return nil, err
	}
	opt.NormalizedTarget = NormalizeTarget(opt.NormalizedTarget)
	opt.ExpectedDigest = strings.ToLower(strings.TrimSpace(opt.ExpectedDigest))

	canResume := !opt.ForceNew && (opt.TaskID != "" || (opt.AllowUnassignedResume && (!opt.RequireDigestAndSize || (opt.ExpectedDigest != "" && opt.TotalSize >= 0))))
	if opt.ResumeOffset < 0 || (opt.ResumeOffset > 0 && !canResume) {
		return nil, errors.New("INVALID_ARGUMENT")
	}
	if canResume {
		entries, err := os.ReadDir(absDir)
		if err != nil && opt.ResumeOffset > 0 {
			return nil, err
		}
		if err == nil {
			type candidate struct {
				meta     StagingMeta
				partPath string
				metaPath string
			}
			var cands []candidate
			for _, e := range entries {
				name := e.Name()
				if e.IsDir() || !strings.HasSuffix(name, ".meta.json") || strings.HasPrefix(name, ".tmp-") {
					continue
				}
				metaPath := filepath.Join(absDir, name)
				// Inspect only idle stages. A concurrent read of the owner's
				// metadata can otherwise prevent its final removal on Windows.
				partPath := strings.TrimSuffix(metaPath, ".meta.json") + ".part"
				if !tryLockStage(partPath) {
					continue
				}
				meta, err := readStagingMeta(metaPath)
				matches := err == nil && name == meta.StageID+".meta.json" && stageOwnershipMatches(meta, opt)
				if matches && opt.ResumeOffset > 0 {
					matches = resumePartMatches(partPath, opt)
				}
				unlockStage(partPath)
				if !matches {
					continue
				}
				// Do not use recency to choose between unrelated legacy uploads.
				// Return before refreshing either candidate's metadata.
				if opt.ResumeOffset > 0 && len(cands) > 0 {
					return nil, ErrResumeConflict
				}
				cands = append(cands, candidate{meta: meta, partPath: partPath, metaPath: metaPath})
			}
			slices.SortFunc(cands, func(a, b candidate) int {
				if !a.meta.UpdatedAt.Equal(b.meta.UpdatedAt) {
					if a.meta.UpdatedAt.After(b.meta.UpdatedAt) {
						return -1
					}
					return 1
				}
				return strings.Compare(b.meta.StageID, a.meta.StageID)
			})
			for _, c := range cands {
				if !tryLockStage(c.partPath) {
					continue
				}
				// Re-verify under in-process lock in case another goroutine committed/removed it.
				meta, err := readStagingMeta(c.metaPath)
				if err != nil || meta.StageID != c.meta.StageID || !stageOwnershipMatches(meta, opt) {
					unlockStage(c.partPath)
					continue
				}
				if !resumePartMatches(c.partPath, opt) {
					unlockStage(c.partPath)
					continue
				}
				needSave := false
				if opt.ExpectedDigest != "" && meta.ExpectedDigest == "" {
					meta.ExpectedDigest = opt.ExpectedDigest
					needSave = true
				}
				if opt.TotalSize >= 0 && meta.TotalSize < 0 {
					meta.TotalSize = opt.TotalSize
					needSave = true
				}
				if needSave {
					meta.UpdatedAt = time.Now().UTC()
					if err := writeMetaAtomic(absDir, c.metaPath, meta); err != nil {
						unlockStage(c.partPath)
						return nil, err
					}
				}
				return &StagingHandle{
					store:    s,
					Meta:     meta,
					PartPath: c.partPath,
					MetaPath: c.metaPath,
					Resumed:  true,
				}, nil
			}
		}
	}

	if opt.ResumeOffset > 0 {
		// An append without an existing prefix must not create a sparse file.
		return nil, ErrResumeConflict
	}
	for attempt := 0; attempt < 32; attempt++ {
		stageID := fmt.Sprintf("stg-%d-%s", stageSeq.Add(1), randomHex(6))
		partPath := filepath.Join(absDir, stageID+".part")
		metaPath := filepath.Join(absDir, stageID+".meta.json")
		if !tryLockStage(partPath) {
			continue
		}
		now := time.Now().UTC()
		meta := StagingMeta{
			StageID:          stageID,
			TaskID:           opt.TaskID,
			Source:           opt.Source,
			NormalizedTarget: opt.NormalizedTarget,
			ExpectedDigest:   opt.ExpectedDigest,
			TotalSize:        opt.TotalSize,
			CreatedAt:        now,
			UpdatedAt:        now,
		}
		metaBytes, err := json.Marshal(meta)
		if err != nil {
			unlockStage(partPath)
			return nil, err
		}
		mf, err := os.OpenFile(metaPath, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0600)
		if err != nil {
			unlockStage(partPath)
			if os.IsExist(err) {
				continue
			}
			return nil, err
		}
		if _, err := mf.Write(metaBytes); err != nil {
			_ = mf.Close()
			_ = os.Remove(metaPath)
			unlockStage(partPath)
			return nil, err
		}
		if err := SyncAndClose(mf); err != nil {
			_ = os.Remove(metaPath)
			unlockStage(partPath)
			return nil, err
		}
		pf, err := os.OpenFile(partPath, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0600)
		if err != nil {
			_ = os.Remove(metaPath)
			unlockStage(partPath)
			if os.IsExist(err) {
				continue
			}
			return nil, err
		}
		if err := SyncAndClose(pf); err != nil {
			_ = os.Remove(partPath)
			_ = os.Remove(metaPath)
			unlockStage(partPath)
			return nil, err
		}
		return &StagingHandle{
			store:    s,
			Meta:     meta,
			PartPath: partPath,
			MetaPath: metaPath,
			Resumed:  false,
		}, nil
	}
	return nil, errors.New("IO_FAILED")
}

// OpenPartForWrite opens the owned .part file without O_TRUNC or O_CREATE,
// verifying it is a regular file and seeking to offset.
func (h *StagingHandle) OpenPartForWrite(offset int64) (*os.File, error) {
	if h == nil || offset < 0 {
		return nil, errors.New("INVALID_ARGUMENT")
	}
	info, err := os.Lstat(h.PartPath)
	if err != nil {
		return nil, err
	}
	if !info.Mode().IsRegular() {
		return nil, errors.New("SYMLINK_ESCAPE")
	}
	f, err := os.OpenFile(h.PartPath, os.O_WRONLY, 0600)
	if err != nil {
		return nil, err
	}
	if offset > 0 {
		if _, err := f.Seek(offset, io.SeekStart); err != nil {
			_ = f.Close()
			return nil, err
		}
	}
	return f, nil
}

// UpdateMeta refreshes UpdatedAt and optional ExpectedDigest/TotalSize in the owned .meta.json.
func (s *StagingStore) UpdateMeta(h *StagingHandle, expectedDigest string, totalSize int64) error {
	if s == nil || h == nil {
		return errors.New("INVALID_ARGUMENT")
	}
	absDir, err := s.absDir()
	if err != nil {
		return err
	}
	expectedDigest = strings.ToLower(strings.TrimSpace(expectedDigest))
	if expectedDigest != "" && h.Meta.ExpectedDigest == "" {
		h.Meta.ExpectedDigest = expectedDigest
	}
	if totalSize >= 0 && h.Meta.TotalSize < 0 {
		h.Meta.TotalSize = totalSize
	}
	h.Meta.UpdatedAt = time.Now().UTC()
	return writeMetaAtomic(absDir, h.MetaPath, h.Meta)
}

// Release frees the in-process active stage lock while preserving the staging files on disk.
func (h *StagingHandle) Release() {
	if h == nil {
		return
	}
	h.mu.Lock()
	if h.released {
		h.mu.Unlock()
		return
	}
	h.released = true
	h.mu.Unlock()
	unlockStage(h.PartPath)
}

func (s *StagingStore) verifyOwnedPath(h *StagingHandle) error {
	if s == nil || h == nil {
		return errors.New("INVALID_ARGUMENT")
	}
	absDir, err := s.absDir()
	if err != nil {
		return err
	}
	relPart, err := filepath.Rel(absDir, h.PartPath)
	if err != nil || relPart == ".." || strings.HasPrefix(relPart, ".."+string(filepath.Separator)) {
		return errors.New("PATH_ESCAPE")
	}
	relMeta, err := filepath.Rel(absDir, h.MetaPath)
	if err != nil || relMeta == ".." || strings.HasPrefix(relMeta, ".."+string(filepath.Separator)) {
		return errors.New("PATH_ESCAPE")
	}
	diskMeta, err := readStagingMeta(h.MetaPath)
	if err != nil {
		return err
	}
	if diskMeta.StageID != h.Meta.StageID {
		return errors.New("STAGE_OWNERSHIP_MISMATCH")
	}
	return nil
}

// RemoveOwned verifies disk meta.StageID matches h.Meta.StageID before removing
// both .part and .meta.json, then releases the handle lock.
func (s *StagingStore) RemoveOwned(h *StagingHandle) error {
	if h == nil {
		return nil
	}
	defer h.Release()
	if err := s.verifyOwnedPath(h); err != nil {
		return err
	}
	if info, err := os.Lstat(h.PartPath); err == nil {
		if !info.Mode().IsRegular() {
			return errors.New("SYMLINK_ESCAPE")
		}
		if err := os.Remove(h.PartPath); err != nil && !os.IsNotExist(err) {
			return err
		}
	}
	if err := os.Remove(h.MetaPath); err != nil && !os.IsNotExist(err) {
		return err
	}
	return nil
}

// RemoveMetaOwned verifies disk meta.StageID matches h.Meta.StageID before removing
// .meta.json (used after CommitNoReplace/Rename moved .part to its final target),
// then releases the handle lock.
func (s *StagingStore) RemoveMetaOwned(h *StagingHandle) error {
	if h == nil {
		return nil
	}
	defer h.Release()
	if err := s.verifyOwnedPath(h); err != nil {
		return err
	}
	if err := os.Remove(h.MetaPath); err != nil && !os.IsNotExist(err) {
		return err
	}
	return nil
}
