package transfer

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"sync"
	"time"
)

var (
	queueLocksMu   sync.Mutex
	queueLocks     = map[string]*sync.Mutex{}
	receiptLocksMu sync.Mutex
	receiptLocks   = map[string]*sync.Mutex{}
)

func homeLockKey(homeDir string) string {
	abs, err := filepath.Abs(homeDir)
	if err != nil {
		abs = filepath.Clean(homeDir)
	} else if realDir, err := filepath.EvalSymlinks(abs); err == nil {
		abs = filepath.Clean(realDir)
	} else {
		abs = filepath.Clean(abs)
	}
	if runtime.GOOS == "windows" {
		return strings.ToLower(abs)
	}
	return abs
}

func queueMutex(homeDir string) *sync.Mutex {
	k := homeLockKey(homeDir)
	queueLocksMu.Lock()
	defer queueLocksMu.Unlock()
	mu, ok := queueLocks[k]
	if !ok {
		mu = &sync.Mutex{}
		queueLocks[k] = mu
	}
	return mu
}

func receiptMutex(homeDir string) *sync.Mutex {
	k := homeLockKey(homeDir)
	receiptLocksMu.Lock()
	defer receiptLocksMu.Unlock()
	mu, ok := receiptLocks[k]
	if !ok {
		mu = &sync.Mutex{}
		receiptLocks[k] = mu
	}
	return mu
}

func tasksPath(homeDir string) string    { return filepath.Join(homeDir, "tasks.json") }
func receiptsPath(homeDir string) string { return filepath.Join(homeDir, "receipts.json") }

func writeJSONAtomic(dir, targetPath string, v any) error {
	if strings.TrimSpace(dir) == "" {
		return errors.New("INVALID_PATH")
	}
	if err := os.MkdirAll(dir, 0700); err != nil {
		return err
	}
	b, err := json.MarshalIndent(v, "", "  ")
	if err != nil {
		return err
	}
	base := filepath.Base(targetPath)
	for attempt := 0; attempt < 16; attempt++ {
		tmpPath := filepath.Join(dir, fmt.Sprintf(".tmp-%s-%d-%s.json", base, partSeq.Add(1), randomHex(4)))
		f, err := os.OpenFile(tmpPath, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0600)
		if err != nil {
			if os.IsExist(err) {
				continue
			}
			return err
		}
		if _, werr := f.Write(b); werr != nil {
			_ = f.Close()
			_ = os.Remove(tmpPath)
			return werr
		}
		if serr := SyncAndClose(f); serr != nil {
			_ = os.Remove(tmpPath)
			return serr
		}
		if rerr := replaceQueueFile(tmpPath, targetPath); rerr != nil {
			_ = os.Remove(tmpPath)
			return fmt.Errorf("PERSIST_FAILED: %w", rerr)
		}
		return nil
	}
	return errors.New("IO_FAILED")
}

func readTasksLocked(homeDir string) ([]TaskState, error) {
	b, err := os.ReadFile(tasksPath(homeDir))
	if os.IsNotExist(err) {
		return []TaskState{}, nil
	}
	if err != nil {
		return nil, err
	}
	var list []TaskState
	if err := json.Unmarshal(b, &list); err != nil {
		return nil, errors.New("INVALID_SETTINGS")
	}
	slices.SortFunc(list, func(a, b TaskState) int { return strings.Compare(a.ID, b.ID) })
	return list, nil
}

func saveTasksLocked(homeDir string, list []TaskState) error {
	slices.SortFunc(list, func(a, b TaskState) int { return strings.Compare(a.ID, b.ID) })
	return writeJSONAtomic(homeDir, tasksPath(homeDir), list)
}

// IsTerminalTaskStatus reports whether status is a terminal task status.
func IsTerminalTaskStatus(status string) bool {
	return status == "completed" || status == "cancelled" || status == "failed"
}

// ValidateTaskTransition checks whether transitioning a task from -> to is permitted.
func ValidateTaskTransition(from, to string) error {
	// A missing acknowledgement may mean the receiver has already committed.
	// Only reconciliation may resolve that attempt before another run or cancel.
	if (from == "unknown" || from == "committing") && (to == "cancelled" || to == "running") {
		return errors.New("RESULT_UNKNOWN")
	}
	switch to {
	case "paused":
		switch from {
		case "pending", "running", "paused":
			return nil
		default:
			return errors.New("INVALID_STATE")
		}
	case "cancelled":
		switch from {
		case "pending", "running", "paused":
			return nil
		default:
			return errors.New("INVALID_STATE")
		}
	case "running":
		switch from {
		case "pending", "running", "paused", "failed":
			return nil
		default:
			return errors.New("INVALID_STATE")
		}
	case "committing":
		if from != "running" {
			return errors.New("INVALID_STATE")
		}
		return nil
	case "unknown":
		switch from {
		case "pending", "running", "committing", "unknown":
			return nil
		default:
			return errors.New("INVALID_STATE")
		}
	case "completed":
		switch from {
		case "pending", "running", "paused", "committing", "unknown", "completed":
			return nil
		default:
			return errors.New("INVALID_STATE")
		}
	case "failed":
		switch from {
		case "pending", "running", "paused", "committing", "unknown", "failed":
			return nil
		default:
			return errors.New("INVALID_STATE")
		}
	default:
		return errors.New("INVALID_ARGUMENT")
	}
}

// ListTasks loads persisted transfer tasks from homeDir/tasks.json.
func ListTasks(homeDir string) ([]TaskState, error) {
	mu := queueMutex(homeDir)
	mu.Lock()
	defer mu.Unlock()
	return readTasksLocked(homeDir)
}

// GetTask loads a single task from homeDir/tasks.json.
func GetTask(homeDir, taskID string) (TaskState, bool, error) {
	mu := queueMutex(homeDir)
	mu.Lock()
	defer mu.Unlock()
	list, err := readTasksLocked(homeDir)
	if err != nil {
		return TaskState{}, false, err
	}
	for _, t := range list {
		if t.ID == taskID {
			return t, true, nil
		}
	}
	return TaskState{}, false, nil
}

// UpsertTask persists or updates a task record in homeDir/tasks.json atomically.
func UpsertTask(homeDir string, st TaskState) error {
	if strings.TrimSpace(st.ID) == "" {
		return errors.New("INVALID_ARGUMENT")
	}
	mu := queueMutex(homeDir)
	mu.Lock()
	defer mu.Unlock()
	list, err := readTasksLocked(homeDir)
	if err != nil {
		return err
	}
	st.UpdatedAt = time.Now().UTC()
	found := false
	for i := range list {
		if list[i].ID == st.ID {
			prev := list[i].Status
			if prev == "completed" || prev == "cancelled" {
				if st.Status != prev {
					return errors.New("INVALID_STATE")
				}
			} else if st.Queued && list[i].Queued && prev == "running" && st.Status == "pending" && st.Error == "CHANNEL_FAILED" {
				// Interrupted queue worker. Explicit pause and cancel are separate states.
			} else if err := ValidateTaskTransition(prev, st.Status); err != nil {
				return err
			}
			list[i] = st
			found = true
			break
		}
	}
	if !found {
		list = append(list, st)
	}
	return saveTasksLocked(homeDir, list)
}

// UpdateTaskStatus transitions a persisted task (pause / resume / cancel) atomically
// while enforcing terminal-state immutability.
func UpdateTaskStatus(homeDir, taskID, newStatus string) (TaskState, error) {
	mu := queueMutex(homeDir)
	mu.Lock()
	defer mu.Unlock()
	list, err := readTasksLocked(homeDir)
	if err != nil {
		return TaskState{}, err
	}
	for i := range list {
		if list[i].ID == taskID {
			if err := ValidateTaskTransition(list[i].Status, newStatus); err != nil {
				return TaskState{}, err
			}
			list[i].Status = newStatus
			switch newStatus {
			case "paused", "running", "completed":
				list[i].Error = ""
			case "cancelled":
				if list[i].Error == "" {
					list[i].Error = "CANCELLED"
				}
			}
			list[i].UpdatedAt = time.Now().UTC()
			if err := saveTasksLocked(homeDir, list); err != nil {
				return TaskState{}, err
			}
			return list[i], nil
		}
	}
	return TaskState{}, errors.New("TARGET_UNAVAILABLE")
}

// CheckDownloadCommit checks a local download after an interrupted final rename.
// Never ask the remote source for an upload receipt for a local destination.
func CheckDownloadCommit(st TaskState) TaskState {
	st.Status, st.Error = "unknown", "RESULT_UNKNOWN"
	if st.Direction != "get" || !filepath.IsAbs(st.LocalPath) || len(st.ExpectedHash) != 64 || st.TotalBytes < 0 {
		return st
	}
	info, err := os.Lstat(st.LocalPath)
	if os.IsNotExist(err) {
		// There is no finished file. A retry can still reuse the verified stage.
		st.Status, st.Error = "failed", "COMMIT_INTERRUPTED"
		return st
	}
	if err != nil || !info.Mode().IsRegular() || info.Size() != st.TotalBytes {
		return st
	}
	if _, _, err := VerifyPartDigest(st.LocalPath, st.TotalBytes, st.ExpectedHash); err != nil {
		return st
	}
	st.Status, st.Error = "completed", ""
	st.VerifiedBytes = st.TotalBytes
	return st
}

// RecoverInterruptedTasks pauses interrupted streams. An upload that could
// already be committed requires its receiver's receipt before retry or cancel.
// Downloads can be checked locally while the node holds its startup lock.
func RecoverInterruptedTasks(homeDir string) ([]TaskState, error) {
	mu := queueMutex(homeDir)
	mu.Lock()
	defer mu.Unlock()
	list, err := readTasksLocked(homeDir)
	if err != nil {
		return nil, err
	}
	now := time.Now().UTC()
	var recovered []TaskState
	changed := false
	for i := range list {
		switch list[i].Status {
		case "running":
			list[i].Status = "paused"
			if list[i].Queued {
				list[i].Status = "pending"
			}
			list[i].Error = ""
		case "committing":
			if list[i].Direction == "get" {
				list[i] = CheckDownloadCommit(list[i])
			} else {
				list[i].Status, list[i].Error = "unknown", "RESULT_UNKNOWN"
			}
		default:
			continue
		}
		list[i].UpdatedAt = now
		recovered = append(recovered, list[i])
		changed = true
	}
	if !changed {
		return nil, nil
	}
	if err := saveTasksLocked(homeDir, list); err != nil {
		return nil, err
	}
	return recovered, nil
}

// TransferReceipt records the receiver's durable outcome for an incoming transfer.
type TransferReceipt struct {
	TaskID        string    `json:"task_id,omitempty"`
	OperationID   string    `json:"operation_id,omitempty"`
	Actor         string    `json:"actor"`
	TargetRel     string    `json:"target_rel"`
	Status        string    `json:"status"` // completed, failed
	VerifiedBytes int64     `json:"verified_bytes"`
	SHA256        string    `json:"sha256,omitempty"`
	Error         string    `json:"error,omitempty"`
	UpdatedAt     time.Time `json:"updated_at"`
}

type receiptStore struct {
	ByOperation map[string]TransferReceipt `json:"by_operation,omitempty"`
	ByTask      map[string]TransferReceipt `json:"by_task,omitempty"`
}

func readReceiptsLocked(homeDir string) (receiptStore, error) {
	b, err := os.ReadFile(receiptsPath(homeDir))
	if os.IsNotExist(err) {
		return receiptStore{
			ByOperation: map[string]TransferReceipt{},
			ByTask:      map[string]TransferReceipt{},
		}, nil
	}
	if err != nil {
		return receiptStore{}, err
	}
	var st receiptStore
	if err := json.Unmarshal(b, &st); err != nil {
		return receiptStore{}, errors.New("INVALID_SETTINGS")
	}
	if st.ByOperation == nil {
		st.ByOperation = map[string]TransferReceipt{}
	}
	if st.ByTask == nil {
		st.ByTask = map[string]TransferReceipt{}
	}
	return st, nil
}

// RecordReceipt persists a receiver TransferReceipt indexed by operation_id and task_id.
func RecordReceipt(homeDir string, r TransferReceipt) error {
	if r.OperationID == "" && r.TaskID == "" {
		return errors.New("INVALID_ARGUMENT")
	}
	mu := receiptMutex(homeDir)
	mu.Lock()
	defer mu.Unlock()
	st, err := readReceiptsLocked(homeDir)
	if err != nil {
		return err
	}
	r.UpdatedAt = time.Now().UTC()
	if r.OperationID != "" {
		if prev, ok := st.ByOperation[r.OperationID]; !ok || prev.Status != "completed" {
			st.ByOperation[r.OperationID] = r
		}
	}
	if r.TaskID != "" {
		if prev, ok := st.ByTask[r.TaskID]; !ok || prev.Status != "completed" {
			st.ByTask[r.TaskID] = r
		}
	}
	return writeJSONAtomic(homeDir, receiptsPath(homeDir), st)
}

// MakeReceiptSpace releases a bounded tail of the current attempt's staging
// file on ENOSPC. Never truncate the previously accepted prefix or the source.
// RecordReceipt rewrites its index atomically and needs room for the old
// index plus the new record. A concurrent writer can still exhaust this space.
func MakeReceiptSpace(home string, stage *os.File, start, received int64) int64 {
	budget := int64(64 << 10)
	if info, err := os.Stat(receiptsPath(home)); err == nil {
		budget += min(info.Size(), 4<<20)
	}
	keep := max(start, received-budget)
	if stage.Truncate(keep) != nil {
		return received
	}
	return keep
}

// GetReceipt uses the task index only for callers without an operation ID.
// A task may have failed earlier and subsequently been retried.
func GetReceipt(homeDir, taskID, operationID string) (TransferReceipt, bool, error) {
	if taskID == "" && operationID == "" {
		return TransferReceipt{}, false, errors.New("INVALID_ARGUMENT")
	}
	mu := receiptMutex(homeDir)
	mu.Lock()
	defer mu.Unlock()
	st, err := readReceiptsLocked(homeDir)
	if err != nil {
		return TransferReceipt{}, false, err
	}
	if operationID != "" {
		r, ok := st.ByOperation[operationID]
		return r, ok, nil
	}
	r, ok := st.ByTask[taskID]
	return r, ok, nil
}

func ListReceipts(home string) ([]TransferReceipt, error) {
	mu := receiptMutex(home)
	mu.Lock()
	defer mu.Unlock()
	st, err := readReceiptsLocked(home)
	if err != nil {
		return nil, err
	}
	out := make([]TransferReceipt, 0, len(st.ByTask))
	for _, r := range st.ByTask {
		out = append(out, r)
	}
	slices.SortFunc(out, func(a, b TransferReceipt) int { return b.UpdatedAt.Compare(a.UpdatedAt) })
	return out, nil
}
