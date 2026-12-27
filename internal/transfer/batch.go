package transfer

import (
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"time"
)

// PrepareBatch preserves the top-level folder name. Reject ambiguous sets
// before publishing any task, including case collisions on Windows receivers.
func PrepareBatch(peer, mode string, paths []string, limit int, hash bool) ([]TaskState, error) {
	var tasks []TaskState
	seen := map[string]bool{}
	prefix := fmt.Sprintf("batch-%019d-%s", time.Now().UnixNano(), randomHex(5))
	for _, path := range paths {
		if path == "" {
			return nil, errors.New("INVALID_ARGUMENT")
		}
		root, err := filepath.Abs(path)
		if err != nil || filepath.Dir(root) == root {
			return nil, errors.New("INVALID_ARGUMENT")
		}
		err = filepath.WalkDir(root, func(path string, d fs.DirEntry, err error) error {
			if err != nil {
				return err
			}
			if d.Type()&os.ModeSymlink != 0 {
				return errors.New("SYMLINK_ESCAPE")
			}
			if d.IsDir() {
				return nil
			}
			info, err := d.Info()
			if err != nil {
				return err
			}
			if !info.Mode().IsRegular() {
				return errors.New("INVALID_ARGUMENT")
			}
			rel, err := filepath.Rel(filepath.Dir(root), path)
			if err != nil {
				return err
			}
			rel = filepath.ToSlash(rel)
			key := strings.ToLower(rel)
			if !fs.ValidPath(rel) || strings.ContainsAny(rel, ":\\\r\n") || seen[key] || len(tasks) >= 4096 {
				return errors.New("INVALID_ARGUMENT")
			}
			seen[key] = true
			task := TaskState{ID: fmt.Sprintf("%s-%04d", prefix, len(tasks)), Direction: "send", Peer: peer, Source: path, LocalPath: path, TargetRel: peer + ":" + rel, RemoteRel: rel, PathMode: mode, Status: "pending", Queued: true, LimitMbps: limit, TotalBytes: info.Size(), UpdatedAt: time.Now().UTC()}
			if hash {
				task.ExpectedHash, task.TotalBytes, err = FileDigest(path)
				if err != nil {
					return err
				}
			}
			tasks = append(tasks, task)
			return nil
		})
		if err != nil {
			return nil, err
		}
	}
	if len(tasks) == 0 {
		return nil, errors.New("INVALID_ARGUMENT")
	}
	return tasks, nil
}

func Enqueue(home string, tasks []TaskState) error {
	mu := queueMutex(home)
	mu.Lock()
	defer mu.Unlock()
	list, err := readTasksLocked(home)
	if err != nil {
		return err
	}
	for _, task := range tasks {
		if task.Status != "pending" || !task.Queued || len(task.ExpectedHash) != 64 {
			return errors.New("INVALID_ARGUMENT")
		}
	}
	return saveTasksLocked(home, append(list, tasks...))
}

// A pause, cancel or explicit resume wins over any stale scheduler snapshot.
func QueueResult(home string, previous TaskState, code string) error {
	mu := queueMutex(home)
	mu.Lock()
	defer mu.Unlock()
	list, err := readTasksLocked(home)
	if err != nil {
		return err
	}
	for i := range list {
		t := &list[i]
		if t.ID != previous.ID || !t.Queued || t.Status != "pending" || !t.UpdatedAt.Equal(previous.UpdatedAt) {
			continue
		}
		switch code {
		case "BUSY", "GRANT_REQUIRED", "TARGET_UNAVAILABLE", "CHANNEL_FAILED":
			if t.Error == code {
				return nil
			}
		case "TARGET_EXISTS", "INTEGRITY_MISMATCH", "POLICY_DENIED", "SYMLINK_ESCAPE":
			t.Status = "failed"
		default:
			t.Status = "failed"
			code = "IO_FAILED"
		}
		t.Error = code
		t.UpdatedAt = time.Now().UTC()
		return saveTasksLocked(home, list)
	}
	return nil
}
