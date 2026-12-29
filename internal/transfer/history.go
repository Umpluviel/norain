package transfer

import (
	"bytes"
	"encoding/hex"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"

	"norain.local/norain/internal/identity"
)

// PartialSHA256 belongs to the local checkpoint only. Neither offers nor
// progress responses nor the desktop API need to change to resume older jobs.
type storedJob struct {
	*Job
	PartialSHA256 string `json:",omitempty"`
}

// ValidateHistory checks the same invariants as startup. A preflight must not
// open source files, destination folders or network shares mentioned by jobs.
func ValidateHistory(dir string) error {
	_, _, err := readHistory(filepath.Join(dir, "transfers.json"))
	return err
}

// ValidateHistoryVersion also checks that rolling back the roster would not
// reuse an outstanding task with stale enrollment information.
func ValidateHistoryVersion(dir string, rosterVersion uint64) error {
	jobs, _, err := readHistory(filepath.Join(dir, "transfers.json"))
	if err != nil {
		return err
	}
	return checkRosterVersion(jobs, rosterVersion)
}

func checkRosterVersion(jobs map[string]*Job, version uint64) error {
	for _, j := range jobs {
		if !finished(j.State) && j.Version > version {
			return errors.New("文件任务的成员表版本较新，请先恢复最新签名成员表")
		}
	}
	return nil
}

func readHistory(path string) (map[string]*Job, map[string]any, error) {
	jobs := map[string]*Job{}
	info, err := os.Lstat(path)
	if os.IsNotExist(err) {
		return jobs, nil, nil
	}
	if err != nil || !info.Mode().IsRegular() {
		return nil, nil, errors.New("无法检查 transfers.json 或文件类型不受支持")
	}
	data, err := identity.ReadFile(path)
	if err != nil {
		return nil, nil, errors.New("无法读取 transfers.json")
	}
	var records map[string]storedJob
	if err = json.Unmarshal(data, &records); err != nil || records == nil {
		return nil, nil, errors.New("transfers.json 格式无效")
	}
	for id, record := range records {
		if !record.valid(id) {
			return nil, nil, errors.New("transfers.json 中的任务、清单或进度无效")
		}
		record.Job.partialSHA256 = record.PartialSHA256
		jobs[id] = record.Job
	}

	// Only retain a copy when a newer version has written additional fields.
	var original map[string]any
	d := json.NewDecoder(bytes.NewReader(data))
	d.DisallowUnknownFields()
	if d.Decode(&map[string]storedJob{}) != nil {
		original, err = historyObject(data)
	}
	return jobs, original, err
}

func (s storedJob) valid(id string) bool {
	j := s.Job
	if j == nil || j.ID != id || !validHash(j.Peer) || j.Device == "" {
		return false
	}
	total, err := validate(j.Offer)
	if err != nil || total != j.Total || !validOffset(j.Progress, j.Files) {
		return false
	}
	if j.Done != committedBytes(j.Progress, j.Files) {
		return false
	}
	if s.PartialSHA256 != "" && (j.Direction != "receive" || j.Offset == 0 || !validHash(s.PartialSHA256)) {
		return false
	}
	switch j.Direction {
	case "send":
		if len(j.Sources) != len(j.Files) || j.State == "pending" {
			return false
		}
		for _, source := range j.Sources {
			if !filepath.IsAbs(source) {
				return false
			}
		}
		return finished(j.State) || j.State == "running" || j.State == "paused" ||
			j.State == "queued" || j.State == "waiting" || j.State == "retrying"
	case "receive":
		if !receiverState(j.State) || len(j.Sources) != 0 {
			return false
		}
		if j.Folder == "" {
			return j.Index == 0 && j.Offset == 0 &&
				(j.State == "pending" || j.State == "rejected" || j.State == "cancelled")
		}
		return j.State != "pending" && j.State != "rejected" && filepath.IsAbs(j.Folder) &&
			filepath.Base(j.Folder) == "Norain-"+j.ID
	}
	return false
}

func validHash(s string) bool {
	b, err := hex.DecodeString(s)
	return err == nil && len(b) == 32
}

func receiverState(s string) bool {
	return finished(s) || s == "paused" || s == "pending" || s == "running"
}

func validOffset(p Progress, files []Entry) bool {
	if p.Index == len(files) {
		return p.State == "completed" && p.Offset == 0
	}
	return p.State != "completed" && p.Index >= 0 && p.Index < len(files) &&
		p.Offset >= 0 && p.Offset <= files[p.Index].Size
}

func committedBytes(p Progress, files []Entry) int64 {
	n := p.Offset
	for _, file := range files[:p.Index] {
		n += file.Size
	}
	return n
}

func historyObject(data []byte) (map[string]any, error) {
	var obj map[string]any
	d := json.NewDecoder(bytes.NewReader(data))
	d.UseNumber()
	err := d.Decode(&obj)
	return obj, err
}

func (m *Manager) persist() error {
	records := make(map[string]storedJob, len(m.jobs))
	for id, j := range m.jobs {
		records[id] = storedJob{Job: j, PartialSHA256: j.partialSHA256}
	}
	if m.original == nil {
		return identity.Write(m.path, records)
	}
	b, err := json.Marshal(records)
	if err != nil {
		return err
	}
	next, err := historyObject(b)
	if err != nil {
		return err
	}
	// A job's manifest is immutable. Merge only jobs and entries that still
	// exist and never revive an omitted checkpoint after publishing a file.
	for id, value := range next {
		prev, _ := m.original[id].(map[string]any)
		if prev == nil {
			continue
		}
		current := value.(map[string]any)
		copyMissing(current, prev)
		files, _ := prev["Files"].([]any)
		for i, file := range current["Files"].([]any) {
			if i < len(files) {
				old, _ := files[i].(map[string]any)
				copyMissing(file.(map[string]any), old)
			}
		}
	}
	return identity.Write(m.path, next)
}

func copyMissing(dst, src map[string]any) {
	known := make(map[string]bool, len(dst)+1)
	for k := range dst {
		known[strings.ToLower(k)] = true
	}
	if _, job := dst["ID"]; job {
		known["partialsha256"] = true
	}
	for k, v := range src {
		if !known[strings.ToLower(k)] {
			dst[k] = v
		}
	}
}
