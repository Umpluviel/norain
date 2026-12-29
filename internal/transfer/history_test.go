package transfer

import (
	"bytes"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"norain.local/norain/internal/identity"
)

const historyID = "0123456789abcdef0123456789abcdef"

func checkpoint(dir string) *Job {
	return &Job{
		Offer:    Offer{ID: historyID, Files: []Entry{{Name: "file", Size: 4, SHA256: fmt.Sprintf("%x", sha256.Sum256([]byte("abcd")))}}},
		Progress: Progress{State: "running", Offset: 2},
		Total:    4, Done: 2, Version: 1, Peer: (identity.Member{}).ID(), Device: "A",
		Direction: "receive", Folder: filepath.Join(dir, "Norain-"+historyID),
	}
}

func writeFixture(t *testing.T, name string, data []byte) {
	t.Helper()
	if err := os.WriteFile(name, data, 0600); err != nil {
		t.Fatal(err)
	}
}

func TestValidateHistoryReadOnly(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "transfers.json")
	if err := ValidateHistory(dir); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(path); !os.IsNotExist(err) {
		t.Fatal("created history during preflight", err)
	}
	for _, raw := range []string{"null", "{", "[]", `{"bad":null}`, `{"bad":{}}`, `{}{}`} {
		writeFixture(t, path, []byte(raw))
		if err := ValidateHistory(dir); err == nil {
			t.Fatal("accepted malformed job", raw)
		}
		if _, err := New(t.Context(), dir, nil); err == nil {
			t.Fatal("startup accepted malformed job", raw)
		}
	}
	for name, corrupt := range map[string]func(*Job){
		"wrong ID":            func(j *Job) { j.ID = strings.Repeat("0", 32) },
		"offset":              func(j *Job) { j.Offset = -1 },
		"index":               func(j *Job) { j.Index = 1 },
		"total":               func(j *Job) { j.Total++ },
		"done":                func(j *Job) { j.Done++ },
		"traversal":           func(j *Job) { j.Files[0].Name = "../test" },
		"missing source":      func(j *Job) { j.Direction = "send" },
		"missing destination": func(j *Job) { j.Folder = "" },
		"bad state":           func(j *Job) { j.State = "unknown" },
		"bad digest":          func(j *Job) { j.Files[0].SHA256 = "bad" },
	} {
		j := checkpoint(dir)
		corrupt(j)
		data, _ := json.Marshal(map[string]*Job{historyID: j})
		writeFixture(t, path, data)
		if err := ValidateHistory(dir); err == nil {
			t.Fatal("accepted", name)
		}
	}
	j := checkpoint(dir)
	for _, direction := range []string{"receive", "send"} {
		j.Direction = direction
		if direction == "send" {
			j.Folder, j.Sources = "", []string{filepath.Join(dir, "missing")}
		}
		data, _ := json.Marshal(map[string]*Job{historyID: j})
		writeFixture(t, path, data)
		if err := ValidateHistory(dir); err != nil {
			t.Fatal(err)
		}
		if got, err := os.ReadFile(path); err != nil || !bytes.Equal(got, data) {
			t.Fatal("preflight modified history", err)
		}
	}
}

func TestHistoryPreservesUnknownFieldsAndLegacyPartial(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "transfers.json")
	j := checkpoint(dir)
	if err := os.Mkdir(j.Folder, 0700); err != nil {
		t.Fatal(err)
	}
	writeFixture(t, filepath.Join(j.Folder, partial), []byte("ab"))
	data, _ := json.Marshal(map[string]*Job{historyID: j})
	data = bytes.Replace(data, []byte(`"Files":[{`), []byte(`"Future":9007199254740993,"Files":[{"NewField":true,`), 1)
	writeFixture(t, path, data)
	m, err := New(t.Context(), dir, nil)
	if err != nil {
		t.Fatal(err)
	}
	req := httptest.NewRequest("PUT", "/files/"+historyID, strings.NewReader("cd"))
	req.Header.Set("If-Match", `"0-2"`)
	p, err := m.receive(identity.Member{}, httptest.NewRecorder(), req)
	if err != nil || p.State != "completed" {
		t.Fatal(p, err)
	}
	saved, err := os.ReadFile(path)
	if err != nil || !bytes.Contains(saved, []byte(`"Future": 9007199254740993`)) ||
		!bytes.Contains(saved, []byte(`"NewField": true`)) || bytes.Contains(saved, []byte("PartialSHA256")) {
		t.Fatal(string(saved), err)
	}
	if err := ValidateHistory(dir); err != nil {
		t.Fatal(err)
	}
}

func TestOlderRosterDoesNotResumeOrCancelNewerJobs(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "transfers.json")
	j := checkpoint(dir)
	j.Version = 9
	data, _ := json.Marshal(map[string]*Job{j.ID: j})
	writeFixture(t, path, data)
	if err := ValidateHistoryVersion(dir, 8); err == nil {
		t.Fatal("accepted older roster")
	}
	if err := ValidateHistoryVersion(dir, 9); err != nil {
		t.Fatal(err)
	}
	m, err := New(t.Context(), dir, nil)
	if err != nil {
		t.Fatal(err)
	}
	if err = m.Bind(identity.Roster{Version: 8}, identity.Member{}); err == nil {
		t.Fatal("bound job to stale roster")
	}
	if got, err := os.ReadFile(path); err != nil || !bytes.Equal(got, data) {
		t.Fatal("stale roster changed transfer history", err)
	}
}

func TestFailedCheckpointRetainsOffsetAndReplays(t *testing.T) {
	dir := t.TempDir()
	j := checkpoint(dir)
	if err := os.Mkdir(j.Folder, 0700); err != nil {
		t.Fatal(err)
	}
	writeFixture(t, filepath.Join(j.Folder, partial), []byte("ab"))
	m, err := New(t.Context(), dir, nil)
	if err != nil {
		t.Fatal(err)
	}
	m.jobs[j.ID] = j
	if err = m.save(j); err != nil {
		t.Fatal(err)
	}
	put := func() (Progress, error) {
		req := httptest.NewRequest("PUT", "/files/"+historyID, strings.NewReader("cd"))
		req.Header.Set("If-Match", `"0-2"`)
		return m.receive(identity.Member{}, httptest.NewRecorder(), req)
	}
	m.path = filepath.Join(dir, "missing", "transfers.json")
	if _, err = put(); err == nil || j.Offset != 2 || j.State != "running" {
		t.Fatal("advanced offset despite failed checkpoint", j, err)
	}
	m, err = New(t.Context(), dir, nil)
	if err != nil {
		t.Fatal(err)
	}
	if p, err := put(); err != nil || p.State != "completed" {
		t.Fatal(p, err)
	}
}

func TestChangedPartialAfterRestart(t *testing.T) {
	dir := t.TempDir()
	j := checkpoint(dir)
	j.Offset, j.Done = 0, 0
	if err := os.Mkdir(j.Folder, 0700); err != nil {
		t.Fatal(err)
	}
	m, err := New(t.Context(), dir, nil)
	if err != nil {
		t.Fatal(err)
	}
	m.jobs[j.ID] = j
	if err := commit(j, []byte("ab")); err != nil {
		t.Fatal(err)
	}
	if err := m.save(j); err != nil {
		t.Fatal(err)
	}
	staging := filepath.Join(j.Folder, partial)
	writeFixture(t, staging, []byte("ax"))
	m, err = New(t.Context(), dir, nil)
	if err != nil {
		t.Fatal(err)
	}
	req := httptest.NewRequest("PUT", "/files/"+historyID, strings.NewReader("cd"))
	req.Header.Set("If-Match", `"0-2"`)
	p, err := m.receive(identity.Member{}, httptest.NewRecorder(), req)
	if err != nil || p.State != "failed" || p.Error != errPartialChanged.Error() || p.Offset != 2 {
		t.Fatal(p, err)
	}
	if got, err := os.ReadFile(staging); err != nil || string(got) != "ax" {
		t.Fatal("changed partial overwritten", string(got), err)
	}
	if err = ValidateHistory(dir); err != nil {
		t.Fatal(err)
	}
}

func TestReplayAfterPublication(t *testing.T) {
	for _, tc := range []struct{ linked, changed bool }{{true, false}, {false, false}, {true, true}, {false, true}} {
		j := checkpoint(t.TempDir())
		if err := os.Mkdir(j.Folder, 0700); err != nil {
			t.Fatal(err)
		}
		dst := filepath.Join(j.Folder, "file")
		content := "abcd"
		if tc.changed {
			content = "user"
		}
		writeFixture(t, dst, []byte(content))
		if tc.linked {
			if err := os.Link(dst, filepath.Join(j.Folder, partial)); err != nil {
				t.Fatal(err)
			}
		}
		err := commit(j, []byte("cd"))
		if tc.changed {
			if !errors.Is(err, errDestinationChanged) {
				t.Fatal(tc, err)
			}
		} else if err != nil || j.State != "completed" || j.Done != j.Total {
			t.Fatal(tc, j, err)
		}
		if got, err := os.ReadFile(dst); err != nil || string(got) != content {
			t.Fatal("published content changed", tc, string(got), err)
		}
	}
}

func TestChangedSourceNotSent(t *testing.T) {
	dir := t.TempDir()
	j := checkpoint(dir)
	src := filepath.Join(dir, "file")
	writeFixture(t, src, []byte("abXY"))
	j.Direction, j.Folder, j.Sources = "send", "", []string{src}
	m, err := New(t.Context(), dir, func(string) *http.Client { return &http.Client{} })
	if err != nil {
		t.Fatal(err)
	}
	verified := -1
	p, err := m.step(*j, true, &verified)
	if err != nil || p.State != "failed" || !strings.Contains(p.Error, "内容已改变") || verified != -1 {
		t.Fatal("same-size replacement was not rejected", p, err)
	}
}
