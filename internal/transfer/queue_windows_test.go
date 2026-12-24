package transfer

import (
	"os"
	"testing"
	"time"
)

// The CLI may read tasks.json independently of the service process.
func TestWindowsQueueProgressDuringStatusRead(t *testing.T) {
	home := t.TempDir()
	task := TaskState{ID: "large", Status: "running", TotalBytes: 4096}
	if err := UpsertTask(home, task); err != nil {
		t.Fatal(err)
	}
	reader, err := os.Open(tasksPath(home))
	if err != nil {
		t.Fatal(err)
	}
	timer := time.AfterFunc(50*time.Millisecond, func() { reader.Close() })
	defer timer.Stop()
	defer reader.Close()
	task.VerifiedBytes = 2048
	if err := UpsertTask(home, task); err != nil {
		t.Fatalf("progress update while reading status: %v", err)
	}
	if got, ok, err := GetTask(home, task.ID); err != nil || !ok || got.VerifiedBytes != 2048 {
		t.Fatalf("progress not persisted: %+v, %v", got, err)
	}
}
