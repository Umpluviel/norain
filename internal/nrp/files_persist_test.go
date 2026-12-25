package nrp

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"testing"

	"norain.local/norain/internal/transfer"
)

func TestSprintFilesLocalIOFailure(t *testing.T) {
	for _, direction := range []string{"send", "get"} {
		t.Run(direction, func(t *testing.T) {
			home := t.TempDir()
			s := &Service{node: &Node{Home: home}}
			task := transfer.TaskState{ID: "local-io", Direction: direction, Status: "running", OperationID: ID(), TotalBytes: 1}
			at := s.registerActiveTransfer(task.ID, func() {})
			defer s.unregisterActiveTransfer(task.ID, at)
			if err := transfer.UpsertTask(home, task); err != nil {
				t.Fatal(err)
			}
			// A closed file fails before sending or when syncing a resumed
			// download. Neither path needs a socket or a full filesystem.
			f, err := os.CreateTemp(home, "local-io")
			if err != nil {
				t.Fatal(err)
			}
			if err = f.Close(); err != nil {
				t.Fatal(err)
			}
			if direction == "send" {
				_, err = s.runSendStream(context.Background(), at, nil, f, &task, task.OperationID, "C2", "file", "relay", "S1", 0, 1)
			} else {
				_, err = s.runGetStream(context.Background(), at, nil, nil, nil, f, &task, "C2", "file", "dest", "relay", "S1", 1, 1, "")
			}
			got, ok, readErr := transfer.GetTask(home, task.ID)
			if err == nil || err.Error() != "IO_FAILED" || readErr != nil || !ok || got.Status != "failed" || got.Error != "IO_FAILED" {
				t.Fatalf("worker=%v queue=%+v read=%v", err, got, readErr)
			}
		})
	}
}

func TestSprintFilesLostQueueWrite(t *testing.T) {
	for _, stage := range []string{"running", "committing"} {
		t.Run(stage, func(t *testing.T) {
			home := t.TempDir()
			s := &Service{node: &Node{Home: home}}
			s.node.Device, s.node.Network = "C1", "test"
			task := transfer.TaskState{ID: "lost-write", OperationID: ID(), Direction: "send",
				Peer: "C2", RemoteRel: "file", Status: stage, VerifiedBytes: 16, TotalBytes: 32}
			check := func(err error) {
				t.Helper()
				if err != nil {
					t.Fatal(err)
				}
			}
			status := func(action string, list bool, want, code string) {
				t.Helper()
				req := Object{"version": float64(1), "network": s.node.Network, "action": action}
				if !list {
					req["task_id"] = task.ID
				}
				rep, err := s.process("C1", "", "client", req)
				check(err)
				var got transfer.TaskState
				if list {
					got = rep["tasks"].([]transfer.TaskState)[0]
				} else {
					got = rep["task"].(transfer.TaskState)
				}
				if got.Status != want || got.Error != code || got.OperationID != task.OperationID || got.VerifiedBytes != task.VerifiedBytes {
					t.Fatalf("%s list=%v want %q/%q, got %+v", action, list, want, code, got)
				}
			}
			at := s.registerActiveTransfer(task.ID, func() {})
			check(transfer.UpsertTask(home, task))
			status("transfer_status", false, stage, "")
			// Obstruct queue I/O without filling a disk or relying on permissions.
			path := filepath.Join(home, "tasks.json")
			check(os.Rename(path, path+".saved"))
			check(os.Mkdir(path, 0700))
			attempt := task
			_, err := s.finishTransferFailure(at, &attempt, errors.New("IO_FAILED"))
			if err == nil || err.Error() != "PERSIST_FAILED" {
				t.Errorf("lost terminal write: %v", err)
			}
			s.unregisterActiveTransfer(task.ID, at)
			close(at.done)
			for _, action := range []string{"transfer_status", "transfer_query", "transfer_pause", "transfer_cancel", "transfer_resume"} {
				_, err := s.process("C1", "", "client", Object{
					"version": float64(1), "network": s.node.Network, "action": action, "task_id": task.ID,
				})
				if err == nil || err.Error() != "PERSIST_FAILED" {
					t.Fatalf("%s with unreadable queue: %v", action, err)
				}
			}
			check(os.Remove(path))
			check(os.Rename(path+".saved", path))
			want, restart := "failed", "paused"
			if stage == "committing" {
				want, restart = "unknown", "unknown"
			} else {
				status("transfer_query", false, want, "PERSIST_FAILED")
			}
			status("transfer_status", false, want, "PERSIST_FAILED")
			status("transfer_status", true, want, "PERSIST_FAILED")
			if raw, ok, err := transfer.GetTask(home, task.ID); err != nil || !ok || raw.Status != stage || raw.Error != "" {
				t.Fatalf("status changed durable checkpoint: %+v, %v", raw, err)
			}
			recovered, err := transfer.RecoverInterruptedTasks(home)
			if err != nil || len(recovered) != 1 || recovered[0].Status != restart || recovered[0].OperationID != task.OperationID {
				t.Fatalf("recovery: %+v, %v", recovered, err)
			}
			if stage == "running" {
				for _, op := range []string{task.OperationID, ID()} {
					task.OperationID = op
					next := s.registerActiveTransfer(task.ID, func() {})
					check(transfer.UpsertTask(home, task))
					status("transfer_status", true, "running", "")
					s.unregisterActiveTransfer(task.ID, next)
					close(next.done)
				}
				task.Status, task.VerifiedBytes = "completed", task.TotalBytes
				check(transfer.UpsertTask(home, task))
				status("transfer_status", false, "completed", "")
			}
		})
	}
}
