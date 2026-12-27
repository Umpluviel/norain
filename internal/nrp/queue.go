package nrp

import (
	"context"
	"time"

	"norain.local/norain/internal/transfer"
)

// Check the receiver before disclosing file names, sizes or hashes. The
// receiver checks again on file_put and binds the stream to the current grant.
func (s *Service) checkWrite(t transfer.TaskState) error {
	c, _, _, err := s.dialPeer(t.Peer, t.PathMode)
	if err != nil {
		return err
	}
	defer c.Close()
	_, err = callOnConn(s.node, Address{Device: t.Peer}, Object{"action": "file_write_check"}, c)
	return err
}

func (s *Service) runQueue(ctx context.Context) {
	tick := time.NewTicker(500 * time.Millisecond)
	defer tick.Stop()
	retry := map[string]time.Time{}
	for {
		select {
		case <-ctx.Done():
			return
		case <-tick.C:
		}
		if s.isolated.Load() {
			continue
		}
		list, err := transfer.ListTasks(s.node.Home)
		if err != nil {
			continue
		}
		busy := false
		for _, t := range list {
			if t.Queued && (t.Status == "running" || t.Status == "committing") {
				busy = true
				break
			}
		}
		if busy {
			continue
		}
		for _, t := range list {
			if ctx.Err() != nil {
				return
			}
			if !t.Queued || t.Status != "pending" || time.Now().Before(retry[t.Peer]) {
				continue
			}
			err = s.checkWrite(t)
			if err == nil {
				_, err = s.resumeTask(t.ID, true)
			}
			if err != nil {
				if err.Error() != "TARGET_EXISTS" && err.Error() != "INTEGRITY_MISMATCH" {
					retry[t.Peer] = time.Now().Add(3 * time.Second)
				}
				_ = transfer.QueueResult(s.node.Home, t, err.Error())
			}
			break
		}
	}
}
