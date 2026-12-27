package nrp

import (
	"context"
	"crypto/tls"
	"errors"
	"io"
	"net"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"time"

	"norain.local/norain/internal/control"
	"norain.local/norain/internal/transfer"
)

// transferIdleTimeout is refreshed on every chunk read/write so multi-GiB transfers
// running longer than 60s complete normally while stalled links still time out.
var transferIdleTimeout = 30 * time.Second

func refreshTransferDeadline(conn net.Conn) {
	if transferIdleTimeout > 0 {
		_ = conn.SetDeadline(time.Now().Add(transferIdleTimeout))
	}
}

// During a prefix check or final fsync and SHA-256 pass, the peer reads
// local storage and sends no chunks. Budget at most five extra minutes,
// without changing the idle timeout while transferring data.
func verificationTimeout(size int64, idle time.Duration) time.Duration {
	if idle <= 0 || size <= 0 {
		return idle
	}
	const perSecond = 64 << 20
	return idle + time.Duration(min(size/perSecond, 300))*time.Second
}

func waitForVerification(conn net.Conn, size int64) {
	if timeout := verificationTimeout(size, transferIdleTimeout); timeout > 0 {
		_ = conn.SetReadDeadline(time.Now().Add(timeout))
	}
}

// A GET peer computes the full file hash (and possibly a prefix hash) before
// announcing the size. Use the bounded verification budget for this frame only.
func waitForDownloadMetadata(conn net.Conn) {
	if transferIdleTimeout > 0 {
		_ = conn.SetReadDeadline(time.Now().Add(transferIdleTimeout + 5*time.Minute))
	}
}

// locateTarget resolves target's live Address across static peers (works without S1!)
// and registered locators (multi-S failover), without hiding relay availability when
// a static peer entry exists.
func (s *Service) locateTarget(target string) (directAddr Address, relayAddr Address, hasDirect bool, hasRelay bool) {
	if peers, err := s.node.ReadStaticPeers(); err == nil {
		for _, a := range peers {
			if a.Device == target {
				if a.Host == "" {
					a.Host = Host
				}
				directAddr = a
				hasDirect = true
				break
			}
		}
	}
	if s.node.IsServer() {
		if !hasDirect {
			for _, a := range s.active() {
				if a.Device == target {
					if a.Host == "" {
						a.Host = Host
					}
					return a, Address{}, true, false
				}
			}
		}
		return directAddr, Address{}, hasDirect, false
	}
	servers := s.servers()
	for _, a := range servers {
		if a.Device == target {
			if !hasDirect {
				if a.Host == "" {
					a.Host = Host
				}
				directAddr = a
				hasDirect = true
			}
			return directAddr, Address{}, hasDirect, false
		}
	}
	for _, srv := range servers {
		found, err := Call(s.node, srv, Object{"action": "lookup", "target": target})
		if err != nil {
			continue
		}
		if !hasRelay {
			relayAddr = srv
			hasRelay = true
		}
		if !hasDirect {
			port, ok := found["port"].(float64)
			if ok && found["target"] == target && port == float64(int(port)) && int(port) > 0 {
				host, _ := found["host"].(string)
				if host == "" {
					host = Host
				}
				directAddr = Address{Device: target, Host: host, Port: int(port)}
				hasDirect = true
			}
		}
		if hasDirect && hasRelay {
			return directAddr, relayAddr, true, true
		}
	}
	return directAddr, relayAddr, hasDirect, hasRelay
}

// dialPeer opens an mTLS TLS 1.3 connection to target via direct or E2E-encrypted relay.
func (s *Service) dialPeer(target, pathMode string) (*tls.Conn, string, string, error) {
	if slices.Contains(s.settings.Blocked, target) || s.isolated.Load() {
		return nil, "", "", errors.New("POLICY_DENIED")
	}
	directAddr, relayAddr, hasDirect, hasRelay := s.locateTarget(target)
	forceRelay := pathMode == "relay" || pathMode == "force" || pathMode == "always"
	if forceRelay {
		if !hasRelay {
			return nil, "", "", errors.New("TARGET_UNAVAILABLE")
		}
		c, err := DialViaRelay(s.node, relayAddr, target)
		if err != nil {
			return nil, "", "", err
		}
		return c, "relay", relayAddr.Device, nil
	}
	if hasDirect {
		c, err := s.node.DialHost(directAddr.Device, directAddr.Host, directAddr.Port)
		if err == nil {
			return c, "direct", "", nil
		}
		if pathMode == "direct" {
			return nil, "", "", errors.New("TARGET_UNAVAILABLE")
		}
	}
	if pathMode != "direct" && hasRelay {
		c, err := DialViaRelay(s.node, relayAddr, target)
		if err != nil {
			return nil, "", "", err
		}
		return c, "relay", relayAddr.Device, nil
	}
	return nil, "", "", errors.New("TARGET_UNAVAILABLE")
}

// bindGrantContext ties an active transfer or tunnel session to grant revocation,
// peer/global isolation, and grant expiry, and re-verifies the grant after hook
// registration so no revocation or isolation event in the check-to-subscribe window is missed.
func (s *Service) bindGrantContext(parent context.Context, grant control.Grant, snap control.IsoSnapshot, peer, action string, conn net.Conn, closeOnCancel bool) (context.Context, func(), error) {
	ctx, cancel := context.WithCancel(parent)
	// A renewal may move the expiry while this stream is alive. At the old
	// deadline, verify the exact grant again rather than cancelling a valid
	// renewed session. Revocation hooks still cancel immediately.
	if !grant.ExpiresAt.IsZero() {
		go func() {
			until := grant.ExpiresAt
			for {
				timer := time.NewTimer(max(time.Until(until), 0))
				select {
				case <-ctx.Done():
					timer.Stop()
					return
				case <-timer.C:
				}
				g, err := s.store.VerifyGrant(grant.ID, s.node.Network, peer, s.node.Device, action, snap, time.Now().UTC())
				if err != nil || g.Generation != grant.Generation {
					cancel()
					return
				}
				until = g.ExpiresAt
			}
		}()
	}
	unsubGrant := s.store.OnGrantRevoked(grant.ID, func(control.RevocationEvent) {
		cancel()
	})
	unsubIso := s.store.OnPeerIsolated(peer, func(control.RevocationEvent) {
		cancel()
	})
	stopConn := func() bool { return false }
	if conn != nil {
		stopConn = context.AfterFunc(ctx, func() {
			if closeOnCancel {
				_ = conn.Close()
			} else {
				// Upload cancellation interrupts incoming chunks. A commit
				// that already won the grant lock still owes its final reply.
				_ = conn.SetReadDeadline(time.Now())
			}
		})
	}
	cleanup := func() {
		stopConn()
		unsubIso()
		unsubGrant()
		cancel()
	}
	if s.isolated.Load() || slices.Contains(s.settings.Blocked, peer) {
		cleanup()
		return nil, func() {}, errors.New("POLICY_DENIED")
	}
	vg, err := s.store.VerifyGrant(grant.ID, s.node.Network, peer, s.node.Device, action, snap, time.Now().UTC())
	if err != nil {
		cleanup()
		return nil, func() {}, err
	}
	if vg.Generation != grant.Generation {
		cleanup()
		return nil, func() {}, errors.New("GRANT_REQUIRED")
	}
	if ctx.Err() != nil {
		cleanup()
		if s.isolated.Load() || slices.Contains(s.settings.Blocked, peer) {
			return nil, func() {}, errors.New("POLICY_DENIED")
		}
		return nil, func() {}, errors.New("GRANT_REQUIRED")
	}
	return ctx, cleanup, nil
}

// handleFilePut receives an authorized file over the live TLS 1.3 stream (direct or E2E relay)
// with per-chunk idle timeout, prefix-verified resumable staging, and atomic no-overwrite commit.
func (s *Service) handleFilePut(conn *tls.Conn, peer string, req Object) {
	opID, _ := req["operation_id"].(string)
	taskID, _ := req["task_id"].(string)
	targetRel, _ := req["target_rel"].(string)
	var received int64
	recordPutReceipt := func(status string, verified int64, sha, errCode string) error {
		if taskID == "" && opID == "" {
			return nil
		}
		return transfer.RecordReceipt(s.node.Home, transfer.TransferReceipt{
			TaskID:        taskID,
			OperationID:   opID,
			Actor:         peer,
			TargetRel:     targetRel,
			Status:        status,
			VerifiedBytes: verified,
			SHA256:        sha,
			Error:         errCode,
		})
	}
	replyErr := func(code string) {
		if err := recordPutReceipt("failed", received, "", code); err != nil {
			code = "PERSIST_FAILED"
		}
		r := Object{"error": code, "device": s.node.Device, "version": 1}
		if len(opID) == 32 {
			r["operation_id"] = opID
		}
		refreshTransferDeadline(conn)
		_ = Send(conn, r)
	}
	if s.isolated.Load() || slices.Contains(s.settings.Blocked, peer) {
		replyErr("POLICY_DENIED")
		return
	}
	grant, snap, err := s.store.CheckGrantWithEpoch(s.node.Network, peer, s.node.Device, "file_write", time.Now().UTC())
	if err != nil {
		replyErr(err.Error())
		return
	}
	grantCtx, cleanupGrant, err := s.bindGrantContext(s.serviceContext(), grant, snap, peer, "file_write", conn, false)
	if err != nil {
		replyErr(err.Error())
		return
	}
	defer cleanupGrant()
	sizeF, okSize := req["size"].(float64)
	wantHash, _ := req["sha256"].(string)
	if !okSize || sizeF < 0 || sizeF != float64(int64(sizeF)) || len(wantHash) != 64 {
		replyErr("INVALID_ARGUMENT")
		return
	}
	totalSize := int64(sizeF)
	filesRoot := filepath.Join(s.node.Home, "files")
	finalPath, err := transfer.SafePath(filesRoot, targetRel)
	if err != nil {
		replyErr(err.Error())
		return
	}
	if !s.acquireTarget(finalPath) {
		replyErr("BUSY")
		return
	}
	defer s.releaseTarget(finalPath)
	if _, err := os.Lstat(finalPath); err == nil {
		replyErr("TARGET_EXISTS")
		return
	}
	if err := os.MkdirAll(filepath.Dir(finalPath), 0700); err != nil {
		replyErr("IO_FAILED")
		return
	}
	stagingDir := filepath.Join(s.node.Home, "staging", "put")
	stageStore := transfer.NewStagingStore(stagingDir)
	normTarget := transfer.NormalizeTarget(targetRel)
	stageHandle, err := stageStore.Acquire(transfer.StagingAcquireOptions{
		TaskID:                taskID,
		Source:                peer,
		NormalizedTarget:      normTarget,
		ExpectedDigest:        wantHash,
		TotalSize:             totalSize,
		AllowUnassignedResume: true,
		RequireDigestAndSize:  true,
	})
	if err != nil {
		replyErr("IO_FAILED")
		return
	}
	defer func() {
		if stageHandle != nil {
			stageHandle.Release()
		}
	}()

	// Inspect any existing owned staging .part file to offer prefix-verified resume.
	var candOffset int64
	var candPrefix string
	if stageHandle.Resumed {
		if info, err := os.Lstat(stageHandle.PartPath); err == nil && info.Mode().IsRegular() && info.Size() > 0 && info.Size() <= totalSize {
			if pHash, pLen, perr := transfer.PrefixDigest(stageHandle.PartPath, info.Size()); perr == nil && pLen == info.Size() {
				candOffset = pLen
				candPrefix = pHash
			}
		}
	}

	ready := Object{
		"state":         "ready",
		"offset":        candOffset,
		"prefix_sha256": candPrefix,
		"device":        s.node.Device,
		"version":       1,
	}
	if len(opID) == 32 {
		ready["operation_id"] = opID
	}
	refreshTransferDeadline(conn)
	if grantCtx.Err() != nil {
		replyErr("GRANT_REQUIRED")
		return
	}
	if err := Send(conn, ready); err != nil {
		_ = recordPutReceipt("failed", 0, "", "CHANNEL_FAILED")
		return
	}

	// Wait for sender's resume negotiation ack.
	waitForVerification(conn, candOffset)
	if grantCtx.Err() != nil {
		replyErr("GRANT_REQUIRED")
		return
	}
	ack, err := Receive(conn)
	if err != nil {
		_ = recordPutReceipt("failed", 0, "", "CHANNEL_FAILED")
		return
	}
	resumeAccepted, _ := ack["resume"].(bool)
	ackOffsetF, _ := ack["offset"].(float64)
	ackOffset := int64(ackOffsetF)

	var startOffset int64
	var f *os.File
	if resumeAccepted && candOffset > 0 && ackOffset == candOffset {
		f, err = stageHandle.OpenPartForWrite(candOffset)
		if err != nil {
			replyErr("IO_FAILED")
			return
		}
		startOffset = candOffset
	} else {
		if stageHandle.Resumed {
			_ = stageStore.RemoveOwned(stageHandle)
			stageHandle, err = stageStore.Acquire(transfer.StagingAcquireOptions{
				TaskID:           taskID,
				Source:           peer,
				NormalizedTarget: normTarget,
				ExpectedDigest:   wantHash,
				TotalSize:        totalSize,
				ForceNew:         true,
			})
			if err != nil {
				replyErr("IO_FAILED")
				return
			}
		}
		f, err = stageHandle.OpenPartForWrite(0)
		if err != nil {
			replyErr("IO_FAILED")
			return
		}
		startOffset = 0
	}

	received = startOffset
	progress := func() {
		s.transferMu.Lock()
		defer s.transferMu.Unlock()
		if s.incoming == nil {
			s.incoming = map[string]transfer.TaskState{}
		}
		s.incoming[finalPath] = transfer.TaskState{ID: taskID, Peer: peer, RemoteRel: targetRel, Direction: "receive", Status: "running", TotalBytes: totalSize, VerifiedBytes: received}
	}
	progress()
	defer func() { s.transferMu.Lock(); delete(s.incoming, finalPath); s.transferMu.Unlock() }()
	chunks := 0
	for received < totalSize {
		if s.isolated.Load() {
			_ = transfer.SyncAndClose(f)
			replyErr("POLICY_DENIED")
			return
		}
		if grantCtx.Err() != nil {
			_ = transfer.SyncAndClose(f)
			replyErr("GRANT_REQUIRED")
			return
		}
		if chunks > 0 && chunks%16 == 0 {
			vg, err := s.store.VerifyGrant(grant.ID, s.node.Network, peer, s.node.Device, "file_write", snap, time.Now().UTC())
			if err != nil || vg.Generation != grant.Generation {
				_ = transfer.SyncAndClose(f)
				if err != nil {
					replyErr(err.Error())
				} else {
					replyErr("GRANT_REQUIRED")
				}
				return
			}
		}
		refreshTransferDeadline(conn)
		// If a cancellation preceded the deadline refresh, do not block
		// waiting for a chunk after its read interrupt has been cleared.
		if grantCtx.Err() != nil {
			_ = transfer.SyncAndClose(f)
			replyErr("GRANT_REQUIRED")
			return
		}
		chunk, err := Read(conn, transfer.MaxChunkSize)
		if err != nil {
			// Preserve verified partial file on transient network drop for resumable retry.
			_ = transfer.SyncAndClose(f)
			_ = stageStore.UpdateMeta(stageHandle, wantHash, totalSize)
			if s.isolated.Load() {
				replyErr("POLICY_DENIED")
			} else if grantCtx.Err() != nil {
				replyErr("GRANT_REQUIRED")
			} else {
				replyErr("CHANNEL_FAILED")
			}
			return
		}
		if received+int64(len(chunk)) > totalSize {
			_ = f.Close()
			_ = stageStore.RemoveOwned(stageHandle)
			replyErr("INVALID_LENGTH")
			return
		}
		if _, err := f.Write(chunk); err != nil {
			code := "IO_FAILED"
			if transfer.IsDiskFull(err) {
				code = "DISK_FULL"
				received = transfer.MakeReceiptSpace(s.node.Home, f, startOffset, received)
			}
			_ = transfer.SyncAndClose(f)
			replyErr(code)
			return
		}
		received += int64(len(chunk))
		progress()
		chunks++
	}
	if received != totalSize {
		_ = transfer.SyncAndClose(f)
		replyErr("INVALID_LENGTH")
		return
	}
	if err := transfer.SyncAndClose(f); err != nil {
		replyErr("IO_FAILED")
		return
	}
	// Re-verify authorization before hashing and serialize final commit with revocation/isolation.
	if s.isolated.Load() || slices.Contains(s.settings.Blocked, peer) {
		replyErr("POLICY_DENIED")
		return
	}
	if grantCtx.Err() != nil {
		replyErr("GRANT_REQUIRED")
		return
	}
	if vg, err := s.store.VerifyGrant(grant.ID, s.node.Network, peer, s.node.Device, "file_write", snap, time.Now().UTC()); err != nil || vg.Generation != grant.Generation {
		if err != nil {
			replyErr(err.Error())
		} else {
			replyErr("GRANT_REQUIRED")
		}
		return
	}
	gotHash, gotLen, err := transfer.VerifyPartDigest(stageHandle.PartPath, totalSize, wantHash)
	if err != nil {
		_ = stageStore.RemoveOwned(stageHandle)
		replyErr(transferFileError(err).Error())
		return
	}
	err = transfer.CommitWithFallback(stageHandle.PartPath, finalPath, func(part, dst string) error {
		return s.store.AuthorizeCommit(
			grant.ID,
			s.node.Network,
			peer,
			s.node.Device,
			"file_write",
			grant.Generation,
			snap,
			time.Now().UTC(),
			func() error {
				if s.isolated.Load() || slices.Contains(s.settings.Blocked, peer) {
					return errors.New("POLICY_DENIED")
				}
				if grantCtx.Err() != nil {
					return errors.New("GRANT_REQUIRED")
				}
				return transfer.CommitNoReplace(part, dst)
			},
		)
	})
	if err != nil {
		if errors.Is(err, transfer.ErrTargetExists) {
			_ = stageStore.RemoveOwned(stageHandle)
			replyErr("TARGET_EXISTS")
			return
		}
		if err.Error() == "GRANT_REQUIRED" || err.Error() == "POLICY_DENIED" {
			replyErr(err.Error())
			return
		}
		_ = stageStore.RemoveOwned(stageHandle)
		replyErr(transferFileError(err).Error())
		return
	}
	_ = stageStore.RemoveOwned(stageHandle)
	done := Object{
		"state":          "completed",
		"verified_bytes": gotLen,
		"resumed_from":   startOffset,
		"sha256":         gotHash,
		"device":         s.node.Device,
		"version":        1,
	}
	if err := recordPutReceipt("completed", gotLen, gotHash, ""); err != nil {
		// The file is already committed. Never log a failed transfer or ask
		// the sender to retry just because its receipt could not be saved.
		done = Object{"error": "RESULT_UNKNOWN", "receipt_error": "PERSIST_FAILED", "device": s.node.Device, "version": 1}
	}
	if len(opID) == 32 {
		done["operation_id"] = opID
	}
	refreshTransferDeadline(conn)
	if Send(conn, done) == nil {
		finishFrames(conn)
	}
}

// handleFileGet streams an authorized file to peer over live TLS 1.3 (direct or E2E relay)
// with prefix-verified resume and per-chunk idle timeout.
func (s *Service) handleFileGet(conn *tls.Conn, peer string, req Object) {
	opID, _ := req["operation_id"].(string)
	replyErr := func(code string) {
		r := Object{"error": code, "device": s.node.Device, "version": 1}
		if len(opID) == 32 {
			r["operation_id"] = opID
		}
		refreshTransferDeadline(conn)
		_ = Send(conn, r)
	}
	if s.isolated.Load() || slices.Contains(s.settings.Blocked, peer) {
		replyErr("POLICY_DENIED")
		return
	}
	grant, snap, err := s.store.CheckGrantWithEpoch(s.node.Network, peer, s.node.Device, "file_read", time.Now().UTC())
	if err != nil {
		replyErr(err.Error())
		return
	}
	grantCtx, cleanupGrant, err := s.bindGrantContext(s.serviceContext(), grant, snap, peer, "file_read", conn, true)
	if err != nil {
		replyErr(err.Error())
		return
	}
	defer cleanupGrant()
	srcRel, _ := req["source_rel"].(string)
	filesRoot := filepath.Join(s.node.Home, "files")
	srcPath, err := transfer.SafePath(filesRoot, srcRel)
	if err != nil {
		replyErr(err.Error())
		return
	}
	hash, size, err := transfer.FileDigest(srcPath)
	if err != nil {
		replyErr("TARGET_UNAVAILABLE")
		return
	}

	// Verify caller's requested resume offset & prefix digest against current source file.
	var startOffset int64
	reqOffsetF, _ := req["offset"].(float64)
	reqOffset := int64(reqOffsetF)
	reqPrefix, _ := req["prefix_sha256"].(string)
	// The prefix can survive a change to the rest of the file. If the
	// requester has a previous version, agree on a restart before sending
	// any chunks. Older requesters supply only the prefix.
	sameVersion := true
	if expected, ok := req["resume_sha256"]; ok && expected != hash {
		sameVersion = false
	}
	if expected, ok := req["resume_size"]; ok && expected != float64(size) {
		sameVersion = false
	}
	if sameVersion && reqOffset > 0 && reqOffset <= size && len(reqPrefix) == 64 {
		if srcPrefix, srcLen, perr := transfer.PrefixDigest(srcPath, reqOffset); perr == nil && srcLen == reqOffset && srcPrefix == reqPrefix {
			startOffset = reqOffset
		}
	}

	f, err := os.Open(srcPath)
	if err != nil {
		replyErr("TARGET_UNAVAILABLE")
		return
	}
	defer f.Close()
	if startOffset > 0 {
		if _, err := f.Seek(startOffset, io.SeekStart); err != nil {
			replyErr("IO_FAILED")
			return
		}
	}
	if s.isolated.Load() || slices.Contains(s.settings.Blocked, peer) {
		replyErr("POLICY_DENIED")
		return
	}
	if grantCtx.Err() != nil {
		replyErr("GRANT_REQUIRED")
		return
	}
	if vg, err := s.store.VerifyGrant(grant.ID, s.node.Network, peer, s.node.Device, "file_read", snap, time.Now().UTC()); err != nil || vg.Generation != grant.Generation {
		if err != nil {
			replyErr(err.Error())
		} else {
			replyErr("GRANT_REQUIRED")
		}
		return
	}
	meta := Object{
		"state":   "sending",
		"size":    size,
		"offset":  startOffset,
		"sha256":  hash,
		"device":  s.node.Device,
		"version": 1,
	}
	if len(opID) == 32 {
		meta["operation_id"] = opID
	}
	refreshTransferDeadline(conn)
	if err := Send(conn, meta); err != nil {
		return
	}
	buf := make([]byte, transfer.MaxChunkSize)
	chunks := 0
	for {
		if s.isolated.Load() || grantCtx.Err() != nil {
			return
		}
		if chunks > 0 && chunks%16 == 0 {
			if vg, err := s.store.VerifyGrant(grant.ID, s.node.Network, peer, s.node.Device, "file_read", snap, time.Now().UTC()); err != nil || vg.Generation != grant.Generation {
				return
			}
		}
		n, rerr := f.Read(buf)
		if n > 0 {
			if s.isolated.Load() || grantCtx.Err() != nil {
				return
			}
			refreshTransferDeadline(conn)
			if werr := Write(conn, buf[:n], transfer.MaxChunkSize); werr != nil {
				return
			}
			chunks++
		}
		if rerr == io.EOF {
			break
		}
		if rerr != nil {
			return
		}
	}
	finishFrames(conn)
}

func resolveTaskEndpoints(task transfer.TaskState) (peer, remoteRel, localPath string) {
	peer = task.Peer
	remoteRel = task.RemoteRel
	localPath = task.LocalPath
	if task.Direction == "send" {
		if peer == "" || remoteRel == "" {
			if p, r, ok := strings.Cut(task.TargetRel, ":"); ok {
				if peer == "" {
					peer = p
				}
				if remoteRel == "" {
					remoteRel = r
				}
			}
		}
		if localPath == "" {
			localPath = task.Source
		}
	} else if task.Direction == "get" {
		if peer == "" || remoteRel == "" {
			if p, r, ok := strings.Cut(task.Source, ":"); ok {
				if peer == "" {
					peer = p
				}
				if remoteRel == "" {
					remoteRel = r
				}
			}
		}
		if localPath == "" {
			localPath = task.TargetRel
		}
	}
	return peer, remoteRel, localPath
}

// Never put local filesystem paths into a peer's receipt or a task error.
func transferFileError(err error) error {
	var pathErr *os.PathError
	var linkErr *os.LinkError
	if errors.As(err, &pathErr) || errors.As(err, &linkErr) {
		return errors.New("IO_FAILED")
	}
	return err
}

// Queue I/O errors may include local paths. Keep transition errors distinct.
func transferQueueError(err error) error {
	if err == nil {
		return nil
	}
	switch err.Error() {
	case "INVALID_STATE", "RESULT_UNKNOWN", "INVALID_ARGUMENT", "TARGET_UNAVAILABLE":
		return err
	}
	return errors.New("PERSIST_FAILED")
}

func (s *Service) saveTransferTask(task transfer.TaskState) error {
	return transferQueueError(transfer.UpsertTask(s.node.Home, task))
}

// Workers register before writing running and unregister after their final
// write attempt. Hold that membership stable while reading the queue, so an
// old snapshot cannot be paired with a later worker's exit. Leave checkpoints
// intact for restart and never infer failure after a possible commit.
func (s *Service) onlineTasks() ([]transfer.TaskState, error) {
	s.transferMu.Lock()
	defer s.transferMu.Unlock()
	list, err := transfer.ListTasks(s.node.Home)
	if err != nil {
		return nil, errors.New("PERSIST_FAILED")
	}
	for i := range list {
		task := &list[i]
		if s.activeTransfers[task.ID] != nil {
			continue
		}
		switch task.Status {
		case "running":
			task.Status, task.Error = "failed", "PERSIST_FAILED"
		case "committing":
			task.Status, task.Error = "unknown", "PERSIST_FAILED"
		}
	}
	return list, nil
}

// Persist before the first action that can make a finished file visible.
// Keep the in-memory state unchanged when persistence fails before that action.
func (s *Service) markCommitting(task *transfer.TaskState) error {
	next := *task
	next.Status = "committing"
	if err := s.saveTransferTask(next); err != nil {
		return err
	}
	*task = next
	return nil
}

func (s *Service) sendUploadDecision(conn *tls.Conn, task *transfer.TaskState, resumed bool) error {
	// Empty files and fully resumed files can commit on this frame alone.
	if task.VerifiedBytes == task.TotalBytes {
		if err := s.markCommitting(task); err != nil {
			return err
		}
	}
	refreshTransferDeadline(conn)
	if err := Send(conn, Object{
		"action":       "file_put_resume",
		"operation_id": task.OperationID,
		"resume":       resumed,
		"offset":       task.VerifiedBytes,
	}); err != nil {
		if task.Status == "committing" {
			return errors.New("RESULT_UNKNOWN")
		}
		return errors.New("CHANNEL_FAILED")
	}
	return nil
}

func (s *Service) finishTransferFailure(at *activeTransfer, taskState *transfer.TaskState, err error) (Object, error) {
	err = transferFileError(err)
	if taskState.Status == "committing" {
		// A concurrent cancel cannot establish the result once the last frame
		// may have reached the receiver. Only a definitive error means failure.
		taskState.Status, taskState.Error = "failed", err.Error()
		if taskState.Error == "RESULT_UNKNOWN" {
			taskState.Status = "unknown"
		}
		if uerr := s.saveTransferTask(*taskState); uerr != nil {
			return nil, uerr
		}
		return nil, err
	}
	reason, _ := at.reason.Load().(string)
	if reason == "cancelled" {
		taskState.Status = "cancelled"
		taskState.Error = "CANCELLED"
		if uerr := s.saveTransferTask(*taskState); uerr != nil {
			return nil, uerr
		}
		return nil, errors.New("CANCELLED")
	}
	if taskState.Queued && reason == "" && (s.serviceContext().Err() != nil || err != nil && err.Error() == "CHANNEL_FAILED") {
		taskState.Status = "pending"
		taskState.Error = "CHANNEL_FAILED"
		if e := s.saveTransferTask(*taskState); e != nil {
			return nil, e
		}
		return nil, err
	}
	if reason == "paused" || s.serviceContext().Err() != nil {
		taskState.Status = "paused"
		taskState.Error = ""
		if uerr := s.saveTransferTask(*taskState); uerr != nil {
			return nil, uerr
		}
		return nil, errors.New("PAUSED")
	}
	taskState.Status = "failed"
	if err != nil {
		taskState.Error = err.Error()
	}
	if uerr := s.saveTransferTask(*taskState); uerr != nil {
		return nil, uerr
	}
	return nil, err
}

func (s *Service) runSendStream(txCtx context.Context, at *activeTransfer, conn *tls.Conn, f *os.File, taskState *transfer.TaskState, opID, target, targetRel, usedPath, relayDev string, startOffset, size int64) (Object, error) {
	buf := make([]byte, transfer.MaxChunkSize)
	pace := transferPacer{mbps: taskState.LimitMbps}
	sent := startOffset
	chunks := 0
	// Once the last byte is sent (also for empty or fully resumed files),
	// cancellation can no longer prove the receiver did not commit.
	for sent < size {
		if txCtx.Err() != nil {
			taskState.VerifiedBytes = sent
			return s.finishTransferFailure(at, taskState, errors.New("CANCELLED"))
		}
		n, rerr := f.Read(buf)
		if n > 0 {
			if int64(n) > size-sent {
				return s.finishTransferFailure(at, taskState, errors.New("INTEGRITY_MISMATCH"))
			}
			if !pace.wait(txCtx, n) {
				taskState.VerifiedBytes = sent
				return s.finishTransferFailure(at, taskState, errors.New("CANCELLED"))
			}
			if int64(n) == size-sent {
				taskState.VerifiedBytes = sent
				if err := s.markCommitting(taskState); err != nil {
					return s.finishTransferFailure(at, taskState, err)
				}
			}
			refreshTransferDeadline(conn)
			if werr := Write(conn, buf[:n], transfer.MaxChunkSize); werr != nil {
				taskState.VerifiedBytes = sent
				if taskState.Status == "committing" {
					return s.finishTransferFailure(at, taskState, errors.New("RESULT_UNKNOWN"))
				}
				return s.finishTransferFailure(at, taskState, errors.New("CHANNEL_FAILED"))
			}
			sent += int64(n)
			chunks++
			if sent < size && chunks%16 == 0 {
				taskState.VerifiedBytes = sent
				if uerr := s.saveTransferTask(*taskState); uerr != nil {
					return s.finishTransferFailure(at, taskState, uerr)
				}
			}
		}
		if sent >= size {
			break
		}
		if rerr != nil {
			taskState.VerifiedBytes = sent
			if rerr == io.EOF {
				rerr = errors.New("INTEGRITY_MISMATCH")
			} else {
				rerr = errors.New("IO_FAILED")
			}
			return s.finishTransferFailure(at, taskState, rerr)
		}
	}
	waitForVerification(conn, size)
	done, err := Receive(conn)
	code, _ := done["error"].(string)
	matches := done["operation_id"] == opID && done["device"] == target && done["version"] == float64(1)
	verified := done["state"] == "completed" && done["verified_bytes"] == float64(size) && done["sha256"] == taskState.ExpectedHash
	if err != nil || !matches || code == "RESULT_UNKNOWN" || (code == "" && !verified) {
		taskState.Status = "unknown"
		taskState.Error = "RESULT_UNKNOWN"
		if matches && done["receipt_error"] == "PERSIST_FAILED" {
			taskState.Error = "PERSIST_FAILED"
		}
		taskState.OperationID = opID
		taskState.VerifiedBytes = sent
		if uerr := s.saveTransferTask(*taskState); uerr != nil {
			return nil, uerr
		}
		return nil, errors.New("RESULT_UNKNOWN")
	}
	finishFrames(conn)
	if code != "" {
		taskState.VerifiedBytes = sent
		return s.finishTransferFailure(at, taskState, errors.New(code))
	}
	taskState.Status = "completed"
	taskState.VerifiedBytes = size
	taskState.Error = ""
	if uerr := s.saveTransferTask(*taskState); uerr != nil {
		return nil, uerr
	}
	return Object{
		"task_id":        taskState.ID,
		"status":         "completed",
		"target":         target,
		"target_rel":     targetRel,
		"path":           usedPath,
		"relay":          relayDev,
		"tls":            "TLS1.3",
		"resumed_from":   startOffset,
		"verified_bytes": done["verified_bytes"],
		"sha256":         done["sha256"],
	}, nil
}

func (s *Service) runGetStream(txCtx context.Context, at *activeTransfer, conn *tls.Conn, stageStore *transfer.StagingStore, stageHandle *transfer.StagingHandle, f *os.File, taskState *transfer.TaskState, target, srcRel, dstPath, usedPath, relayDev string, startOffset, totalSize int64, wantHash string) (Object, error) {
	pace := transferPacer{mbps: taskState.LimitMbps}
	received := startOffset
	chunks := 0
	for received < totalSize {
		if txCtx.Err() != nil {
			_ = transfer.SyncAndClose(f)
			reason, _ := at.reason.Load().(string)
			if reason == "cancelled" {
				_ = stageStore.RemoveOwned(stageHandle)
			} else {
				_ = stageStore.UpdateMeta(stageHandle, wantHash, totalSize)
			}
			taskState.VerifiedBytes = received
			return s.finishTransferFailure(at, taskState, errors.New("CANCELLED"))
		}
		refreshTransferDeadline(conn)
		chunk, err := Read(conn, transfer.MaxChunkSize)
		if err != nil {
			// Preserve verified partial file on transient network drop for resumable retry.
			_ = transfer.SyncAndClose(f)
			_ = stageStore.UpdateMeta(stageHandle, wantHash, totalSize)
			taskState.VerifiedBytes = received
			return s.finishTransferFailure(at, taskState, errors.New("CHANNEL_FAILED"))
		}
		if !pace.wait(txCtx, len(chunk)) {
			continue
		}
		if received+int64(len(chunk)) > totalSize {
			_ = f.Close()
			_ = stageStore.RemoveOwned(stageHandle)
			taskState.VerifiedBytes = received
			return s.finishTransferFailure(at, taskState, errors.New("INVALID_LENGTH"))
		}
		if _, err := f.Write(chunk); err != nil {
			_ = transfer.SyncAndClose(f)
			taskState.VerifiedBytes = received
			return s.finishTransferFailure(at, taskState, errors.New("IO_FAILED"))
		}
		received += int64(len(chunk))
		chunks++
		if chunks%16 == 0 {
			taskState.VerifiedBytes = received
			if uerr := s.saveTransferTask(*taskState); uerr != nil {
				_ = transfer.SyncAndClose(f)
				_ = stageStore.UpdateMeta(stageHandle, wantHash, totalSize)
				return s.finishTransferFailure(at, taskState, uerr)
			}
		}
	}
	if received != totalSize {
		_ = transfer.SyncAndClose(f)
		taskState.VerifiedBytes = received
		return s.finishTransferFailure(at, taskState, errors.New("INVALID_LENGTH"))
	}
	finishFrames(conn)
	if err := transfer.SyncAndClose(f); err != nil {
		taskState.VerifiedBytes = received
		return s.finishTransferFailure(at, taskState, errors.New("IO_FAILED"))
	}
	if txCtx.Err() != nil {
		reason, _ := at.reason.Load().(string)
		if reason == "cancelled" {
			_ = stageStore.RemoveOwned(stageHandle)
		} else {
			_ = stageStore.UpdateMeta(stageHandle, wantHash, totalSize)
		}
		taskState.VerifiedBytes = received
		return s.finishTransferFailure(at, taskState, errors.New("CANCELLED"))
	}
	gotHash, gotLen, err := transfer.VerifyPartDigest(stageHandle.PartPath, totalSize, wantHash)
	if err != nil {
		_ = stageStore.RemoveOwned(stageHandle)
		return s.finishTransferFailure(at, taskState, err)
	}
	if txCtx.Err() != nil {
		if reason, _ := at.reason.Load().(string); reason == "cancelled" {
			_ = stageStore.RemoveOwned(stageHandle)
		}
		return s.finishTransferFailure(at, taskState, errors.New("CANCELLED"))
	}
	absDest, err := filepath.Abs(dstPath)
	if err != nil {
		return s.finishTransferFailure(at, taskState, err)
	}
	taskState.LocalPath = absDest
	taskState.VerifiedBytes = gotLen
	if err := s.markCommitting(taskState); err != nil {
		return s.finishTransferFailure(at, taskState, err)
	}
	if err := transfer.CommitNoReplaceCrossDevice(stageHandle.PartPath, dstPath); err != nil {
		_ = stageStore.RemoveOwned(stageHandle)
		return s.finishTransferFailure(at, taskState, err)
	}
	_ = stageStore.RemoveOwned(stageHandle)
	taskState.Status = "completed"
	taskState.VerifiedBytes = gotLen
	taskState.Error = ""
	if uerr := s.saveTransferTask(*taskState); uerr != nil {
		return nil, uerr
	}
	return Object{
		"task_id":        taskState.ID,
		"status":         "completed",
		"source":         target,
		"source_rel":     srcRel,
		"dest":           dstPath,
		"path":           usedPath,
		"relay":          relayDev,
		"tls":            "TLS1.3",
		"resumed_from":   startOffset,
		"verified_bytes": gotLen,
		"sha256":         gotHash,
	}, nil
}

// handleTransferReceipt returns the receiver's persisted TransferReceipt for task_id and/or operation_id.
func (s *Service) handleTransferReceipt(peer string, r Object) (Object, error) {
	if peer != s.node.Device && (s.isolated.Load() || slices.Contains(s.settings.Blocked, peer)) {
		return nil, errors.New("POLICY_DENIED")
	}
	taskID, _ := r["task_id"].(string)
	opID, _ := r["tx_operation_id"].(string)
	if opID == "" {
		opID, _ = r["target_operation_id"].(string)
	}
	if opID == "" {
		opID, _ = r["op_id"].(string)
	}
	if opID == "" && taskID == "" {
		opID, _ = r["operation_id"].(string)
	}
	if taskID == "" && opID == "" {
		return nil, errors.New("INVALID_ARGUMENT")
	}
	rec, ok, err := transfer.GetReceipt(s.node.Home, taskID, opID)
	if err != nil {
		return nil, errors.New("PERSIST_FAILED")
	}
	if !ok {
		return Object{"status": "not_found", "found": false}, nil
	}
	if peer != s.node.Device && rec.Actor != peer {
		return nil, errors.New("POLICY_DENIED")
	}
	return Object{
		"status":  rec.Status,
		"found":   true,
		"receipt": rec,
	}, nil
}

// Old records contain only the last path. Keep that restriction if present:
// the original choice of auto versus a pinned path cannot be reconstructed.
func transferPathMode(mode, legacyPath string) string {
	if mode == "" {
		mode = legacyPath
	}
	switch mode {
	case "", "auto":
		return "auto"
	case "direct":
		return "direct"
	case "relay", "force", "always":
		return "relay"
	default:
		return ""
	}
}

func (s *Service) queryReceiverReceipt(task transfer.TaskState) (Object, bool, error) {
	peer, _, _ := resolveTaskEndpoints(task)
	mode := transferPathMode(task.PathMode, task.Path)
	if peer == "" || mode == "" {
		return nil, false, errors.New("INVALID_ARGUMENT")
	}
	if s.isolated.Load() || slices.Contains(s.settings.Blocked, peer) {
		return nil, false, errors.New("POLICY_DENIED")
	}
	reqObj := Object{
		"action":          "transfer_receipt",
		"task_id":         task.ID,
		"tx_operation_id": task.OperationID,
	}
	directAddr, relayAddr, hasDirect, hasRelay := s.locateTarget(peer)
	var rep Object
	var err error
	if hasDirect && mode != "relay" {
		rep, err = s.callNodeWithTimeout(directAddr, reqObj, 5*time.Second)
		if err == nil {
			return rep, true, nil
		}
		if err.Error() != "TARGET_UNAVAILABLE" && err.Error() != "CHANNEL_FAILED" {
			return nil, true, err
		}
	}
	if hasRelay && mode != "direct" {
		rep, err = CallViaRelay(s.node, relayAddr, peer, reqObj)
		if err == nil {
			return rep, true, nil
		}
		if err.Error() != "TARGET_UNAVAILABLE" && err.Error() != "CHANNEL_FAILED" {
			return nil, true, err
		}
	}
	if err == nil {
		err = errors.New("TARGET_UNAVAILABLE")
	}
	return nil, false, err
}

func (s *Service) reconcileUnknownTask(task transfer.TaskState) (transfer.TaskState, Object, bool, error) {
	// Callers hold the task's active slot. A leftover committing record means
	// the previous worker exited before its final queue write succeeded.
	if task.Status == "committing" {
		task.Status, task.Error = "unknown", "RESULT_UNKNOWN"
		if err := s.saveTransferTask(task); err != nil {
			return task, nil, true, err
		}
	}
	if task.Direction == "get" {
		checked := transfer.CheckDownloadCommit(task)
		if checked.Status != task.Status {
			if err := s.saveTransferTask(checked); err != nil {
				return task, nil, true, err
			}
		}
		return checked, Object{"status": checked.Status}, true, nil
	}
	rep, reachable, err := s.queryReceiverReceipt(task)
	if !reachable || err != nil {
		return task, rep, reachable, err
	}
	status, _ := rep["status"].(string)
	if status != "completed" && status != "failed" {
		return task, rep, true, nil
	}
	rec, _ := rep["receipt"].(map[string]any)
	_, remoteRel, _ := resolveTaskEndpoints(task)
	if rec["status"] != status || rec["actor"] != s.node.Device || rec["target_rel"] != remoteRel ||
		(task.OperationID != "" && rec["operation_id"] != task.OperationID) ||
		(task.OperationID == "" && rec["task_id"] != task.ID) {
		return task, rep, true, errors.New("INCOMPATIBLE")
	}
	if status == "completed" {
		if rec["verified_bytes"] != float64(task.TotalBytes) || rec["sha256"] != task.ExpectedHash {
			return task, rep, true, errors.New("INTEGRITY_MISMATCH")
		}
		task.VerifiedBytes = task.TotalBytes
		task.Error = ""
	} else {
		task.Error, _ = rec["error"].(string)
		if task.Error == "" {
			task.Error = "FAILED"
		}
	}
	task.Status = status
	if err := s.saveTransferTask(task); err != nil {
		return task, rep, true, err
	}
	return task, rep, true, nil
}

// queryTransferTask reconciles an upload receipt or the local download result.
func (s *Service) queryTransferTask(taskID string) (Object, error) {
	if taskID == "" {
		return nil, errors.New("INVALID_ARGUMENT")
	}
	list, err := s.onlineTasks()
	if err != nil {
		return nil, err
	}
	idx := slices.IndexFunc(list, func(t transfer.TaskState) bool { return t.ID == taskID })
	if idx < 0 {
		return nil, errors.New("TARGET_UNAVAILABLE")
	}
	task := list[idx]
	if task.Status != "unknown" && task.Status != "committing" {
		return Object{"task": task, "reconciled": false}, nil
	}
	// Do not mistake a live commit for a failed queue write or let a slow
	// receipt lookup overwrite a newer attempt started by transfer_resume.
	at, acquired := s.tryRegisterActiveTransfer(taskID, func() {})
	if !acquired {
		return Object{"task": task, "reconciled": false}, nil
	}
	defer func() {
		s.unregisterActiveTransfer(taskID, at)
		close(at.done)
	}()
	task, ok, err := transfer.GetTask(s.node.Home, taskID)
	if err != nil {
		return nil, errors.New("PERSIST_FAILED")
	}
	if !ok {
		return nil, errors.New("TARGET_UNAVAILABLE")
	}
	// A retry may have started and exited between our snapshot and acquiring
	// the slot. This query now owns the slot and cannot be a live sender.
	if task.Status == "running" {
		task.Status, task.Error = "failed", "PERSIST_FAILED"
	}
	if task.Status != "unknown" && task.Status != "committing" {
		return Object{"task": task, "reconciled": false}, nil
	}
	updated, rep, reachable, qErr := s.reconcileUnknownTask(task)
	if !reachable {
		return Object{
			"task":               updated,
			"reconciled":         false,
			"receiver_reachable": false,
		}, nil
	}
	if qErr != nil {
		return nil, qErr
	}
	recStatus, _ := rep["status"].(string)
	out := Object{
		"task":               updated,
		"reconciled":         updated.Status != "unknown",
		"receiver_reachable": true,
		"receiver_status":    recStatus,
	}
	if rec, ok := rep["receipt"]; ok {
		out["receipt"] = rec
	}
	return out, nil
}

// downloadRequest offers a checkpoint only for its original file version.
func downloadRequest(network, op, source string, h *transfer.StagingHandle) (Object, int64) {
	req := Object{
		"network": network, "version": 1, "operation_id": op, "action": "file_get",
		"source_rel": source, "offset": int64(0), "prefix_sha256": "",
	}
	if !h.Resumed {
		return req, 0
	}
	info, err := os.Lstat(h.PartPath)
	if err != nil || !info.Mode().IsRegular() || info.Size() <= 0 {
		return req, 0
	}
	hash, n, err := transfer.PrefixDigest(h.PartPath, info.Size())
	if err != nil || n != info.Size() {
		return req, 0
	}
	req["offset"], req["prefix_sha256"] = n, hash
	if h.Meta.ExpectedDigest != "" {
		req["resume_sha256"] = strings.ToLower(h.Meta.ExpectedDigest)
	}
	if h.Meta.TotalSize >= 0 {
		req["resume_size"] = h.Meta.TotalSize
	}
	return req, n
}

// An unsuccessful negotiation has no bytes to resume. Only discard the
// empty placeholder created by this attempt, never an older checkpoint.
func releaseDownloadStage(store *transfer.StagingStore, h *transfer.StagingHandle) {
	if !h.Resumed && h.Meta.TotalSize < 0 && h.Meta.ExpectedDigest == "" {
		if info, err := os.Lstat(h.PartPath); err == nil && info.Mode().IsRegular() && info.Size() == 0 {
			_ = store.RemoveOwned(h)
			return
		}
	}
	h.Release()
}

// Keep the lock and staging key identical for short and long directory
// names. Resolve only the parent: the destination must not yet exist.
func downloadTargetKey(path string) string {
	abs, err := filepath.Abs(path)
	if err != nil {
		return path
	}
	if dir, err := filepath.EvalSymlinks(filepath.Dir(abs)); err == nil {
		return filepath.Join(dir, filepath.Base(abs))
	}
	return abs
}

// resumeTransferTask re-validates preconditions, handshakes with the peer, and spawns
// a background transfer worker tracked by s.transferWG only after peer confirmation.
func (s *Service) resumeTransferTask(taskID string) (Object, error) {
	return s.resumeTask(taskID, false)
}
func (s *Service) resumeTask(taskID string, automatic bool) (Object, error) {
	if taskID == "" {
		return nil, errors.New("INVALID_ARGUMENT")
	}
	task, ok, err := transfer.GetTask(s.node.Home, taskID)
	if err != nil {
		return nil, transferQueueError(err)
	}
	if !ok {
		return nil, errors.New("TARGET_UNAVAILABLE")
	}
	if task.Status == "completed" || task.Status == "cancelled" {
		return nil, errors.New("INVALID_STATE")
	}

	txCtx, cancel := context.WithCancel(s.serviceContext())
	at, ok := s.tryRegisterActiveTransfer(taskID, cancel)
	if !ok {
		cancel()
		return nil, errors.New("BUSY")
	}
	handedOff := false
	var lockKey string
	var stageStore *transfer.StagingStore
	var stageHandle *transfer.StagingHandle
	var conn *tls.Conn
	var stopConn func() bool
	var f *os.File
	defer func() {
		if !handedOff {
			if f != nil {
				_ = f.Close()
			}
			if stopConn != nil {
				stopConn()
			}
			if conn != nil {
				_ = conn.Close()
			}
			if stageHandle != nil {
				releaseDownloadStage(stageStore, stageHandle)
			}
			if lockKey != "" {
				s.releaseTarget(lockKey)
			}
			s.unregisterActiveTransfer(taskID, at)
			close(at.done)
			cancel()
		}
	}()

	task, ok, err = transfer.GetTask(s.node.Home, taskID)
	if err != nil {
		return nil, transferQueueError(err)
	}
	if !ok {
		return nil, errors.New("TARGET_UNAVAILABLE")
	}
	if task.Status == "completed" || task.Status == "cancelled" {
		return nil, errors.New("INVALID_STATE")
	}

	if automatic && (!task.Queued || task.Status != "pending") {
		return nil, errors.New("BUSY")
	}
	if task.Status == "unknown" || task.Status == "committing" {
		reconciled, _, reachable, qErr := s.reconcileUnknownTask(task)
		if !reachable {
			return nil, errors.New("RESULT_UNKNOWN")
		}
		if qErr != nil {
			return nil, qErr
		}
		if reconciled.Status == "completed" {
			return nil, errors.New("INVALID_STATE")
		}
		if reconciled.Status == "unknown" {
			return nil, errors.New("RESULT_UNKNOWN")
		}
		task = reconciled
	}

	peer, remoteRel, localPath := resolveTaskEndpoints(task)
	task.PathMode = transferPathMode(task.PathMode, task.Path)
	if !ValidDeviceID(peer) || remoteRel == "" || localPath == "" || task.PathMode == "" {
		return nil, errors.New("INVALID_ARGUMENT")
	}

	switch task.Direction {
	case "send":
		if task.Queued {
			if info, e := os.Lstat(localPath); e != nil || !info.Mode().IsRegular() {
				return nil, errors.New("IO_FAILED")
			}
		}
		hash, size, err := transfer.FileDigest(localPath)
		if err != nil {
			return nil, err
		}
		if task.ExpectedHash != "" && (!strings.EqualFold(hash, task.ExpectedHash) || size != task.TotalBytes) {
			return nil, errors.New("INTEGRITY_MISMATCH")
		}
		if txCtx.Err() != nil {
			return s.finishTransferFailure(at, &task, errors.New("CANCELLED"))
		}
		var usedPath, relayDev string
		conn, usedPath, relayDev, err = s.dialPeer(peer, task.PathMode)
		if err != nil {
			return nil, err
		}
		defer s.watchTLS(conn)()
		stopConn = context.AfterFunc(txCtx, func() { _ = conn.Close() })

		opID := ID()
		req := Object{
			"network":      s.node.Network,
			"version":      1,
			"operation_id": opID,
			"action":       "file_put",
			"task_id":      taskID,
			"target_rel":   remoteRel,
			"size":         size,
			"sha256":       hash,
		}
		refreshTransferDeadline(conn)
		if err := Send(conn, req); err != nil {
			return nil, errors.New("CHANNEL_FAILED")
		}
		waitForVerification(conn, size)
		ready, err := Receive(conn)
		if err != nil {
			return nil, errors.New("CHANNEL_FAILED")
		}
		if code, ok := ready["error"].(string); ok {
			return nil, errors.New(code)
		}
		if ready["state"] != "ready" {
			return nil, errors.New("INCOMPATIBLE")
		}

		var startOffset int64
		resumed := false
		candOffsetF, _ := ready["offset"].(float64)
		candOffset := int64(candOffsetF)
		candPrefix, _ := ready["prefix_sha256"].(string)
		if candOffset > 0 && candOffset <= size && len(candPrefix) == 64 {
			if srcPrefix, srcLen, perr := transfer.PrefixDigest(localPath, candOffset); perr == nil && srcLen == candOffset && srcPrefix == candPrefix {
				startOffset = candOffset
				resumed = true
			}
		}

		f, err = os.Open(localPath)
		if err != nil {
			return nil, err
		}
		if startOffset > 0 {
			if _, err := f.Seek(startOffset, io.SeekStart); err != nil {
				return nil, err
			}
		}
		if txCtx.Err() != nil {
			return s.finishTransferFailure(at, &task, errors.New("CANCELLED"))
		}

		task.Status = "running"
		task.Error = ""
		task.Path = usedPath
		task.TotalBytes = size
		task.ExpectedHash = hash
		task.VerifiedBytes = startOffset
		task.OperationID = opID
		task.Peer = peer
		task.RemoteRel = remoteRel
		task.LocalPath = localPath
		if err := s.saveTransferTask(task); err != nil {
			return nil, err
		}
		if err := s.sendUploadDecision(conn, &task, resumed); err != nil {
			return s.finishTransferFailure(at, &task, err)
		}

		handedOff = true
		retTask := task
		workerTask := task
		s.transferWG.Go(func() {
			defer func() {
				_ = f.Close()
				stopConn()
				_ = conn.Close()
				s.unregisterActiveTransfer(taskID, at)
				close(at.done)
				cancel()
			}()
			_, _ = s.runSendStream(txCtx, at, conn, f, &workerTask, opID, peer, remoteRel, usedPath, relayDev, startOffset, size)
		})
		return Object{"task": retTask, "resumed": true, "resumed_from": startOffset}, nil

	case "get":
		lk := downloadTargetKey(localPath)
		if !s.acquireTarget(lk) {
			return nil, errors.New("BUSY")
		}
		lockKey = lk
		if _, err := os.Lstat(localPath); err == nil {
			return nil, transfer.ErrTargetExists
		}

		stagingDir := filepath.Join(s.node.Home, "staging", "get")
		stageStore = transfer.NewStagingStore(stagingDir)
		normTarget := transfer.NormalizeTarget(lockKey)
		stageSource := peer + ":" + remoteRel
		stageHandle, err = stageStore.Acquire(transfer.StagingAcquireOptions{
			TaskID:           taskID,
			Source:           stageSource,
			NormalizedTarget: normTarget,
			TotalSize:        -1,
		})
		if err != nil {
			return nil, err
		}

		opID := ID()
		req, localOffset := downloadRequest(s.node.Network, opID, remoteRel, stageHandle)
		if txCtx.Err() != nil {
			return s.finishTransferFailure(at, &task, errors.New("CANCELLED"))
		}

		var usedPath, relayDev string
		conn, usedPath, relayDev, err = s.dialPeer(peer, task.PathMode)
		if err != nil {
			return nil, err
		}
		defer s.watchTLS(conn)()
		stopConn = context.AfterFunc(txCtx, func() { _ = conn.Close() })

		refreshTransferDeadline(conn)
		if err := Send(conn, req); err != nil {
			return nil, errors.New("CHANNEL_FAILED")
		}
		waitForDownloadMetadata(conn)
		meta, err := Receive(conn)
		if err != nil {
			return nil, errors.New("CHANNEL_FAILED")
		}
		if code, ok := meta["error"].(string); ok {
			return nil, errors.New(code)
		}
		if meta["state"] != "sending" {
			return nil, errors.New("INCOMPATIBLE")
		}
		sizeF, okSize := meta["size"].(float64)
		totalSize := int64(sizeF)
		wantHash, _ := meta["sha256"].(string)
		if !okSize || totalSize < 0 || len(wantHash) != 64 {
			return nil, errors.New("INCOMPATIBLE")
		}
		if task.ExpectedHash != "" && (!strings.EqualFold(wantHash, task.ExpectedHash) || totalSize != task.TotalBytes) {
			return nil, errors.New("INTEGRITY_MISMATCH")
		}
		srvOffsetF, _ := meta["offset"].(float64)
		srvOffset := int64(srvOffsetF)
		if srvOffset < 0 || srvOffset > totalSize || (srvOffset != 0 && srvOffset != localOffset) {
			return nil, errors.New("INCOMPATIBLE")
		}
		if err := os.MkdirAll(filepath.Dir(localPath), 0700); err != nil {
			return nil, err
		}

		metaConflict := stageHandle.Resumed &&
			((stageHandle.Meta.ExpectedDigest != "" && !strings.EqualFold(stageHandle.Meta.ExpectedDigest, wantHash)) ||
				(stageHandle.Meta.TotalSize >= 0 && stageHandle.Meta.TotalSize != totalSize))

		var startOffset int64
		if metaConflict && srvOffset > 0 {
			return nil, errors.New("INTEGRITY_MISMATCH")
		}
		if srvOffset > 0 {
			f, err = stageHandle.OpenPartForWrite(srvOffset)
			if err != nil {
				return nil, err
			}
			startOffset = srvOffset
		} else {
			if stageHandle.Resumed {
				_ = stageStore.RemoveOwned(stageHandle)
				stageHandle, err = stageStore.Acquire(transfer.StagingAcquireOptions{
					TaskID:           taskID,
					Source:           stageSource,
					NormalizedTarget: normTarget,
					ExpectedDigest:   wantHash,
					TotalSize:        totalSize,
					ForceNew:         true,
				})
				if err != nil {
					return nil, err
				}
			}
			f, err = stageHandle.OpenPartForWrite(0)
			if err != nil {
				return nil, err
			}
			startOffset = 0
		}
		_ = stageStore.UpdateMeta(stageHandle, wantHash, totalSize)
		if txCtx.Err() != nil {
			_ = transfer.SyncAndClose(f)
			f = nil
			return s.finishTransferFailure(at, &task, errors.New("CANCELLED"))
		}

		task.Status = "running"
		task.Error = ""
		task.Path = usedPath
		task.TotalBytes = totalSize
		task.ExpectedHash = wantHash
		task.VerifiedBytes = startOffset
		task.OperationID = opID
		task.Peer = peer
		task.RemoteRel = remoteRel
		task.LocalPath = localPath
		if err := s.saveTransferTask(task); err != nil {
			_ = transfer.SyncAndClose(f)
			f = nil
			return nil, err
		}

		handedOff = true
		retTask := task
		workerTask := task
		s.transferWG.Go(func() {
			defer func() {
				_ = f.Close()
				stopConn()
				_ = conn.Close()
				stageHandle.Release()
				s.releaseTarget(lockKey)
				s.unregisterActiveTransfer(taskID, at)
				close(at.done)
				cancel()
			}()
			_, _ = s.runGetStream(txCtx, at, conn, stageStore, stageHandle, f, &workerTask, peer, remoteRel, localPath, usedPath, relayDev, startOffset, totalSize, wantHash)
		})
		return Object{"task": retTask, "resumed": true, "resumed_from": startOffset}, nil

	default:
		return nil, errors.New("INVALID_ARGUMENT")
	}
}

// sendFileLive streams a local file to target over NRP mTLS (direct or E2E relay)
// with prefix-verified resume, persistent queue tracking, live cancellation, and per-chunk idle timeout.
func (s *Service) sendFileLive(target, srcPath, targetRel, pathMode, taskID string, limit int) (Object, error) {
	pathMode = transferPathMode(pathMode, "")
	if pathMode == "" {
		return nil, errors.New("INVALID_ARGUMENT")
	}
	if taskID == "" {
		taskID = "tx-" + ID()[:12]
	}
	hash, size, err := transfer.FileDigest(srcPath)
	if err != nil {
		return nil, err
	}
	txCtx, cancel := context.WithCancel(s.serviceContext())
	at, ok := s.tryRegisterActiveTransfer(taskID, cancel)
	if !ok {
		cancel()
		return nil, errors.New("BUSY")
	}
	defer func() {
		s.unregisterActiveTransfer(taskID, at)
		close(at.done)
		cancel()
	}()

	opID := ID()
	taskState := transfer.TaskState{
		ID:        taskID,
		Direction: "send", LimitMbps: limit,
		Source:       srcPath,
		TargetRel:    target + ":" + targetRel,
		Peer:         target,
		RemoteRel:    targetRel,
		LocalPath:    srcPath,
		OperationID:  opID,
		TotalBytes:   size,
		ExpectedHash: hash,
		Status:       "running",
		PathMode:     pathMode,
	}
	if err := s.saveTransferTask(taskState); err != nil {
		return nil, err
	}
	failTask := func(err error) (Object, error) {
		return s.finishTransferFailure(at, &taskState, err)
	}

	conn, usedPath, relayDev, err := s.dialPeer(target, pathMode)
	if err != nil {
		return failTask(err)
	}
	defer conn.Close()
	defer s.watchTLS(conn)()
	stopConn := context.AfterFunc(txCtx, func() { _ = conn.Close() })
	defer stopConn()

	taskState.Path = usedPath
	if err := s.saveTransferTask(taskState); err != nil {
		return failTask(err)
	}

	req := Object{
		"network":      s.node.Network,
		"version":      1,
		"operation_id": opID,
		"action":       "file_put",
		"task_id":      taskID,
		"target_rel":   targetRel,
		"size":         size,
		"sha256":       hash,
	}
	refreshTransferDeadline(conn)
	if err := Send(conn, req); err != nil {
		return failTask(errors.New("CHANNEL_FAILED"))
	}
	waitForVerification(conn, size)
	ready, err := Receive(conn)
	if err != nil {
		return failTask(errors.New("CHANNEL_FAILED"))
	}
	if code, ok := ready["error"].(string); ok {
		return failTask(errors.New(code))
	}
	if ready["state"] != "ready" {
		return failTask(errors.New("INCOMPATIBLE"))
	}

	// Negotiate prefix-verified resume if receiver already has a matching .part prefix.
	var startOffset int64
	resumed := false
	candOffsetF, _ := ready["offset"].(float64)
	candOffset := int64(candOffsetF)
	candPrefix, _ := ready["prefix_sha256"].(string)
	if candOffset > 0 && candOffset <= size && len(candPrefix) == 64 {
		if srcPrefix, srcLen, perr := transfer.PrefixDigest(srcPath, candOffset); perr == nil && srcLen == candOffset && srcPrefix == candPrefix {
			startOffset = candOffset
			resumed = true
		}
	}
	taskState.VerifiedBytes = startOffset
	if err := s.saveTransferTask(taskState); err != nil {
		return failTask(err)
	}

	f, err := os.Open(srcPath)
	if err != nil {
		return failTask(err)
	}
	defer f.Close()
	if startOffset > 0 {
		if _, err := f.Seek(startOffset, io.SeekStart); err != nil {
			return failTask(err)
		}
	}
	if err := s.sendUploadDecision(conn, &taskState, resumed); err != nil {
		return failTask(err)
	}
	return s.runSendStream(txCtx, at, conn, f, &taskState, opID, target, targetRel, usedPath, relayDev, startOffset, size)
}

// getFileLive downloads a file from target over NRP mTLS (direct or E2E relay)
// with target locking, prefix-verified resume, persistent queue tracking, live cancellation,
// per-chunk idle timeout, and atomic no-overwrite commit.
func (s *Service) getFileLive(target, srcRel, dstPath, pathMode, taskID string, limit int) (Object, error) {
	pathMode = transferPathMode(pathMode, "")
	if pathMode == "" {
		return nil, errors.New("INVALID_ARGUMENT")
	}
	if taskID == "" {
		taskID = "tx-" + ID()[:12]
	}
	txCtx, cancel := context.WithCancel(s.serviceContext())
	at, ok := s.tryRegisterActiveTransfer(taskID, cancel)
	if !ok {
		cancel()
		return nil, errors.New("BUSY")
	}
	defer func() {
		s.unregisterActiveTransfer(taskID, at)
		close(at.done)
		cancel()
	}()

	lockKey := downloadTargetKey(dstPath)
	if !s.acquireTarget(lockKey) {
		return nil, errors.New("BUSY")
	}
	defer s.releaseTarget(lockKey)

	if _, err := os.Lstat(dstPath); err == nil {
		return nil, transfer.ErrTargetExists
	}

	opID := ID()
	taskState := transfer.TaskState{
		ID:        taskID,
		Direction: "get", LimitMbps: limit,
		Source:      target + ":" + srcRel,
		TargetRel:   dstPath,
		Peer:        target,
		RemoteRel:   srcRel,
		LocalPath:   dstPath,
		OperationID: opID,
		Status:      "running",
		PathMode:    pathMode,
	}
	if err := s.saveTransferTask(taskState); err != nil {
		return nil, err
	}
	failTask := func(err error) (Object, error) {
		return s.finishTransferFailure(at, &taskState, err)
	}

	stagingDir := filepath.Join(s.node.Home, "staging", "get")
	stageStore := transfer.NewStagingStore(stagingDir)
	normTarget := transfer.NormalizeTarget(lockKey)
	stageSource := target + ":" + srcRel
	stageHandle, err := stageStore.Acquire(transfer.StagingAcquireOptions{
		TaskID:           taskID,
		Source:           stageSource,
		NormalizedTarget: normTarget,
		TotalSize:        -1,
	})
	if err != nil {
		return failTask(err)
	}
	defer func() {
		if stageHandle != nil {
			releaseDownloadStage(stageStore, stageHandle)
		}
	}()

	req, localOffset := downloadRequest(s.node.Network, opID, srcRel, stageHandle)

	conn, usedPath, relayDev, err := s.dialPeer(target, pathMode)
	if err != nil {
		return failTask(err)
	}
	defer conn.Close()
	defer s.watchTLS(conn)()
	stopConn := context.AfterFunc(txCtx, func() { _ = conn.Close() })
	defer stopConn()

	taskState.Path = usedPath
	if err := s.saveTransferTask(taskState); err != nil {
		return failTask(err)
	}

	refreshTransferDeadline(conn)
	if err := Send(conn, req); err != nil {
		return failTask(errors.New("CHANNEL_FAILED"))
	}
	waitForDownloadMetadata(conn)
	meta, err := Receive(conn)
	if err != nil {
		return failTask(errors.New("CHANNEL_FAILED"))
	}
	if code, ok := meta["error"].(string); ok {
		return failTask(errors.New(code))
	}
	if meta["state"] != "sending" {
		return failTask(errors.New("INCOMPATIBLE"))
	}
	sizeF, okSize := meta["size"].(float64)
	totalSize := int64(sizeF)
	wantHash, _ := meta["sha256"].(string)
	if !okSize || totalSize < 0 || len(wantHash) != 64 {
		return failTask(errors.New("INCOMPATIBLE"))
	}
	srvOffsetF, _ := meta["offset"].(float64)
	srvOffset := int64(srvOffsetF)
	if srvOffset < 0 || srvOffset > totalSize || (srvOffset != 0 && srvOffset != localOffset) {
		return failTask(errors.New("INCOMPATIBLE"))
	}
	if err := os.MkdirAll(filepath.Dir(dstPath), 0700); err != nil {
		return failTask(err)
	}

	metaConflict := stageHandle.Resumed &&
		((stageHandle.Meta.ExpectedDigest != "" && !strings.EqualFold(stageHandle.Meta.ExpectedDigest, wantHash)) ||
			(stageHandle.Meta.TotalSize >= 0 && stageHandle.Meta.TotalSize != totalSize))

	var startOffset int64
	var f *os.File
	if metaConflict && srvOffset > 0 {
		return failTask(errors.New("INTEGRITY_MISMATCH"))
	}
	if srvOffset > 0 {
		f, err = stageHandle.OpenPartForWrite(srvOffset)
		if err != nil {
			return failTask(err)
		}
		startOffset = srvOffset
	} else {
		if stageHandle.Resumed {
			_ = stageStore.RemoveOwned(stageHandle)
			stageHandle, err = stageStore.Acquire(transfer.StagingAcquireOptions{
				TaskID:           taskID,
				Source:           stageSource,
				NormalizedTarget: normTarget,
				ExpectedDigest:   wantHash,
				TotalSize:        totalSize,
				ForceNew:         true,
			})
			if err != nil {
				return failTask(err)
			}
		}
		f, err = stageHandle.OpenPartForWrite(0)
		if err != nil {
			return failTask(err)
		}
		startOffset = 0
	}
	_ = stageStore.UpdateMeta(stageHandle, wantHash, totalSize)

	taskState.TotalBytes = totalSize
	taskState.ExpectedHash = wantHash
	taskState.VerifiedBytes = startOffset
	if err := s.saveTransferTask(taskState); err != nil {
		_ = transfer.SyncAndClose(f)
		return failTask(err)
	}
	return s.runGetStream(txCtx, at, conn, stageStore, stageHandle, f, &taskState, target, srcRel, dstPath, usedPath, relayDev, startOffset, totalSize, wantHash)
}

// handleSpeedtestSink receives synthetic speedtest frames over live mTLS and computes receiver-side goodput.
func (s *Service) handleSpeedtestSink(conn *tls.Conn, peer string, req Object) {
	opID, _ := req["operation_id"].(string)
	replyErr := func(code string) {
		r := Object{"error": code, "device": s.node.Device, "version": 1}
		if len(opID) == 32 {
			r["operation_id"] = opID
		}
		_ = Send(conn, r)
	}
	if s.isolated.Load() || slices.Contains(s.settings.Blocked, peer) {
		replyErr("POLICY_DENIED")
		return
	}
	if _, err := s.store.CheckGrant(s.node.Network, peer, s.node.Device, "speedtest", time.Now().UTC()); err != nil {
		replyErr(err.Error())
		return
	}
	ready := Object{"state": "ready", "device": s.node.Device, "version": 1}
	if len(opID) == 32 {
		ready["operation_id"] = opID
	}
	if err := Send(conn, ready); err != nil {
		return
	}
	_ = conn.SetDeadline(time.Now().Add(30 * time.Second))
	var start time.Time
	var total uint64
	for {
		chunk, err := Read(conn, transfer.MaxChunkSize)
		if err != nil {
			break
		}
		if len(chunk) == 1 && chunk[0] == 0x00 {
			break // end-of-stream marker
		}
		if start.IsZero() {
			start = time.Now()
		}
		total += uint64(len(chunk))
	}
	dur := time.Since(start)
	var mbps any = nil
	if !start.IsZero() && dur > 0 {
		mbps = float64(total) * 8.0 / dur.Seconds() / 1_000_000.0
	}
	done := Object{
		"state":          "completed",
		"receiver":       s.node.Device,
		"verified_bytes": total,
		"duration_ms":    dur.Milliseconds(),
		"goodput_mbps":   mbps,
		"device":         s.node.Device,
		"version":        1,
	}
	if len(opID) == 32 {
		done["operation_id"] = opID
	}
	_ = Send(conn, done)
}

// handleTunnelOpen bridges an authorized remote desktop (RDP) or terminal (SSH) session
// strictly to 127.0.0.1:<localPort> without opening external firewall ports.
func (s *Service) handleTunnelOpen(conn *tls.Conn, peer string, req Object) {
	opID, _ := req["operation_id"].(string)
	replyErr := func(code string) {
		r := Object{"error": code, "device": s.node.Device, "version": 1}
		if len(opID) == 32 {
			r["operation_id"] = opID
		}
		_ = Send(conn, r)
	}
	if s.isolated.Load() || slices.Contains(s.settings.Blocked, peer) {
		replyErr("POLICY_DENIED")
		return
	}
	mode, _ := req["mode"].(string)
	portF, okPort := req["local_port"].(float64)
	if (mode != "desktop_control" && mode != "screen_view" && mode != "terminal") || !okPort || portF < 1 || portF > 65535 {
		replyErr("INVALID_ARGUMENT")
		return
	}
	grant, snap, err := s.store.CheckGrantWithEpoch(s.node.Network, peer, s.node.Device, mode, time.Now().UTC())
	if err != nil {
		replyErr(err.Error())
		return
	}
	grantCtx, cleanupGrant, err := s.bindGrantContext(s.serviceContext(), grant, snap, peer, mode, conn, true)
	if err != nil {
		replyErr(err.Error())
		return
	}
	defer cleanupGrant()
	up, err := net.DialTimeout("tcp4", net.JoinHostPort(Host, strconv.Itoa(int(portF))), 5*time.Second)
	if err != nil {
		replyErr("TARGET_UNAVAILABLE")
		return
	}
	defer up.Close()
	stopUp := context.AfterFunc(grantCtx, func() { _ = up.Close() })
	defer stopUp()
	if s.isolated.Load() || slices.Contains(s.settings.Blocked, peer) {
		replyErr("POLICY_DENIED")
		return
	}
	if grantCtx.Err() != nil {
		replyErr("GRANT_REQUIRED")
		return
	}
	if vg, err := s.store.VerifyGrant(grant.ID, s.node.Network, peer, s.node.Device, mode, snap, time.Now().UTC()); err != nil || vg.Generation != grant.Generation {
		if err != nil {
			replyErr(err.Error())
		} else {
			replyErr("GRANT_REQUIRED")
		}
		return
	}
	ok := Object{"state": "tunnel_open", "mode": mode, "device": s.node.Device, "version": 1}
	if len(opID) == 32 {
		ok["operation_id"] = opID
	}
	if err := Send(conn, ok); err != nil {
		return
	}
	_ = conn.SetDeadline(time.Time{})
	_ = up.SetDeadline(time.Time{})
	if mode == "screen_view" {
		// Enforce read-only / unidirectional data flow: target -> viewer only.
		// Any reverse control bytes sent by viewer are blocked and terminate the tunnel.
		doneRead := make(chan struct{})
		go func() {
			defer close(doneRead)
			var probe [1]byte
			n, _ := conn.Read(probe[:])
			if n > 0 {
				_ = up.Close()
				_ = conn.Close()
			}
		}()
		_, _ = io.Copy(conn, up)
		_ = conn.Close()
		<-doneRead
		return
	}
	doneCopy := make(chan struct{})
	go func() {
		defer close(doneCopy)
		_, _ = io.Copy(up, conn)
		_ = up.Close()
	}()
	_, _ = io.Copy(conn, up)
	_ = conn.Close()
	<-doneCopy
}

// Pace payload bytes on the initiating node. Carry timer jitter across chunks,
// but do not build up burst credit while a connection is stalled.
type transferPacer struct {
	mbps int
	next time.Time
}

func (p *transferPacer) wait(ctx context.Context, n int) bool {
	if p.mbps <= 0 {
		return true
	}
	now := time.Now()
	if p.next.Before(now.Add(-20 * time.Millisecond)) {
		p.next = now
	}
	p.next = p.next.Add(time.Duration(n) * 8 * time.Second / (time.Duration(p.mbps) * 1000000))
	d := time.Until(p.next)
	if d <= 0 {
		return ctx.Err() == nil
	}
	timer := time.NewTimer(d)
	defer timer.Stop()
	select {
	case <-ctx.Done():
		return false
	case <-timer.C:
		return true
	}
}
