package control

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"strings"
	"time"
)

// Prepared decisions survive a process restart but are never exported as a
// committed snapshot. A failed proposal can only delay a new vote, not win
// the next sync by having a higher version.
type preparedAuthority struct {
	Snapshot ReplicationSnapshot `json:"snapshot"`
	Until    time.Time           `json:"until"`
}

// PrepareAuthority reserves one candidate without changing the active admin,
// leases, writes or audit log. A repeated vote for the same decision is safe.
func (s *Store) PrepareAuthority(next ReplicationSnapshot) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.membershipError {
		return errors.New("QUORUM_UNAVAILABLE")
	}
	if next.Network != s.network || next.Admin.Network != s.network {
		return errors.New("POLICY_DENIED")
	}
	if next.NextSeq != s.nextSeq+1 || next.Admin.Generation < s.admin.Generation ||
		next.Admin.Generation > s.admin.Generation+1 {
		return errors.New("STALE_GENERATION")
	}
	now := time.Now().UTC()
	prev := s.prepared
	if prev != nil && now.Before(prev.Until) && !SameAuthority(prev.Snapshot, next) {
		return errors.New("BUSY")
	}
	next.Admin.OwnerTokenHash = ""
	s.prepared = &preparedAuthority{Snapshot: next, Until: now.Add(10 * time.Second)}
	if err := s.saveLocked(); err != nil {
		s.prepared = prev
		return fmt.Errorf("PERSIST_FAILED: %w", err)
	}
	return nil
}

// ProposeAuthority runs the mutation on a detached store. Neither network I/O
// nor a failed vote can expose the draft through ExportSnapshot or a restart.
func (s *Store) ProposeAuthority(mutate func(*Store) error, prepare func(ReplicationSnapshot) error) (ReplicationSnapshot, error) {
	base := s.ExportSnapshot()
	draft := NewStore(base.Network, "", "")
	draft.admin = base.Admin
	if _, err := draft.ApplySnapshot(base, true); err != nil {
		return ReplicationSnapshot{}, err
	}
	err := mutate(draft)
	if err != nil {
		s.mu.Lock()
		for _, entry := range draft.audit {
			_ = s.appendAuditLocked(entry)
		}
		s.mu.Unlock()
		return ReplicationSnapshot{}, err
	}
	next := draft.ExportSnapshot()
	if SameAuthority(base, next) {
		return base, nil // replay of an already committed write
	}
	if len(draft.audit) != 1 {
		return ReplicationSnapshot{}, errors.New("INVALID_STATE")
	}
	entry := draft.audit[0]
	err = s.PrepareAuthority(next)
	if err == nil {
		err = prepare(next)
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if err == nil && (!s.hasQuorumLocked() || s.prepared == nil || !time.Now().Before(s.prepared.Until) ||
		!SameAuthority(s.prepared.Snapshot, next) || !SameAuthority(base, s.exportSnapshotLocked())) {
		err = errors.New("QUORUM_UNAVAILABLE")
	}
	// Voting can outlast the write lease or even the new lease being issued.
	// Check only this operation's lease under the commit lock. An unrelated
	// expired lease must not prevent another resource from being updated.
	if err == nil {
		switch entry.Action {
		case "write", "acquire_lease", "takeover_lease":
			lease := next.Leases[entry.Target]
			if entry.Action == "write" {
				lease = s.leases[entry.Target]
			}
			if lease == nil || lease.Holder != entry.Actor || lease.Generation != next.LeaseGen[entry.Target] {
				err = errors.New("STALE_GENERATION")
			} else if !time.Now().Before(lease.ExpiresAt) {
				entry.Reason = "lease expired during prepare"
				err = errors.New("POLICY_DENIED")
			}
		}
	}
	if err != nil {
		entry.Result, _, _ = strings.Cut(err.Error(), ":")
		_ = s.appendAuditLocked(entry)
		return ReplicationSnapshot{}, err
	}
	if _, err = s.applySnapshotLocked(next, false, &entry); err != nil {
		return ReplicationSnapshot{}, err
	}
	return next, nil
}

// Persist a terminal audit entry in the same atomic file replacement as its
// decision. A broken JSONL sink leaves a retryable entry and a visible warning.
// Never report a rollback after the decision has already been committed.
func (s *Store) saveDecisionLocked(entry AuditEntry) error {
	if err := s.flushAuthorityAuditLocked(true); err != nil {
		return err
	}
	entry.Timestamp = time.Now().UTC()
	entry.Result = "ok"
	s.pendingAudit = &entry
	if err := s.saveLocked(); err != nil {
		s.pendingAudit = nil
		entry.Result = "PERSIST_FAILED"
		_ = s.appendAuditLocked(entry)
		return err
	}
	s.audit = append(s.audit, entry)
	_ = s.flushAuthorityAuditLocked(false)
	return nil
}

func (s *Store) flushAuthorityAuditLocked(retry bool) error {
	if s.pendingAudit == nil {
		return nil
	}
	if retry && s.auditPath != "" {
		// An append can reach disk despite a Sync or Close error. Check the
		// actual file rather than the in-memory log, which includes pending data.
		data, err := os.ReadFile(s.auditPath)
		if err != nil && !os.IsNotExist(err) {
			s.lastAuditErr = err
			s.auditErrCount++
			return err
		}
		for line := range bytes.SplitSeq(data, []byte{'\n'}) {
			var entry AuditEntry
			if json.Unmarshal(line, &entry) == nil && entry == *s.pendingAudit {
				s.pendingAudit = nil
				s.lastAuditErr = nil
				return nil
			}
		}
	}
	if err := s.writeAuditLocked(*s.pendingAudit); err != nil {
		return err
	}
	s.pendingAudit = nil
	return nil
}
