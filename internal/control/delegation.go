package control

import (
	"errors"
	"time"
)

// A manager can decide only requests for the corresponding service. In
// particular, neither files nor another management permission has a mapping.
func ManagedService(scope string) string {
	switch scope {
	case "manage_tcp":
		return "tcp_connect"
	case "manage_udp":
		return "udp_connect"
	case "manage_tunnel":
		return "ip_tunnel"
	case "manage_speedtest":
		return "speedtest"
	}
	return ""
}

func IsManagement(scope string) bool { return scope == "manage_members" || ManagedService(scope) != "" }

func (s *Store) managerLocked(actor, fp, owner, scope string, now time.Time) *Grant {
	if actor == owner || len(fp) != 64 || !IsManagement(scope) {
		return nil
	}
	var best *Grant
	for _, g := range s.grants {
		if g.Actor != actor || g.ManagerFingerprint != fp || g.Network != s.network || g.Target != owner || g.Action != scope || g.Status != "approved" || g.DelegationID != "" || !now.Before(g.ExpiresAt) {
			continue
		}
		if best == nil || g.ExpiresAt.After(best.ExpiresAt) || g.ExpiresAt.Equal(best.ExpiresAt) && g.ID < best.ID {
			best = g
		}
	}
	return best
}

func (s *Store) CanManage(actor, fp, owner, scope string) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.managerLocked(actor, fp, owner, scope, time.Now()) != nil
}

// Run a local roster edit while serialized with revocation. The caller holds
// the issuer lock. The edit must never call back into Store.
func (s *Store) ManageMember(actor, fp, owner, subject, op, opID string, preview bool, edit func() error) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	now := time.Now().UTC()
	mgr := s.managerLocked(actor, fp, owner, "manage_members", now)
	if mgr == nil || subject == owner || actor == subject || (op != "rename" && op != "remove") {
		return errors.New("POLICY_DENIED")
	}
	for _, g := range s.grants {
		if g.Network == s.network && g.Target == owner && g.Actor == subject && IsManagement(g.Action) && g.Status == "approved" && now.Before(g.ExpiresAt) {
			return errors.New("POLICY_DENIED")
		}
	}
	err := edit()
	if !preview {
		status := "applied"
		if err != nil {
			status = "failed"
		}
		if auditErr := s.recordAudit(actor, subject, "member:"+op, mgr.ID, status, opID, ""); auditErr != nil && err == nil {
			return errors.New("RESULT_UNKNOWN")
		}
	}
	return err
}

// DecideService rechecks the parent under the same lock as the decision.
// A server operator can always override an approval by revoking it locally.
func (s *Store) DecideService(actor, fp, owner, scope, id, op, opID string, preview bool) (Grant, error) {
	s.mu.Lock()
	parent := s.managerLocked(actor, fp, owner, scope, time.Now())
	g := s.grants[id]
	if parent == nil || g == nil || g.Actor == actor || g.Actor == owner || g.Network != s.network || g.Target != owner || g.Action != ManagedService(scope) || ManagedService(scope) == "" {
		s.mu.Unlock()
		return Grant{}, errors.New("POLICY_DENIED")
	}
	if (op == "approve" || op == "deny") && g.Status != "pending" || op == "revoke" && (g.Status != "approved" || !time.Now().Before(g.ExpiresAt)) {
		s.mu.Unlock()
		return Grant{}, errors.New("INVALID_STATE")
	}
	if op != "approve" && op != "deny" && op != "revoke" {
		s.mu.Unlock()
		return Grant{}, errors.New("INVALID_ARGUMENT")
	}
	if !preview && op == "revoke" {
		return s.revokeAndUnlock(g, actor, "manager_revoked", opID)
	}
	defer s.mu.Unlock()
	if preview {
		return *g, nil
	}
	if op == "approve" {
		return s.approveLocked(g, actor, opID, parent)
	}
	return s.denyLocked(g, actor, "manager_denied", opID)
}
