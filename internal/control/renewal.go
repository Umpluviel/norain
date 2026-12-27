package control

import (
	"errors"
	"fmt"
	"time"
)

// RenewApproved extends an existing direct network grant without changing its
// scope or generation. Only its target can renew it; denied, revoked, delegated
// and expired grants are never silently re-approved.
func (s *Store) RenewApproved(id, target string, ttl int, op string) (Grant, error) {
	if ttl < 1 || ttl > 86400 {
		return Grant{}, errors.New("INVALID_ARGUMENT")
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	g := s.grants[id]
	if g == nil {
		return Grant{}, errors.New("TARGET_UNAVAILABLE")
	}
	if target != g.Target || g.Network != s.network || g.DecidedBy != target || g.DelegationID != "" || g.Action != "tcp_connect" && g.Action != "ip_tunnel" {
		return Grant{}, errors.New("POLICY_DENIED")
	}
	now := time.Now().UTC()
	if g.Status != "approved" || !now.Before(g.ExpiresAt) {
		return Grant{}, errors.New("INVALID_STATE")
	}
	previous := *g
	until := now.Add(time.Duration(ttl) * time.Second)
	if !until.After(g.ExpiresAt) {
		return *g, nil
	}
	g.ExpiresAt = until
	g.TTLSeconds = ttl
	_ = s.recordAudit(target, g.Actor, "renew:"+g.Action, g.ID, "approved", op, "")
	if err := s.saveLocked(); err != nil {
		*g = previous
		return Grant{}, fmt.Errorf("PERSIST_FAILED: %w", err)
	}
	return *g, nil
}
