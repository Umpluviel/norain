package control

import (
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"time"

	"norain.local/norain/internal/statefile"
)

var ValidActions = []string{
	"screen_view",
	"desktop_control",
	"terminal",
	"proxy_manage",
	"traffic_stats",
	"server_resources",
	"file_read",
	"file_write",
	"speedtest",
	"tcp_connect", "udp_connect", "ip_tunnel",
	"manage_members", "manage_tcp", "manage_udp", "manage_tunnel", "manage_speedtest",
}

// ActionPrivilege returns the privilege class for an action ("view", "read", or "control").
// screen_view is strictly "view" (read-only) and never implies desktop_control or other control actions.
func ActionPrivilege(action string) string {
	switch action {
	case "screen_view":
		return "view"
	case "traffic_stats", "server_resources", "file_read", "speedtest":
		return "read"
	case "desktop_control", "terminal", "proxy_manage", "file_write", "tcp_connect", "udp_connect", "ip_tunnel",
		"manage_members", "manage_tcp", "manage_udp", "manage_tunnel", "manage_speedtest":
		return "control"
	default:
		return ""
	}
}

// ActionImplies reports whether an approved grant for grantedAction authorizes requestedAction.
// Every action in ValidActions is strictly independent; screen_view never implies desktop_control.
func ActionImplies(grantedAction, requestedAction string) bool {
	return grantedAction != "" && grantedAction == requestedAction && slices.Contains(ValidActions, grantedAction)
}

// InferRole returns the canonical role ("server" or "client") inferred from deviceID naming conventions.
func InferRole(deviceID string) string {
	if deviceID == "" {
		return "client"
	}
	if len(deviceID) >= 2 && deviceID[0] == 'S' && deviceID[1] >= '0' && deviceID[1] <= '9' {
		return "server"
	}
	lower := strings.ToLower(deviceID)
	if strings.HasPrefix(lower, "srv-") || strings.HasPrefix(lower, "srv_") ||
		strings.HasPrefix(lower, "server-") || strings.HasPrefix(lower, "server_") ||
		strings.HasPrefix(lower, "relay-") || strings.HasPrefix(lower, "relay_") {
		return "server"
	}
	return "client"
}

// ActionRoleAllowed enforces the role boundary for grant requests using inferred roles.
// Server roles are not permitted to request interactive client-side view/control actions on clients.
func ActionRoleAllowed(actor, target, action string) bool {
	return ActionRolesAllowed(actor, InferRole(actor), target, InferRole(target), action)
}

// ActionRolesAllowed enforces the role boundary for grant requests using explicit or inferred roles.
// Server roles ("server") are not permitted to request interactive client-side view/control actions on clients ("client").
func ActionRolesAllowed(actor, actorRole, target, targetRole, action string) bool {
	if actor == "" || target == "" || actor == target || !slices.Contains(ValidActions, action) {
		return false
	}
	if actorRole == "" {
		actorRole = InferRole(actor)
	}
	if targetRole == "" {
		targetRole = InferRole(target)
	}
	if IsManagement(action) || action == "tcp_connect" || action == "udp_connect" || action == "ip_tunnel" {
		return strings.EqualFold(actorRole, "client") && strings.EqualFold(targetRole, "server")
	}
	if strings.EqualFold(actorRole, "server") && strings.EqualFold(targetRole, "client") {
		switch action {
		case "screen_view", "desktop_control", "terminal", "file_read", "file_write", "proxy_manage":
			return false
		}
	}
	return true
}

type Grant struct {
	ManagerFingerprint string    `json:"manager_fingerprint,omitempty"`
	DelegationID       string    `json:"delegation_id,omitempty"`
	DecidedBy          string    `json:"decided_by,omitempty"`
	ID                 string    `json:"id"`
	Network            string    `json:"network"`
	Actor              string    `json:"actor"`
	Target             string    `json:"target"`
	Action             string    `json:"action"`
	Privilege          string    `json:"privilege,omitempty"`
	TTLSeconds         int       `json:"ttl_seconds"`
	Status             string    `json:"status"` // pending, approved, denied, revoked, expired
	Generation         uint64    `json:"generation,omitempty"`
	CreatedAt          time.Time `json:"created_at"`
	ExpiresAt          time.Time `json:"expires_at"`
	Reason             string    `json:"reason,omitempty"`
}

type RevocationEvent struct {
	Kind      string    `json:"kind"` // revoked, expired, isolated
	GrantID   string    `json:"grant_id,omitempty"`
	Network   string    `json:"network"`
	Actor     string    `json:"actor,omitempty"`
	Target    string    `json:"target,omitempty"`
	Action    string    `json:"action,omitempty"`
	Reason    string    `json:"reason,omitempty"`
	Timestamp time.Time `json:"timestamp"`
}

type RevocationHook func(event RevocationEvent)

type revocationSub struct {
	id           uint64
	grantID      string
	peerID       string
	isolatedOnly bool
	fn           RevocationHook
}

type IsoSnapshot struct {
	Global uint64 `json:"global"`
	Actor  uint64 `json:"actor"`
	Target uint64 `json:"target"`
}

type AdminState struct {
	Network        string `json:"network"`
	CurrentR       string `json:"current_r"`
	Generation     uint64 `json:"generation"`
	Quorum         bool   `json:"quorum"`
	OwnerTokenHash string `json:"owner_token_hash,omitempty"`
}

type Lease struct {
	Resource   string    `json:"resource"`
	Holder     string    `json:"holder"`
	Generation uint64    `json:"generation"`
	ExpiresAt  time.Time `json:"expires_at"`
	Reason     string    `json:"reason,omitempty"`
}

type AuditEntry struct {
	Timestamp   time.Time `json:"timestamp"`
	Actor       string    `json:"actor"`
	Target      string    `json:"target"`
	Action      string    `json:"action"`
	GrantSource string    `json:"grant_source"`
	Result      string    `json:"result"`
	OperationID string    `json:"operation_id"`
	Reason      string    `json:"reason,omitempty"`
}

type StoreWarnings struct {
	PersistError      string `json:"persist_error,omitempty"`
	PersistErrorCount uint64 `json:"persist_error_count,omitempty"`
	AuditError        string `json:"audit_error,omitempty"`
	AuditErrorCount   uint64 `json:"audit_error_count,omitempty"`
}

type ReplicationSnapshot struct {
	Network      string            `json:"network"`
	Admin        AdminState        `json:"admin"`
	Leases       map[string]*Lease `json:"leases"`
	LeaseGen     map[string]uint64 `json:"lease_gen"`
	AppliedOps   map[string]bool   `json:"applied_ops"`
	ResourceData map[string]string `json:"resource_data"`
	DeviceRoles  map[string]string `json:"device_roles,omitempty"`
	NextSeq      uint64            `json:"next_seq"`
}

type Store struct {
	mu               sync.Mutex
	network          string
	path             string
	auditPath        string
	grants           map[string]*Grant
	admin            AdminState
	leases           map[string]*Lease
	leaseGen         map[string]uint64
	appliedOps       map[string]bool
	resourceData     map[string]string
	deviceRoles      map[string]string
	audit            []AuditEntry
	pendingAudit     *AuditEntry
	prepared         *preparedAuthority
	membershipError  bool
	peerFileRequired bool
	nextSeq          uint64
	nextSubID        uint64
	revocationSubs   []revocationSub
	globalIsoEpoch   uint64
	peerIsoEpoch     map[string]uint64
	lastAuditErr     error
	auditErrCount    uint64
	lastPersistErr   error
	persistErrCount  uint64
}

type persistedState struct {
	PeerFileRequired bool               `json:"peer_file_required,omitempty"`
	PendingAudit     *AuditEntry        `json:"pending_admin_audit,omitempty"`
	Prepared         *preparedAuthority `json:"prepared_authority,omitempty"`
	Network          string             `json:"network"`
	Grants           map[string]*Grant  `json:"grants"`
	Admin            AdminState         `json:"admin"`
	Leases           map[string]*Lease  `json:"leases"`
	LeaseGen         map[string]uint64  `json:"lease_gen"`
	AppliedOps       map[string]bool    `json:"applied_ops"`
	ResourceData     map[string]string  `json:"resource_data"`
	DeviceRoles      map[string]string  `json:"device_roles,omitempty"`
	NextSeq          uint64             `json:"next_seq"`
}

func HashToken(token string) string {
	sum := sha256.Sum256([]byte(token))
	return hex.EncodeToString(sum[:])
}

func NewStore(network, ownerToken, homeDir string) *Store {
	s := &Store{
		network:      network,
		grants:       map[string]*Grant{},
		admin:        AdminState{Network: network, Quorum: true},
		leases:       map[string]*Lease{},
		leaseGen:     map[string]uint64{},
		appliedOps:   map[string]bool{},
		resourceData: map[string]string{},
		deviceRoles:  map[string]string{},
		peerIsoEpoch: map[string]uint64{},
	}
	if ownerToken != "" {
		s.admin.OwnerTokenHash = HashToken(ownerToken)
	}
	if homeDir != "" {
		s.path = filepath.Join(homeDir, "control-state.json")
		s.auditPath = filepath.Join(homeDir, "audit.jsonl")
		_ = s.loadLocked(ownerToken)
	}
	return s
}

func (s *Store) SetDeviceRole(device, role string) {
	role = strings.ToLower(strings.TrimSpace(role))
	if device == "" || (role != "server" && role != "client") {
		return
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.deviceRoles == nil {
		s.deviceRoles = map[string]string{}
	}
	if s.deviceRoles[device] == role {
		return
	}
	s.deviceRoles[device] = role
	if s.lastPersistErr == nil {
		_ = s.saveLocked()
	}
}

func (s *Store) DeviceRole(device string) string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.roleOfLocked(device)
}

func (s *Store) HasExplicitDeviceRole(device string) (string, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if r, ok := s.deviceRoles[device]; ok && (r == "server" || r == "client") {
		return r, true
	}
	return "", false
}

func (s *Store) roleOfLocked(device string) string {
	if r, ok := s.deviceRoles[device]; ok && (r == "server" || r == "client") {
		return r
	}
	return InferRole(device)
}

func (s *Store) Load() error {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.loadLocked("")
}

func (s *Store) Save() error {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.saveLocked()
}

func (s *Store) loadLocked(ownerToken string) error {
	if s.path != "" {
		data, err := os.ReadFile(s.path)
		if err != nil {
			if !os.IsNotExist(err) {
				s.lastPersistErr = err
				s.persistErrCount++
				return err
			}
		} else if len(strings.TrimSpace(string(data))) > 0 {
			var snap persistedState
			if err := json.Unmarshal(data, &snap); err != nil {
				s.lastPersistErr = err
				s.persistErrCount++
				return err
			}
			if snap.Network != "" {
				s.network = snap.Network
			}
			if snap.Grants != nil {
				for id, g := range snap.Grants {
					if g == nil || g.ID != id {
						s.lastPersistErr = errors.New("INVALID_SETTINGS")
						s.persistErrCount++
						return s.lastPersistErr
					}
				}
				s.grants = snap.Grants
			} else {
				s.grants = map[string]*Grant{}
			}
			s.admin = snap.Admin
			if s.admin.Network == "" {
				s.admin.Network = s.network
			}
			if ownerToken != "" && s.admin.OwnerTokenHash == "" {
				s.admin.OwnerTokenHash = HashToken(ownerToken)
			}
			if snap.Leases != nil {
				s.leases = snap.Leases
			} else {
				s.leases = map[string]*Lease{}
			}
			if snap.LeaseGen != nil {
				s.leaseGen = snap.LeaseGen
			} else {
				s.leaseGen = map[string]uint64{}
			}
			if snap.AppliedOps != nil {
				s.appliedOps = snap.AppliedOps
			} else {
				s.appliedOps = map[string]bool{}
			}
			if snap.ResourceData != nil {
				s.resourceData = snap.ResourceData
			} else {
				s.resourceData = map[string]string{}
			}
			if snap.DeviceRoles != nil {
				s.deviceRoles = snap.DeviceRoles
			} else {
				s.deviceRoles = map[string]string{}
			}
			s.nextSeq = snap.NextSeq
			s.pendingAudit = snap.PendingAudit
			s.prepared = snap.Prepared
			s.peerFileRequired = snap.PeerFileRequired
			s.lastPersistErr = nil
		}
	}
	if s.auditPath != "" {
		data, err := os.ReadFile(s.auditPath)
		if err != nil {
			if !os.IsNotExist(err) {
				s.lastAuditErr = err
				s.auditErrCount++
			}
		} else {
			var loaded []AuditEntry
			for _, line := range strings.Split(string(data), "\n") {
				line = strings.TrimSpace(line)
				if line == "" {
					continue
				}
				var entry AuditEntry
				if err := json.Unmarshal([]byte(line), &entry); err != nil {
					s.lastAuditErr = err
					s.auditErrCount++
					continue
				}
				loaded = append(loaded, entry)
			}
			s.audit = loaded
		}
	}
	// The committed decision and its audit entry are saved together. A crash
	// between that save and the append must not lose or duplicate the entry.
	if s.pendingAudit != nil {
		if !slices.Contains(s.audit, *s.pendingAudit) {
			s.audit = append(s.audit, *s.pendingAudit)
		}
		_ = s.flushAuthorityAuditLocked(true)
	}
	healed := false
	if len(s.audit) > 0 && len(s.grants) > 0 {
		type auditState struct {
			status string
			reason string
		}
		latest := map[string]auditState{}
		for _, entry := range s.audit {
			gid := entry.GrantSource
			if gid == "" || gid == "none" || gid == "self" {
				continue
			}
			switch {
			case strings.HasPrefix(entry.Action, "approve:"):
				latest[gid] = auditState{status: "approved"}
			case strings.HasPrefix(entry.Action, "revoke:"):
				latest[gid] = auditState{status: "revoked", reason: entry.Reason}
			case strings.HasPrefix(entry.Action, "deny:"):
				latest[gid] = auditState{status: "denied", reason: entry.Reason}
			case strings.HasPrefix(entry.Action, "expire:"):
				latest[gid] = auditState{status: "expired", reason: entry.Reason}
			}
		}
		for gid, st := range latest {
			if st.status == "approved" {
				continue
			}
			if g, ok := s.grants[gid]; ok && (g.Status == "approved" || g.Status == "pending") {
				g.Status = st.status
				g.Generation++
				if st.reason != "" {
					g.Reason = st.reason
				}
				healed = true
			}
		}
	}
	// On recovery a revoke audit may have reached disk before the updated
	// snapshot. Fail closed on missing, revoked or inconsistent parent grants.
	for _, g := range s.grants {
		if g.Status != "approved" || g.DelegationID == "" {
			continue
		}
		parent := s.grants[g.DelegationID]
		if parent == nil || parent.ID != g.DelegationID || parent.Network != g.Network || parent.Target != g.Target ||
			parent.Actor != g.DecidedBy || parent.Actor == g.Actor || parent.Status != "approved" && parent.Status != "expired" ||
			parent.DelegationID != "" || len(parent.ManagerFingerprint) != 64 || ManagedService(parent.Action) != g.Action ||
			g.ExpiresAt.After(parent.ExpiresAt) {
			g.Status = "revoked"
			g.Reason = "delegation_invalid"
			g.Generation++
			healed = true
		}
	}
	if healed {
		if err := s.saveLocked(); err != nil {
			return err
		}
	}
	return nil
}

func (s *Store) saveLocked() error {
	if s.path == "" {
		return nil
	}
	snap := persistedState{
		PeerFileRequired: s.peerFileRequired,
		PendingAudit:     s.pendingAudit,
		Prepared:         s.prepared,
		Network:          s.network,
		Grants:           s.grants,
		Admin:            s.admin,
		Leases:           s.leases,
		LeaseGen:         s.leaseGen,
		AppliedOps:       s.appliedOps,
		ResourceData:     s.resourceData,
		DeviceRoles:      s.deviceRoles,
		NextSeq:          s.nextSeq,
	}
	b, err := json.MarshalIndent(snap, "", "  ")
	if err != nil {
		s.lastPersistErr = err
		s.persistErrCount++
		return err
	}
	dir := filepath.Dir(s.path)
	if err := os.MkdirAll(dir, 0700); err != nil {
		s.lastPersistErr = err
		s.persistErrCount++
		return err
	}
	tmp, err := os.CreateTemp(dir, "control-state-*.tmp")
	if err != nil {
		s.lastPersistErr = err
		s.persistErrCount++
		return err
	}
	tmpName := tmp.Name()
	_ = tmp.Chmod(0600)
	if _, err := tmp.Write(b); err != nil {
		_ = tmp.Close()
		_ = os.Remove(tmpName)
		s.lastPersistErr = err
		s.persistErrCount++
		return err
	}
	if err := tmp.Sync(); err != nil {
		_ = tmp.Close()
		_ = os.Remove(tmpName)
		s.lastPersistErr = err
		s.persistErrCount++
		return err
	}
	if err := tmp.Close(); err != nil {
		_ = os.Remove(tmpName)
		s.lastPersistErr = err
		s.persistErrCount++
		return err
	}
	if err := statefile.Replace(tmpName, s.path); err != nil {
		_ = os.Remove(tmpName)
		s.lastPersistErr = err
		s.persistErrCount++
		return err
	}
	s.lastPersistErr = nil
	return nil
}

func (s *Store) Warnings() StoreWarnings {
	s.mu.Lock()
	defer s.mu.Unlock()
	var w StoreWarnings
	if s.lastPersistErr != nil {
		w.PersistError = s.lastPersistErr.Error()
	}
	w.PersistErrorCount = s.persistErrCount
	if s.lastAuditErr != nil {
		w.AuditError = s.lastAuditErr.Error()
	}
	w.AuditErrorCount = s.auditErrCount
	return w
}

func (s *Store) LastAuditError() error {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.lastAuditErr
}

func (s *Store) AuditErrorCount() uint64 {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.auditErrCount
}

func (s *Store) LastPersistError() error {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.lastPersistErr
}

func (s *Store) PersistErrorCount() uint64 {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.persistErrCount
}

func (s *Store) recordAudit(actor, target, action, source, result, opID, reason string) error {
	entry := AuditEntry{
		Timestamp:   time.Now().UTC(),
		Actor:       actor,
		Target:      target,
		Action:      action,
		GrantSource: source,
		Result:      result,
		OperationID: opID,
		Reason:      reason,
	}
	return s.appendAuditLocked(entry)
}

func (s *Store) appendAuditLocked(entry AuditEntry) error {
	s.audit = append(s.audit, entry)
	return s.writeAuditLocked(entry)
}

func (s *Store) writeAuditLocked(entry AuditEntry) error {
	if s.auditPath == "" {
		return nil
	}
	b, err := json.Marshal(entry)
	if err != nil {
		s.lastAuditErr = err
		s.auditErrCount++
		return err
	}
	if err := os.MkdirAll(filepath.Dir(s.auditPath), 0700); err != nil {
		s.lastAuditErr = err
		s.auditErrCount++
		return err
	}
	f, err := os.OpenFile(s.auditPath, os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0600)
	if err != nil {
		s.lastAuditErr = err
		s.auditErrCount++
		return err
	}
	_, writeErr := f.Write(append(b, '\n'))
	var syncErr error
	if writeErr == nil {
		syncErr = f.Sync()
	}
	closeErr := f.Close()
	if writeErr != nil {
		s.lastAuditErr = writeErr
		s.auditErrCount++
		return writeErr
	}
	if syncErr != nil {
		s.lastAuditErr = syncErr
		s.auditErrCount++
		return syncErr
	}
	if closeErr != nil {
		s.lastAuditErr = closeErr
		s.auditErrCount++
		return closeErr
	}
	s.lastAuditErr = nil
	return nil
}

// OnRevocation subscribes to all grant revocation, expiry, and isolation events.
// Call the returned function to unsubscribe.
func (s *Store) OnRevocation(hook RevocationHook) func() {
	return s.addRevocationSub("", "", false, hook)
}

// OnGrantRevoked subscribes to revocation or expiry events affecting grantID.
// Call the returned function to unsubscribe.
func (s *Store) OnGrantRevoked(grantID string, hook RevocationHook) func() {
	return s.addRevocationSub(grantID, "", false, hook)
}

// OnPeerRevoked subscribes to revocation, expiry, or isolation events affecting peerID (as actor or target).
// Call the returned function to unsubscribe.
func (s *Store) OnPeerRevoked(peerID string, hook RevocationHook) func() {
	return s.addRevocationSub("", peerID, false, hook)
}

// OnPeerIsolated subscribes strictly to isolation events affecting peerID (or global isolation).
// Call the returned function to unsubscribe.
func (s *Store) OnPeerIsolated(peerID string, hook RevocationHook) func() {
	return s.addRevocationSub("", peerID, true, hook)
}

func (s *Store) addRevocationSub(grantID, peerID string, isolatedOnly bool, hook RevocationHook) func() {
	if hook == nil {
		return func() {}
	}
	s.mu.Lock()
	s.nextSubID++
	id := s.nextSubID
	s.revocationSubs = append(s.revocationSubs, revocationSub{
		id:           id,
		grantID:      grantID,
		peerID:       peerID,
		isolatedOnly: isolatedOnly,
		fn:           hook,
	})
	s.mu.Unlock()
	return func() {
		s.mu.Lock()
		defer s.mu.Unlock()
		for i, sub := range s.revocationSubs {
			if sub.id == id {
				s.revocationSubs = append(s.revocationSubs[:i], s.revocationSubs[i+1:]...)
				break
			}
		}
	}
}

func (s *Store) collectHooksLocked(ev RevocationEvent) []RevocationHook {
	var matched []RevocationHook
	for _, sub := range s.revocationSubs {
		if ev.Kind == "isolated" {
			if sub.grantID != "" {
				continue
			}
			if sub.peerID == "" || ev.Actor == "" || sub.peerID == ev.Actor || sub.peerID == ev.Target {
				matched = append(matched, sub.fn)
			}
			continue
		}
		if sub.isolatedOnly {
			continue
		}
		if sub.grantID != "" && sub.grantID != ev.GrantID {
			continue
		}
		if sub.peerID != "" && sub.peerID != ev.Actor && sub.peerID != ev.Target {
			continue
		}
		matched = append(matched, sub.fn)
	}
	return matched
}

func dispatchRevocationHooks(hooks []RevocationHook, ev RevocationEvent) {
	for _, fn := range hooks {
		fn(ev)
	}
}

func (s *Store) isoSnapshotLocked(actor, target string) IsoSnapshot {
	return IsoSnapshot{
		Global: s.globalIsoEpoch,
		Actor:  s.peerIsoEpoch[actor],
		Target: s.peerIsoEpoch[target],
	}
}

// NotifyIsolation emits an isolation event so active sessions subscribed by peer or global isolation can terminate immediately.
func (s *Store) NotifyIsolation(peerID, reason string) {
	s.mu.Lock()
	if peerID == "" {
		s.globalIsoEpoch++
	} else {
		if s.peerIsoEpoch == nil {
			s.peerIsoEpoch = map[string]uint64{}
		}
		s.peerIsoEpoch[peerID]++
	}
	ev := RevocationEvent{
		Kind:      "isolated",
		Network:   s.network,
		Actor:     peerID,
		Target:    peerID,
		Reason:    reason,
		Timestamp: time.Now().UTC(),
	}
	s.recordAudit(peerID, s.network, "isolate", "policy", "isolated", "", reason)
	hooks := s.collectHooksLocked(ev)
	s.mu.Unlock()
	dispatchRevocationHooks(hooks, ev)
}

type pendingRevocationDispatch struct {
	ev    RevocationEvent
	hooks []RevocationHook
}

func (s *Store) expireGrantLocked(g *Grant, now time.Time) pendingRevocationDispatch {
	g.Status = "expired"
	g.Generation++
	g.Reason = "ttl_expired"
	s.recordAudit(g.Target, g.Actor, "expire:"+g.Action, g.ID, "expired", "", "ttl_expired")
	ev := RevocationEvent{
		Kind:      "expired",
		GrantID:   g.ID,
		Network:   g.Network,
		Actor:     g.Actor,
		Target:    g.Target,
		Action:    g.Action,
		Reason:    "ttl_expired",
		Timestamp: now,
	}
	return pendingRevocationDispatch{
		ev:    ev,
		hooks: s.collectHooksLocked(ev),
	}
}

// SweepExpired transitions any approved grants expired at now to "expired" and notifies subscribers.
func (s *Store) SweepExpired(now time.Time) []Grant {
	s.mu.Lock()
	var expired []Grant
	var dispatches []pendingRevocationDispatch
	for _, g := range s.grants {
		if g.Status == "approved" && !now.Before(g.ExpiresAt) {
			dispatches = append(dispatches, s.expireGrantLocked(g, now))
			expired = append(expired, *g)
		}
	}
	if len(expired) > 0 {
		_ = s.saveLocked()
	}
	s.mu.Unlock()
	for _, d := range dispatches {
		dispatchRevocationHooks(d.hooks, d.ev)
	}
	return expired
}

func (s *Store) AuditLog() []AuditEntry {
	s.mu.Lock()
	defer s.mu.Unlock()
	return slices.Clone(s.audit)
}

// SubmitRequest creates a pending assistance request. C->C only requests by default.
func (s *Store) SubmitRequest(network, actor, target, action string, ttlSeconds int, opID string) (Grant, error) {
	return s.SubmitBoundRequest(network, actor, target, action, ttlSeconds, opID, "")
}

func (s *Store) SubmitBoundRequest(network, actor, target, action string, ttlSeconds int, opID, fingerprint string) (Grant, error) {
	if IsManagement(action) {
		if len(fingerprint) != 64 || ttlSeconds < 1 || ttlSeconds > 86400 {
			return Grant{}, errors.New("INVALID_ARGUMENT")
		}
	} else {
		fingerprint = ""
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if network != s.network {
		_ = s.recordAudit(actor, target, "request:"+action, "none", "POLICY_DENIED", opID, "cross-network")
		return Grant{}, errors.New("POLICY_DENIED")
	}
	if !slices.Contains(ValidActions, action) || actor == "" || target == "" || actor == target {
		return Grant{}, errors.New("INVALID_ARGUMENT")
	}
	if !ActionRolesAllowed(actor, s.roleOfLocked(actor), target, s.roleOfLocked(target), action) {
		_ = s.recordAudit(actor, target, "request:"+action, "none", "POLICY_DENIED", opID, "role-boundary")
		return Grant{}, errors.New("POLICY_DENIED")
	}
	if ttlSeconds <= 0 || ttlSeconds > 86400 {
		ttlSeconds = 300
	}
	// Local requests must not advance the replicated admin/lease revision.
	var id [16]byte
	rand.Read(id[:])
	now := time.Now().UTC()
	g := &Grant{
		ManagerFingerprint: fingerprint,
		ID:                 "gr-" + hex.EncodeToString(id[:]),
		Network:            network,
		Actor:              actor,
		Target:             target,
		Action:             action,
		Privilege:          ActionPrivilege(action),
		TTLSeconds:         ttlSeconds,
		Status:             "pending",
		CreatedAt:          now,
		ExpiresAt:          now.Add(time.Duration(ttlSeconds) * time.Second),
	}
	s.grants[g.ID] = g
	_ = s.recordAudit(actor, target, "request:"+action, "self", "pending", opID, "")
	if err := s.saveLocked(); err != nil {
		delete(s.grants, g.ID)
		return Grant{}, fmt.Errorf("PERSIST_FAILED: %w", err)
	}
	return *g, nil
}

func (s *Store) Approve(id, approver, opID string) (Grant, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	g, ok := s.grants[id]
	if !ok {
		return Grant{}, errors.New("TARGET_UNAVAILABLE")
	}
	if approver != g.Target {
		_ = s.recordAudit(approver, g.Target, "approve:"+g.Action, "none", "POLICY_DENIED", opID, "not target")
		return Grant{}, errors.New("POLICY_DENIED")
	}
	return s.approveLocked(g, approver, opID, nil)
}

func (s *Store) approveLocked(g *Grant, approver, opID string, parent *Grant) (Grant, error) {
	if !ActionRolesAllowed(g.Actor, s.roleOfLocked(g.Actor), g.Target, s.roleOfLocked(g.Target), g.Action) {
		_ = s.recordAudit(approver, g.Actor, "approve:"+g.Action, g.ID, "POLICY_DENIED", opID, "role-boundary")
		return Grant{}, errors.New("POLICY_DENIED")
	}
	if g.Status != "pending" {
		return Grant{}, errors.New("INVALID_STATE")
	}
	prev := *g
	now := time.Now().UTC()
	if IsManagement(g.Action) && !now.Before(g.ExpiresAt) {
		return Grant{}, errors.New("INVALID_STATE")
	}
	g.Status = "approved"
	g.DecidedBy = approver
	g.Generation++
	g.Privilege = ActionPrivilege(g.Action)
	g.ExpiresAt = now.Add(time.Duration(g.TTLSeconds) * time.Second)
	if parent != nil {
		g.DelegationID = parent.ID
		if parent.ExpiresAt.Before(g.ExpiresAt) {
			g.ExpiresAt = parent.ExpiresAt
		}
	}
	_ = s.recordAudit(approver, g.Actor, "approve:"+g.Action, g.ID, "approved", opID, "")
	if err := s.saveLocked(); err != nil {
		*g = prev
		return Grant{}, fmt.Errorf("PERSIST_FAILED: %w", err)
	}
	return *g, nil
}

func (s *Store) Deny(id, decider, reason, opID string) (Grant, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	g, ok := s.grants[id]
	if !ok {
		return Grant{}, errors.New("TARGET_UNAVAILABLE")
	}
	if decider != g.Target {
		return Grant{}, errors.New("POLICY_DENIED")
	}
	return s.denyLocked(g, decider, reason, opID)
}

func (s *Store) denyLocked(g *Grant, decider, reason, opID string) (Grant, error) {
	if g.Status != "pending" {
		return Grant{}, errors.New("INVALID_STATE")
	}
	g.Status = "denied"
	g.DecidedBy = decider
	g.Reason = reason
	_ = s.recordAudit(decider, g.Actor, "deny:"+g.Action, g.ID, "denied", opID, reason)
	if err := s.saveLocked(); err != nil {
		return *g, fmt.Errorf("PERSIST_FAILED: %w", err)
	}
	return *g, nil
}

func (s *Store) Revoke(id, revoker, reason, opID string) (Grant, error) {
	s.mu.Lock()
	g, ok := s.grants[id]
	if !ok {
		s.mu.Unlock()
		return Grant{}, errors.New("TARGET_UNAVAILABLE")
	}
	if revoker != g.Target && revoker != s.admin.CurrentR {
		s.mu.Unlock()
		return Grant{}, errors.New("POLICY_DENIED")
	}
	return s.revokeAndUnlock(g, revoker, reason, opID)
}

// Called with s.mu held. Save the parent and all dependent decisions in one
// snapshot. Dispatch after unlocking, as hooks can call back into the store.
func (s *Store) revokeAndUnlock(g *Grant, revoker, reason, opID string) (Grant, error) {
	var queue []pendingRevocationDispatch
	var auditErr error
	now := time.Now().UTC()
	revoke := func(item *Grant, why string) {
		item.Status = "revoked"
		item.Generation++
		item.Reason = why
		item.DecidedBy = revoker
		if err := s.recordAudit(revoker, item.Actor, "revoke:"+item.Action, item.ID, "revoked", opID, why); err != nil {
			auditErr = err
		}
		ev := RevocationEvent{Kind: "revoked", GrantID: item.ID, Network: item.Network, Actor: item.Actor, Target: item.Target, Action: item.Action, Reason: why, Timestamp: now}
		queue = append(queue, pendingRevocationDispatch{ev: ev, hooks: s.collectHooksLocked(ev)})
	}
	revoke(g, reason)
	if IsManagement(g.Action) {
		for _, child := range s.grants {
			if child.DelegationID == g.ID && child.Status == "approved" {
				revoke(child, "delegation_revoked")
			}
		}
	}
	saveErr := s.saveLocked()
	out := *g
	s.mu.Unlock()
	for _, d := range queue {
		dispatchRevocationHooks(d.hooks, d.ev)
	}
	if err := errors.Join(saveErr, auditErr); err != nil {
		return out, fmt.Errorf("PERSIST_FAILED: %w", err)
	}
	return out, nil
}

func (s *Store) ListGrants(target string) []Grant {
	s.mu.Lock()
	defer s.mu.Unlock()
	now := time.Now().UTC()
	out := make([]Grant, 0, len(s.grants))
	for _, g := range s.grants {
		if target != "" && g.Target != target && g.Actor != target {
			continue
		}
		cp := *g
		if (cp.Status == "approved" || cp.Status == "pending" && IsManagement(cp.Action)) && !now.Before(cp.ExpiresAt) {
			cp.Status = "expired"
		}
		out = append(out, cp)
	}
	slices.SortFunc(out, func(a, b Grant) int { return strings.Compare(a.ID, b.ID) })
	return out
}

// CheckGrant enforces target-side authorization on every sensitive action.
func (s *Store) CheckGrant(network, actor, target, action string, now time.Time) (Grant, error) {
	g, _, err := s.CheckGrantWithEpoch(network, actor, target, action, now)
	return g, err
}

// CheckGrantWithEpoch enforces target-side authorization and atomically captures
// the isolation epoch snapshot under the store lock.
func (s *Store) CheckGrantWithEpoch(network, actor, target, action string, now time.Time) (Grant, IsoSnapshot, error) {
	s.mu.Lock()
	if network != s.network {
		s.mu.Unlock()
		return Grant{}, IsoSnapshot{}, errors.New("POLICY_DENIED")
	}
	var dispatches []pendingRevocationDispatch
	var matched *Grant
	for _, g := range s.grants {
		if g.Network == network && g.Actor == actor && g.Target == target && ActionImplies(g.Action, action) {
			if g.Status == "approved" {
				if now.Before(g.ExpiresAt) {
					cp := *g
					matched = &cp
					break
				}
				dispatches = append(dispatches, s.expireGrantLocked(g, now))
			}
		}
	}
	if len(dispatches) > 0 {
		_ = s.saveLocked()
	}
	snap := s.isoSnapshotLocked(actor, target)
	s.mu.Unlock()
	for _, d := range dispatches {
		dispatchRevocationHooks(d.hooks, d.ev)
	}
	if matched != nil {
		return *matched, snap, nil
	}
	return Grant{}, IsoSnapshot{}, errors.New("GRANT_REQUIRED")
}

// VerifyGrant verifies that an exact grantID remains approved, unexpired, and
// free of new global or peer-level isolation events since expectedSnap.
func (s *Store) VerifyGrant(grantID, network, actor, target, action string, expectedSnap IsoSnapshot, now time.Time) (Grant, error) {
	s.mu.Lock()
	if network != s.network {
		s.mu.Unlock()
		return Grant{}, errors.New("POLICY_DENIED")
	}
	if s.globalIsoEpoch != expectedSnap.Global || s.peerIsoEpoch[actor] != expectedSnap.Actor || s.peerIsoEpoch[target] != expectedSnap.Target {
		s.mu.Unlock()
		return Grant{}, errors.New("POLICY_DENIED")
	}
	g, ok := s.grants[grantID]
	if !ok || g.Network != network || g.Actor != actor || g.Target != target || !ActionImplies(g.Action, action) {
		s.mu.Unlock()
		return Grant{}, errors.New("GRANT_REQUIRED")
	}
	if g.Status != "approved" {
		s.mu.Unlock()
		return Grant{}, errors.New("GRANT_REQUIRED")
	}
	if !now.Before(g.ExpiresAt) {
		d := s.expireGrantLocked(g, now)
		_ = s.saveLocked()
		s.mu.Unlock()
		dispatchRevocationHooks(d.hooks, d.ev)
		return Grant{}, errors.New("GRANT_REQUIRED")
	}
	cp := *g
	s.mu.Unlock()
	return cp, nil
}

// AuthorizeCommit serializes final commit execution with grant revocation, expiry,
// and isolation checks under the store lock for exact grantID, generation, and isolation snapshot.
func (s *Store) AuthorizeCommit(grantID, network, actor, target, action string, expectedGen uint64, expectedSnap IsoSnapshot, now time.Time, commitFn func() error) error {
	if commitFn == nil {
		return errors.New("INVALID_ARGUMENT")
	}
	s.mu.Lock()
	if network != s.network {
		s.mu.Unlock()
		return errors.New("POLICY_DENIED")
	}
	if s.globalIsoEpoch != expectedSnap.Global || s.peerIsoEpoch[actor] != expectedSnap.Actor || s.peerIsoEpoch[target] != expectedSnap.Target {
		s.mu.Unlock()
		return errors.New("POLICY_DENIED")
	}
	g, ok := s.grants[grantID]
	if !ok || g.Network != network || g.Actor != actor || g.Target != target || !ActionImplies(g.Action, action) {
		s.mu.Unlock()
		return errors.New("GRANT_REQUIRED")
	}
	if g.Status != "approved" || g.Generation != expectedGen {
		s.mu.Unlock()
		return errors.New("GRANT_REQUIRED")
	}
	if !now.Before(g.ExpiresAt) {
		d := s.expireGrantLocked(g, now)
		_ = s.saveLocked()
		s.mu.Unlock()
		dispatchRevocationHooks(d.hooks, d.ev)
		return errors.New("GRANT_REQUIRED")
	}
	err := commitFn()
	s.mu.Unlock()
	return err
}

// SetMembershipError temporarily freezes writes without overwriting a
// deliberate quorum freeze or persisting a transient read failure.
func (s *Store) SetMembershipError(failed bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.membershipError = failed
}

// An unconfigured single server can start without a peer list. Once a list
// has been used, require an explicit valid list (possibly empty) on recovery.
func (s *Store) CheckPeerFile(present bool) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	if present {
		s.peerFileRequired = true
	}
	return present || !s.peerFileRequired
}

func (s *Store) hasQuorumLocked() bool {
	return s.admin.Quorum && !s.membershipError
}

// SetQuorum controls whether authoritative writes/claims are allowed (false during multi-S partition).
func (s *Store) SetQuorum(ok bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.admin.Quorum = ok
	_ = s.saveLocked()
}

func (s *Store) Admin() AdminState {
	s.mu.Lock()
	defer s.mu.Unlock()
	out := s.admin
	out.Quorum = s.hasQuorumLocked()
	out.OwnerTokenHash = "" // never leak hash in status
	return out
}

func (s *Store) verifyOwnerToken(token string) bool {
	if s.admin.OwnerTokenHash == "" || token == "" {
		return false
	}
	got := HashToken(token)
	return subtle.ConstantTimeCompare([]byte(got), []byte(s.admin.OwnerTokenHash)) == 1
}

// ClaimR enforces at most ONE active R per network. Concurrent claims succeed at most once.
func (s *Store) ClaimR(actor, ownerToken, opID string) (AdminState, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if !s.hasQuorumLocked() {
		_ = s.recordAudit(actor, s.network, "claim_r", "none", "QUORUM_UNAVAILABLE", opID, "partition")
		return AdminState{}, errors.New("QUORUM_UNAVAILABLE")
	}
	if s.roleOfLocked(actor) != "client" {
		return AdminState{}, errors.New("POLICY_DENIED")
	}
	if !s.verifyOwnerToken(ownerToken) {
		_ = s.recordAudit(actor, s.network, "claim_r", "none", "POLICY_DENIED", opID, "invalid owner token")
		return AdminState{}, errors.New("POLICY_DENIED")
	}
	if s.admin.CurrentR != "" {
		_ = s.recordAudit(actor, s.network, "claim_r", "none", "ALREADY_CLAIMED", opID, "existing R="+s.admin.CurrentR)
		return AdminState{}, errors.New("ALREADY_CLAIMED")
	}
	prevAdmin := s.admin
	prevSeq := s.nextSeq
	s.admin.CurrentR = actor
	s.admin.Generation++
	s.nextSeq++
	if err := s.saveDecisionLocked(AuditEntry{Actor: actor, Target: s.network, Action: "claim_r", GrantSource: "owner-auth", OperationID: opID}); err != nil {
		s.admin = prevAdmin
		s.nextSeq = prevSeq
		return AdminState{}, fmt.Errorf("PERSIST_FAILED: %w", err)
	}
	out := s.admin
	out.OwnerTokenHash = ""
	return out, nil
}

// HandoverR transfers R from current R (or audited owner recovery) to newR, invalidating old generation.
func (s *Store) HandoverR(actor, newR, ownerToken, reason, opID string) (AdminState, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if !s.hasQuorumLocked() {
		_ = s.recordAudit(actor, newR, "handover_r", "none", "QUORUM_UNAVAILABLE", opID, "partition")
		return AdminState{}, errors.New("QUORUM_UNAVAILABLE")
	}
	if newR == "" || s.roleOfLocked(newR) != "client" || newR == s.admin.CurrentR {
		return AdminState{}, errors.New("INVALID_ARGUMENT")
	}
	authorized := (actor != "" && actor == s.admin.CurrentR) || s.verifyOwnerToken(ownerToken)
	if !authorized {
		_ = s.recordAudit(actor, newR, "handover_r", "none", "POLICY_DENIED", opID, "unauthorized handover")
		return AdminState{}, errors.New("POLICY_DENIED")
	}
	prevAdmin := s.admin
	prevSeq := s.nextSeq
	oldR := s.admin.CurrentR
	s.admin.CurrentR = newR
	s.admin.Generation++
	s.nextSeq++
	if err := s.saveDecisionLocked(AuditEntry{Actor: actor, Target: newR, Action: "handover_r", GrantSource: "r-gen", OperationID: opID, Reason: "from=" + oldR + " " + reason}); err != nil {
		s.admin = prevAdmin
		s.nextSeq = prevSeq
		return AdminState{}, fmt.Errorf("PERSIST_FAILED: %w", err)
	}
	out := s.admin
	out.OwnerTokenHash = ""
	return out, nil
}

// AcquireLease serializes authoritative writes per target resource.
func (s *Store) AcquireLease(resource, holder string, ttl time.Duration, opID string) (Lease, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if !s.hasQuorumLocked() {
		_ = s.recordAudit(holder, resource, "acquire_lease", "none", "QUORUM_UNAVAILABLE", opID, "partition")
		return Lease{}, errors.New("QUORUM_UNAVAILABLE")
	}
	if resource == "" || holder == "" {
		return Lease{}, errors.New("INVALID_ARGUMENT")
	}
	if ttl <= 0 {
		ttl = 30 * time.Second
	}
	now := time.Now().UTC()
	if cur, ok := s.leases[resource]; ok && now.Before(cur.ExpiresAt) && cur.Holder != holder {
		_ = s.recordAudit(holder, resource, "acquire_lease", "none", "BUSY", opID, "held by "+cur.Holder)
		return Lease{}, errors.New("BUSY")
	}
	var prevLease Lease
	prevPtr, hadLease := s.leases[resource]
	if hadLease && prevPtr != nil {
		prevLease = *prevPtr
	}
	prevGen := s.leaseGen[resource]
	prevSeq := s.nextSeq
	s.leaseGen[resource]++
	s.nextSeq++
	l := &Lease{
		Resource:   resource,
		Holder:     holder,
		Generation: s.leaseGen[resource],
		ExpiresAt:  now.Add(ttl),
	}
	s.leases[resource] = l
	if err := s.saveDecisionLocked(AuditEntry{Actor: holder, Target: resource, Action: "acquire_lease", GrantSource: "quorum", OperationID: opID}); err != nil {
		if hadLease && prevPtr != nil {
			cp := prevLease
			s.leases[resource] = &cp
		} else {
			delete(s.leases, resource)
		}
		if prevGen == 0 {
			delete(s.leaseGen, resource)
		} else {
			s.leaseGen[resource] = prevGen
		}
		s.nextSeq = prevSeq
		return Lease{}, fmt.Errorf("PERSIST_FAILED: %w", err)
	}
	return *l, nil
}

// TakeoverLease allows active R to explicitly take over a resource lease with audit reason.
func (s *Store) TakeoverLease(resource, actorR string, rGen uint64, reason string, ttl time.Duration, opID string) (Lease, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if !s.hasQuorumLocked() {
		return Lease{}, errors.New("QUORUM_UNAVAILABLE")
	}
	if actorR == "" || actorR != s.admin.CurrentR || rGen != s.admin.Generation {
		_ = s.recordAudit(actorR, resource, "takeover_lease", "none", "STALE_GENERATION", opID, reason)
		return Lease{}, errors.New("STALE_GENERATION")
	}
	if ttl <= 0 {
		ttl = 30 * time.Second
	}
	var prevLease Lease
	prevPtr, hadLease := s.leases[resource]
	if hadLease && prevPtr != nil {
		prevLease = *prevPtr
	}
	prevGen := s.leaseGen[resource]
	prevSeq := s.nextSeq
	s.leaseGen[resource]++
	s.nextSeq++
	l := &Lease{
		Resource:   resource,
		Holder:     actorR,
		Generation: s.leaseGen[resource],
		ExpiresAt:  time.Now().UTC().Add(ttl),
		Reason:     reason,
	}
	s.leases[resource] = l
	if err := s.saveDecisionLocked(AuditEntry{Actor: actorR, Target: resource, Action: "takeover_lease", GrantSource: "R", OperationID: opID, Reason: reason}); err != nil {
		if hadLease && prevPtr != nil {
			cp := prevLease
			s.leases[resource] = &cp
		} else {
			delete(s.leases, resource)
		}
		if prevGen == 0 {
			delete(s.leaseGen, resource)
		} else {
			s.leaseGen[resource] = prevGen
		}
		s.nextSeq = prevSeq
		return Lease{}, fmt.Errorf("PERSIST_FAILED: %w", err)
	}
	return *l, nil
}

// WriteResource applies an authoritative write only if quorum holds, holder, generation, lease expiry, and opID are valid.
func (s *Store) WriteResource(resource, holder string, generation uint64, opID, value string) (replayed bool, err error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if opID == "" {
		return false, errors.New("INVALID_ARGUMENT")
	}
	if s.appliedOps[opID] {
		return true, nil
	}
	if !s.hasQuorumLocked() {
		_ = s.recordAudit(holder, resource, "write", "none", "QUORUM_UNAVAILABLE", opID, "partition")
		return false, errors.New("QUORUM_UNAVAILABLE")
	}
	l, ok := s.leases[resource]
	if !ok || l == nil || !time.Now().UTC().Before(l.ExpiresAt) {
		_ = s.recordAudit(holder, resource, "write", "none", "POLICY_DENIED", opID, "no active lease")
		return false, errors.New("POLICY_DENIED")
	}
	if l.Holder != holder || l.Generation != generation {
		_ = s.recordAudit(holder, resource, "write", "none", "STALE_GENERATION", opID, "stale holder or generation")
		return false, errors.New("STALE_GENERATION")
	}
	prevVal, hadVal := s.resourceData[resource]
	prevSeq := s.nextSeq
	s.resourceData[resource] = value
	s.appliedOps[opID] = true
	s.nextSeq++
	if err := s.saveDecisionLocked(AuditEntry{Actor: holder, Target: resource, Action: "write", GrantSource: "lease", OperationID: opID}); err != nil {
		if hadVal {
			s.resourceData[resource] = prevVal
		} else {
			delete(s.resourceData, resource)
		}
		delete(s.appliedOps, opID)
		s.nextSeq = prevSeq
		return false, fmt.Errorf("PERSIST_FAILED: %w", err)
	}
	return false, nil
}

func (s *Store) ReadResource(resource string) string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.resourceData[resource]
}

// CompareSnapshots compares two replication snapshots chronologically by (Admin.Generation, NextSeq).
func CompareSnapshots(a, b ReplicationSnapshot) int {
	if a.Admin.Generation != b.Admin.Generation {
		if a.Admin.Generation < b.Admin.Generation {
			return -1
		}
		return 1
	}
	if a.NextSeq != b.NextSeq {
		if a.NextSeq < b.NextSeq {
			return -1
		}
		return 1
	}
	return 0
}

// SameAuthority compares the replicated decision, excluding local quorum,
// owner credentials and the locally learned device role cache.
func SameAuthority(a, b ReplicationSnapshot) bool {
	return CompareSnapshots(a, b) == 0 && a.Network == b.Network &&
		a.Admin.Network == b.Admin.Network && a.Admin.CurrentR == b.Admin.CurrentR &&
		maps.Equal(a.LeaseGen, b.LeaseGen) && maps.Equal(a.AppliedOps, b.AppliedOps) &&
		maps.Equal(a.ResourceData, b.ResourceData) &&
		maps.EqualFunc(a.Leases, b.Leases, func(x, y *Lease) bool {
			return x != nil && y != nil && x.Resource == y.Resource && x.Holder == y.Holder &&
				x.Generation == y.Generation && x.ExpiresAt.Equal(y.ExpiresAt) && x.Reason == y.Reason
		})
}

func (s *Store) exportSnapshotLocked() ReplicationSnapshot {
	leases := make(map[string]*Lease, len(s.leases))
	for k, v := range s.leases {
		if v != nil {
			cp := *v
			leases[k] = &cp
		}
	}
	return ReplicationSnapshot{
		Network:      s.network,
		Admin:        s.admin,
		Leases:       leases,
		LeaseGen:     maps.Clone(s.leaseGen),
		AppliedOps:   maps.Clone(s.appliedOps),
		ResourceData: maps.Clone(s.resourceData),
		DeviceRoles:  maps.Clone(s.deviceRoles),
		NextSeq:      s.nextSeq,
	}
}

// ExportSnapshot returns a deep copy of the authoritative coordinator state for replication.
func (s *Store) ExportSnapshot() ReplicationSnapshot {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.exportSnapshotLocked()
}

// ApplySnapshot applies a replicated coordinator snapshot when force is true or when snap
// is strictly newer than local state, preserving local quorum and credentials.
func (s *Store) ApplySnapshot(snap ReplicationSnapshot, force bool) (bool, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.applySnapshotLocked(snap, force, nil)
}

func (s *Store) applySnapshotLocked(snap ReplicationSnapshot, force bool, decision *AuditEntry) (bool, error) {
	if snap.Network != s.network || snap.Admin.Network != s.network {
		return false, errors.New("POLICY_DENIED")
	}
	cur := s.exportSnapshotLocked()
	if !force && CompareSnapshots(snap, cur) <= 0 {
		if SameAuthority(snap, cur) {
			return false, nil // idempotent replay, already persisted
		}
		return false, errors.New("STALE_GENERATION")
	}
	prevAdmin := s.admin
	prevLeases := s.leases
	prevLeaseGen := s.leaseGen
	prevAppliedOps := s.appliedOps
	prevResourceData := s.resourceData
	prevDeviceRoles := s.deviceRoles
	prevNextSeq := s.nextSeq

	nextAdmin := snap.Admin
	nextAdmin.OwnerTokenHash = prevAdmin.OwnerTokenHash
	nextAdmin.Quorum = prevAdmin.Quorum

	nextLeases := make(map[string]*Lease, len(snap.Leases))
	for k, v := range snap.Leases {
		if v != nil {
			cp := *v
			nextLeases[k] = &cp
		}
	}
	nextLeaseGen := maps.Clone(snap.LeaseGen)
	if nextLeaseGen == nil {
		nextLeaseGen = map[string]uint64{}
	}
	nextAppliedOps := maps.Clone(snap.AppliedOps)
	if nextAppliedOps == nil {
		nextAppliedOps = map[string]bool{}
	}
	nextResourceData := maps.Clone(snap.ResourceData)
	if nextResourceData == nil {
		nextResourceData = map[string]string{}
	}
	nextRoles := maps.Clone(s.deviceRoles)
	if nextRoles == nil {
		nextRoles = map[string]string{}
	}
	for dev, role := range snap.DeviceRoles {
		if role == "server" || role == "client" {
			nextRoles[dev] = role
		}
	}

	s.admin = nextAdmin
	s.leases = nextLeases
	s.leaseGen = nextLeaseGen
	s.appliedOps = nextAppliedOps
	s.resourceData = nextResourceData
	s.deviceRoles = nextRoles
	s.nextSeq = snap.NextSeq

	prevPrepared := s.prepared
	s.prepared = nil
	var err error
	if decision != nil {
		err = s.saveDecisionLocked(*decision)
	} else {
		err = s.saveLocked()
	}
	if err != nil {
		s.prepared = prevPrepared
		s.admin = prevAdmin
		s.leases = prevLeases
		s.leaseGen = prevLeaseGen
		s.appliedOps = prevAppliedOps
		s.resourceData = prevResourceData
		s.deviceRoles = prevDeviceRoles
		s.nextSeq = prevNextSeq
		return false, fmt.Errorf("PERSIST_FAILED: %w", err)
	}
	return true, nil
}
