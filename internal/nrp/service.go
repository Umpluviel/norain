package nrp

import (
	"context"
	"crypto/sha256"
	"crypto/tls"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"norain.local/norain/internal/control"
	"norain.local/norain/internal/transfer"
)

// transferControlTimeout optionally caps how long Call waits for a synchronous
// transfer RPC reply. Zero disables the short control cutoff so multi-GiB
// transfers are governed by data-channel idle timeouts and cancellation.
var transferControlTimeout time.Duration

func isLongTransferAction(action string) bool {
	return action == "transfer_enqueue" || action == "transfer_send" || action == "transfer_get" || action == "transfer_put" ||
		action == "transfer_resume" || action == "transfer_query"
}

type Address struct {
	Device string `json:"device"`
	Host   string `json:"host,omitempty"`
	Port   int    `json:"port"`
}

func ParseAddress(text string) (Address, error) {
	device, hp, ok := strings.Cut(text, "@")
	if !ok || !ValidDeviceID(device) {
		return Address{}, errors.New("INVALID_ARGUMENT")
	}
	host := Host
	portStr := hp
	if strings.Contains(hp, ":") {
		var err error
		host, portStr, err = net.SplitHostPort(hp)
		if err != nil || host == "" {
			return Address{}, errors.New("INVALID_ARGUMENT")
		}
	}
	port, err := strconv.Atoi(portStr)
	if err != nil || port < 1 || port > 65535 {
		return Address{}, errors.New("INVALID_ARGUMENT")
	}
	return Address{Device: device, Host: host, Port: port}, nil
}

func Local(n *Node) (Address, error) {
	var address Address
	b, err := os.ReadFile(filepath.Join(n.Home, "runtime.json"))
	if err != nil || json.Unmarshal(b, &address) != nil || address.Device != n.Device || address.Port < 1 || address.Port > 65535 {
		return Address{}, errors.New("NOT_RUNNING")
	}
	if ip := net.ParseIP(address.Host); ip != nil && ip.IsUnspecified() {
		if ip.To4() != nil {
			address.Host = Host
		} else {
			address.Host = "::1"
		}
	}
	return address, nil
}

// finishFrames is used only after the final application frame of a dedicated
// connection. TLS Close alone sends our alert and closes TCP with the peer's
// alert potentially unread. That can reset the socket on either platform.
// Neither EOF nor an alert is a substitute for the verified application frame.
func finishFrames(conn *tls.Conn) {
	if conn == nil {
		return
	} // A fully staged file can enter local finalization without a stream.
	const grace = 300 * time.Millisecond
	// crypto/tls sets its own write timeout for close_notify. Also bound the
	// underlying transport, including when the peer never reads our alert.
	timer := time.AfterFunc(grace, func() { _ = conn.NetConn().Close() })
	defer timer.Stop()
	if conn.SetReadDeadline(time.Now().Add(grace)) != nil || conn.CloseWrite() != nil {
		return
	}
	var extra [1]byte
	_, _ = conn.Read(extra[:]) // consume the peer alert, never drain unbounded input
}

func Call(n *Node, address Address, request Object) (Object, error) {
	if !ValidDeviceID(address.Device) || address.Port < 1 || address.Port > 65535 {
		return nil, errors.New("INVALID_ARGUMENT")
	}
	conn, err := n.DialHost(address.Device, address.Host, address.Port)
	if err != nil {
		var certErr *tls.CertificateVerificationError
		if errors.As(err, &certErr) {
			return nil, errors.New("IDENTITY_MISMATCH")
		}
		return nil, errors.New("TARGET_UNAVAILABLE")
	}
	defer conn.Close()
	return callOnConn(n, address, request, conn)
}

func callOnConn(n *Node, address Address, request Object, conn net.Conn) (Object, error) {
	var err error
	action, _ := request["action"].(string)
	longTransfer := isLongTransferAction(action)
	msg := Object{"network": n.Network, "version": 1, "operation_id": ID()}
	for k, v := range request {
		if _, reserved := msg[k]; !reserved {
			msg[k] = v
		}
	}
	if longTransfer {
		// Only the small control frame uses the normal RPC write budget.
		// A blocked or partial request is not a lost transfer reply.
		if err := conn.SetWriteDeadline(time.Now().Add(10 * time.Second)); err != nil {
			return nil, err
		}
	}
	if err = Send(conn, msg); err != nil {
		return nil, err
	}
	if longTransfer {
		// The operation can now have taken effect. By default a long transfer
		// has no short reply cutoff; the data stream has its own idle deadline.
		var deadline time.Time
		if transferControlTimeout > 0 {
			deadline = time.Now().Add(transferControlTimeout)
		}
		if err := conn.SetReadDeadline(deadline); err != nil {
			return nil, errors.New("RESULT_UNKNOWN")
		}
	}
	reply, err := Receive(conn)
	if err != nil {
		if longTransfer {
			var netErr net.Error
			if errors.Is(err, os.ErrDeadlineExceeded) || (errors.As(err, &netErr) && netErr.Timeout()) {
				return nil, errors.New("RESULT_UNKNOWN")
			}
		}
		return nil, errors.New("CHANNEL_FAILED")
	}
	if reply["operation_id"] != msg["operation_id"] || reply["device"] != address.Device || reply["version"] != float64(1) {
		return nil, errors.New("INCOMPATIBLE")
	}
	if c, ok := conn.(*tls.Conn); ok {
		finishFrames(c)
	}
	if code, ok := reply["error"].(string); ok {
		if strings.HasPrefix(code, "PERSIST_FAILED") {
			return nil, errors.New("PERSIST_FAILED")
		}
		switch code {
		case "POLICY_DENIED", "GRANT_REQUIRED", "TARGET_UNAVAILABLE", "TARGET_EXISTS", "PATH_ESCAPE", "SYMLINK_ESCAPE", "IDENTITY_MISMATCH", "INCOMPATIBLE", "UNSUPPORTED", "INVALID_ARGUMENT", "CHANNEL_FAILED", "BUSY", "INTEGRITY_MISMATCH", "QUORUM_UNAVAILABLE", "ALREADY_CLAIMED", "STALE_GENERATION", "RESULT_UNKNOWN", "CONTROL_TIMEOUT", "CANCELLED", "PAUSED", "INVALID_STATE", "IO_FAILED", "DISK_FULL", "PERSIST_FAILED":
			return nil, errors.New(code)
		}
		return nil, errors.New("CHANNEL_FAILED")
	}
	return reply, nil
}

type record struct {
	address Address
	expires time.Time
}
type activeTransfer struct {
	cancel context.CancelFunc
	reason atomic.Value // string: "cancelled", "paused", "revoked"
	done   chan struct{}
}

type Service struct {
	tcpExit         *tcpExit
	udpExit         *tcpExit
	ipHandler       func(context.Context, string, net.Conn)
	ipSlots         chan struct{}
	muxActive       atomic.Int32
	disableRelay    bool
	ctx             context.Context
	settings        Settings
	healthOnly      bool
	node            *Node
	address         Address
	mu              sync.Mutex
	coordMu         sync.Mutex
	records         map[string]record
	locators        map[string]Address
	probedStatic    map[string]bool
	relayBytes      atomic.Uint64
	isolated        atomic.Bool
	store           *control.Store
	signals         []SignalEvent
	activeTargets   map[string]struct{}
	transferMu      sync.Mutex
	incoming        map[string]transfer.TaskState
	activeTransfers map[string]*activeTransfer
	transferWG      sync.WaitGroup
}

func (s *Service) serviceContext() context.Context {
	if s.ctx != nil {
		return s.ctx
	}
	return context.Background()
}

func (s *Service) registerActiveTransfer(taskID string, cancel context.CancelFunc) *activeTransfer {
	at := &activeTransfer{cancel: cancel, done: make(chan struct{})}
	s.transferMu.Lock()
	if s.activeTransfers == nil {
		s.activeTransfers = map[string]*activeTransfer{}
	}
	s.activeTransfers[taskID] = at
	s.transferMu.Unlock()
	return at
}

func (s *Service) tryRegisterActiveTransfer(taskID string, cancel context.CancelFunc) (*activeTransfer, bool) {
	s.transferMu.Lock()
	defer s.transferMu.Unlock()
	if s.activeTransfers == nil {
		s.activeTransfers = map[string]*activeTransfer{}
	}
	if _, exists := s.activeTransfers[taskID]; exists {
		return nil, false
	}
	at := &activeTransfer{cancel: cancel, done: make(chan struct{})}
	s.activeTransfers[taskID] = at
	return at, true
}

func (s *Service) unregisterActiveTransfer(taskID string, at *activeTransfer) {
	s.transferMu.Lock()
	if cur, ok := s.activeTransfers[taskID]; ok && (at == nil || cur == at) {
		delete(s.activeTransfers, taskID)
	}
	s.transferMu.Unlock()
}

func (s *Service) cancelActiveTransfer(taskID, reason string) (*activeTransfer, bool) {
	s.transferMu.Lock()
	at, ok := s.activeTransfers[taskID]
	s.transferMu.Unlock()
	if !ok {
		return nil, false
	}
	if reason != "" {
		at.reason.Store(reason)
	}
	at.cancel()
	return at, true
}

func (s *Service) acquireTarget(path string) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.activeTargets == nil {
		s.activeTargets = map[string]struct{}{}
	}
	if _, busy := s.activeTargets[path]; busy {
		return false
	}
	s.activeTargets[path] = struct{}{}
	return true
}

func (s *Service) releaseTarget(path string) {
	s.mu.Lock()
	delete(s.activeTargets, path)
	s.mu.Unlock()
}

func (s *Service) active() []Address {
	var members map[string]IssuedDevice
	if s.node != nil && s.node.IsServer() && s.node.Coordinator != "" {
		st, e := s.node.roster()
		if e != nil {
			return []Address{}
		}
		members = st.Devices
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	var list = []Address{}
	for name, r := range s.records {
		if time.Now().Before(r.expires) {
			if members != nil {
				member, ok := members[name]
				if !ok || member.RemovedAt != nil {
					continue
				}
			}
			list = append(list, r.address)
		}
	}
	slices.SortFunc(list, func(a, b Address) int { return strings.Compare(a.Device, b.Device) })
	return list
}
func (s *Service) servers() []Address {
	s.mu.Lock()
	defer s.mu.Unlock()
	list := []Address{}
	for _, a := range s.locators {
		list = append(list, a)
	}
	slices.SortFunc(list, func(a, b Address) int { return strings.Compare(a.Device, b.Device) })
	return list
}
func (s *Service) register(addr Address) (Object, error) {
	if slices.Contains(s.settings.Blocked, addr.Device) {
		return nil, errors.New("POLICY_DENIED")
	}
	host := s.address.Host
	if host == "" {
		host = Host
	}
	return Call(s.node, addr, Object{"action": "register", "host": host, "port": s.address.Port})
}

func isValidPeerHost(h string) bool {
	if h == "" || len(h) > 255 || strings.ContainsAny(h, " \t\r\n/\\") {
		return false
	}
	return true
}

func (s *Service) process(peer, remoteHost, peerRole string, r Object) (Object, error) {
	return s.processAuthenticated(peer, remoteHost, peerRole, "", r)
}
func (s *Service) processAuthenticated(peer, remoteHost, peerRole, fingerprint string, r Object) (Object, error) {
	action, _ := r["action"].(string)
	self := peer == s.node.Device
	server := s.node.IsServer()
	if r["network"] != s.node.Network || r["version"] != float64(1) {
		return nil, errors.New("INCOMPATIBLE")
	}
	if s.healthOnly && (!self || action != "status") || slices.Contains(s.settings.Blocked, peer) {
		return nil, errors.New("POLICY_DENIED")
	}
	switch action {
	case "observed_address":
		if !server || self || peerRole != "client" || s.isolated.Load() {
			return nil, errors.New("POLICY_DENIED")
		}
		return Object{"observed_source": remoteHost}, nil
	case "tcp_exit_check":
		if !server || self || peerRole != "client" || len(r) != 4 || s.isolated.Load() || s.tcpExit == nil || s.tcpExit.clients[peer] == nil {
			return nil, errors.New("POLICY_DENIED")
		}
		if _, err := s.store.CheckGrant(s.node.Network, peer, s.node.Device, "tcp_connect", time.Now()); err != nil {
			return nil, err
		}
		return Object{"authorized": true}, nil
	case "exit_capabilities":
		if !server || peerRole != "client" || s.isolated.Load() || len(r) != 4 {
			return nil, errors.New("POLICY_DENIED")
		}
		return s.exitFeatures(), nil
	case "status":
		status := Object{"state": "running", "role": s.node.RoleName(), "tls": "TLS1.3", "capabilities": []string{"status", "directory-v1", "relay-e2e-v1", "grants-v1", "transfer-v1", "signal-v1", "tcp-connect-v1"}, "port": s.address.Port, "relay_bytes": s.relayBytes.Load(), "isolated": s.isolated.Load()}
		if self {
			status["tcp_exit"] = s.tcpExitStatus()
			status["udp_exit"] = s.exitStatus(s.udpExit, "udp_connect")
			status["quic_sessions"] = s.muxActive.Load()
		}
		status["relay_enabled"] = server && !s.disableRelay && !s.healthOnly && !s.isolated.Load()
		return status, nil
	case "signal_recv":
		if s.isolated.Load() {
			return nil, errors.New("POLICY_DENIED")
		}
		name, _ := r["name"].(string)
		payload, _ := r["payload"].(string)
		if !ValidSignalName(name) || len(payload) > 8192 {
			return nil, errors.New("INVALID_ARGUMENT")
		}
		ev := SignalEvent{
			ID:         ID(),
			From:       peer,
			To:         s.node.Device,
			Name:       name,
			Payload:    payload,
			ReceivedAt: time.Now().UTC(),
		}
		s.recordSignal(ev)
		return Object{"accepted": true, "signal": ev}, nil
	case "file_write_check":
		if s.isolated.Load() {
			return nil, errors.New("POLICY_DENIED")
		}
		if _, err := s.store.CheckGrant(s.node.Network, peer, s.node.Device, "file_write", time.Now()); err != nil {
			return nil, err
		}
		return Object{"authorized": true}, nil
	case "grant_submit":
		if s.isolated.Load() {
			return nil, errors.New("POLICY_DENIED")
		}
		grantAction, _ := r["grant_action"].(string)
		ttlF, _ := r["ttl_seconds"].(float64)
		opID, _ := r["operation_id"].(string)
		if control.IsManagement(grantAction) {
			if !server || peerRole != "client" || s.node.Coordinator != s.node.Device || ttlF != float64(int(ttlF)) {
				return nil, errors.New("POLICY_DENIED")
			}
			st, err := s.node.roster()
			if err != nil || !currentMember(st, peer, fingerprint, "client") {
				return nil, errors.New("POLICY_DENIED")
			}
		}
		g, err := s.store.SubmitBoundRequest(s.node.Network, peer, s.node.Device, grantAction, int(ttlF), opID, fingerprint)
		if err != nil {
			return nil, err
		}
		return Object{"grant": g}, nil
	case "permission_status":
		if self || s.isolated.Load() {
			return nil, errors.New("POLICY_DENIED")
		}
		return s.permissionPage(peer, "", r), nil
	case "manage":
		if !server || self || peerRole != "client" || s.isolated.Load() || s.node.Coordinator != s.node.Device {
			return nil, errors.New("POLICY_DENIED")
		}
		return s.manage(peer, fingerprint, r)
	case "member_check":
		id, _ := r["target"].(string)
		fp, _ := r["fingerprint"].(string)
		if !server || s.isolated.Load() || peerRole != "client" || !ValidDeviceID(id) || len(fp) != 64 || len(r) != 6 {
			return nil, errors.New("POLICY_DENIED")
		}
		st, e := s.node.roster()
		if e != nil || !currentMember(st, id, fp, "client") {
			return nil, errors.New("POLICY_DENIED")
		}
		return Object{"active": true, "target": id, "fingerprint": fp}, nil
	case "register":
		if !server || peer == s.node.Device || !ValidDeviceID(peer) {
			return nil, errors.New("POLICY_DENIED")
		}
		port, ok := r["port"].(float64)
		if !ok || port < 1 || port > 65535 || port != float64(int(port)) {
			return nil, errors.New("INVALID_ARGUMENT")
		}
		host, _ := r["host"].(string)
		host = strings.TrimSpace(host)
		if host == "" || host == "0.0.0.0" || host == "::" {
			host = strings.TrimSpace(remoteHost)
		}
		if host == "" {
			host = Host
		}
		if !isValidPeerHost(host) {
			return nil, errors.New("INVALID_ARGUMENT")
		}
		addr := Address{Device: peer, Host: host, Port: int(port)}
		// The certificate on the callback must match the registering peer.
		if _, err := Call(s.node, addr, Object{"action": "status"}); err != nil {
			return nil, err
		}
		s.mu.Lock()
		s.records[peer] = record{addr, time.Now().Add(time.Duration(s.settings.TTL) * time.Second)}
		s.mu.Unlock()
		return Object{"registered": peer, "host": host, "port": int(port), "ttl_seconds": s.settings.TTL}, nil
	case "lookup":
		if !server {
			return nil, errors.New("POLICY_DENIED")
		}
		entries := s.active()
		allowed := self
		for _, a := range entries {
			if a.Device == peer {
				allowed = true
			}
		}
		if allowed {
			for _, a := range entries {
				if a.Device == r["target"] {
					host := a.Host
					if host == "" {
						host = Host
					}
					return Object{"target": a.Device, "host": host, "port": a.Port}, nil
				}
			}
		}
		return nil, errors.New("TARGET_UNAVAILABLE")
	case "authority_snapshot":
		if !server || peerRole != "server" {
			return nil, errors.New("POLICY_DENIED")
		}
		if _, err := s.readAuthorityPeers(); err != nil || s.isolated.Load() {
			return nil, errors.New("QUORUM_UNAVAILABLE")
		}
		snapObj, err := snapshotToObject(s.store.ExportSnapshot())
		if err != nil {
			return nil, err
		}
		return Object{"snapshot": snapObj, "committed": true, "role": s.node.RoleName(), "isolated": s.isolated.Load()}, nil
	case "authority_prepare", "authority_replicate":
		if !server || peerRole != "server" || self {
			return nil, errors.New("POLICY_DENIED")
		}
		if _, err := s.readAuthorityPeers(); err != nil || s.isolated.Load() {
			return nil, errors.New("QUORUM_UNAVAILABLE")
		}
		rawSnap, ok := r["snapshot"]
		if !ok {
			return nil, errors.New("INVALID_ARGUMENT")
		}
		snap, err := objectToSnapshot(rawSnap)
		if err != nil {
			return nil, errors.New("INVALID_ARGUMENT")
		}
		if action == "authority_prepare" {
			if err := s.store.PrepareAuthority(snap); err != nil {
				return nil, err
			}
			return Object{"prepared": true, "generation": snap.Admin.Generation, "next_seq": snap.NextSeq}, nil
		}
		if r["committed"] != true {
			return nil, errors.New("INCOMPATIBLE")
		}
		applied, err := s.store.ApplySnapshot(snap, false)
		if err != nil {
			return nil, err
		}
		return Object{"replicated": true, "applied": applied, "already_current": !applied, "generation": snap.Admin.Generation, "next_seq": snap.NextSeq}, nil
	case "authority_admin_status", "authority_admin_claim", "authority_admin_handover", "authority_admin_lease", "authority_admin_takeover", "authority_admin_write":
		if !server {
			return nil, errors.New("POLICY_DENIED")
		}
		actor, actorRole, err := s.resolveCoordinatorActor(peer, peerRole, r)
		if err != nil {
			return nil, err
		}
		adminAction := strings.TrimPrefix(action, "authority_")
		return s.handleCoordinatorAdmin(adminAction, actor, actorRole, r)
	case "transfer_receipt":
		return s.handleTransferReceipt(peer, r)
	}
	if !self {
		return nil, errors.New("POLICY_DENIED")
	}
	var limit int
	if value, ok := r["limit_mbps"]; ok {
		rate, ok := value.(float64)
		if !ok || rate < 0 || rate > 100000 || rate != float64(int(rate)) {
			return nil, errors.New("INVALID_ARGUMENT")
		}
		limit = int(rate)
	}
	switch action {
	case "stop":
		return Object{"state": "stopping"}, nil
	case "connect":
		locator, _ := r["locator"].(string)
		a, err := ParseAddress(locator)
		if err != nil || server || a.Device == s.node.Device || !ValidDeviceID(a.Device) {
			return nil, errors.New("INVALID_ARGUMENT")
		}
		reply, err := s.register(a)
		if err != nil {
			return nil, err
		}
		s.mu.Lock()
		s.locators[a.Device] = a
		s.mu.Unlock()
		return Object{"registered": s.node.Device, "locator": a.Device, "ttl_seconds": reply["ttl_seconds"]}, nil
	case "peers":
		return Object{"clients": s.active(), "locators": s.servers()}, nil
	case "tcp_exit_lookup":
		target, _ := r["target"].(string)
		if server || s.isolated.Load() || slices.Contains(s.settings.Blocked, target) {
			return nil, errors.New("POLICY_DENIED")
		}
		for _, a := range s.servers() {
			if a.Device == target {
				return Object{"target": target, "host": a.Host, "port": a.Port}, nil
			}
		}
		// An explicitly configured endpoint also supports NAT clients that
		// cannot accept the directory registration callback. This supplies
		// location only: every exit stream still verifies the server's name,
		// role and current grant. No discovery or relay fallback is involved.
		peers, err := s.node.ReadStaticPeers()
		if err != nil {
			return nil, err
		}
		for _, a := range peers {
			if a.Device == target {
				return Object{"target": target, "host": a.Host, "port": a.Port}, nil
			}
		}
		return nil, errors.New("TARGET_UNAVAILABLE")
	case "manage_send", "permission_status_send":
		return s.sendManagement(r)
	case "request_send":
		target, _ := r["target"].(string)
		grantAction, _ := r["grant_action"].(string)
		ttlF, _ := r["ttl_seconds"].(float64)
		if !ValidDeviceID(target) || target == peer {
			return nil, errors.New("INVALID_ARGUMENT")
		}
		directAddr, relayAddr, hasDirect, hasRelay := s.locateTarget(target)
		reqObj := Object{"action": "grant_submit", "grant_action": grantAction, "ttl_seconds": int(ttlF)}
		if hasDirect {
			if rep, err := Call(s.node, directAddr, reqObj); err == nil {
				return rep, nil
			}
		}
		if hasRelay {
			return CallViaRelay(s.node, relayAddr, target, reqObj)
		}
		return nil, errors.New("TARGET_UNAVAILABLE")
	case "requests_list":
		if _, paged := r["after"]; paged {
			return s.permissionPage("", "", r), nil
		}
		return Object{"grants": s.store.ListGrants("")}, nil
	case "grant_approve":
		if server && s.node.Coordinator == s.node.Device {
			if e := s.reconcileMembershipGrants(); e != nil {
				return nil, e
			}
		}
		id, _ := r["id"].(string)
		opID, _ := r["operation_id"].(string)
		g, err := s.store.Approve(id, s.node.Device, opID)
		if err != nil {
			return nil, err
		}
		return Object{"grant": g}, nil
	case "grant_deny":
		id, _ := r["id"].(string)
		reason, _ := r["reason"].(string)
		opID, _ := r["operation_id"].(string)
		g, err := s.store.Deny(id, s.node.Device, reason, opID)
		if err != nil {
			return nil, err
		}
		return Object{"grant": g}, nil
	case "grant_renew":
		id, _ := r["id"].(string)
		ttl, _ := r["ttl_seconds"].(float64)
		op, _ := r["operation_id"].(string)
		if ttl != float64(int(ttl)) {
			return nil, errors.New("INVALID_ARGUMENT")
		}
		g, err := s.store.RenewApproved(id, s.node.Device, int(ttl), op)
		if err != nil {
			return nil, err
		}
		return Object{"grant": g}, nil
	case "grant_revoke":
		id, _ := r["id"].(string)
		reason, _ := r["reason"].(string)
		opID, _ := r["operation_id"].(string)
		g, err := s.store.Revoke(id, s.node.Device, reason, opID)
		if err != nil {
			return nil, err
		}
		return Object{"grant": g}, nil
	case "transfer_enqueue":
		target, _ := r["target"].(string)
		mode, _ := r["path"].(string)
		raw, _ := r["paths"].([]any)
		if !ValidDeviceID(target) || target == peer || !slices.Contains([]string{"direct", "auto", "relay"}, mode) {
			return nil, errors.New("INVALID_ARGUMENT")
		}
		var paths []string
		for _, item := range raw {
			path, _ := item.(string)
			if !filepath.IsAbs(path) {
				return nil, errors.New("INVALID_ARGUMENT")
			}
			paths = append(paths, path)
		}
		tasks, err := transfer.PrepareBatch(target, mode, paths, limit, true)
		if err != nil {
			return nil, transferFileError(err)
		}
		if err = transfer.Enqueue(s.node.Home, tasks); err != nil {
			return nil, transferQueueError(err)
		}
		return Object{"status": "pending", "count": len(tasks), "first_task": tasks[0].ID}, nil
	case "transfer_send", "transfer_put":
		target, _ := r["target"].(string)
		srcPath, _ := r["source"].(string)
		dstRel, _ := r["target_rel"].(string)
		pathMode, _ := r["path"].(string)
		taskID, _ := r["task_id"].(string)
		if taskID == "" {
			taskID, _ = r["op"].(string)
		}
		return s.sendFileLive(target, srcPath, dstRel, pathMode, taskID, limit)
	case "transfer_get":
		target, _ := r["target"].(string)
		srcRel, _ := r["source_rel"].(string)
		dstPath, _ := r["dest"].(string)
		pathMode, _ := r["path"].(string)
		taskID, _ := r["task_id"].(string)
		if taskID == "" {
			taskID, _ = r["op"].(string)
		}
		return s.getFileLive(target, srcRel, dstPath, pathMode, taskID, limit)
	case "transfer_incoming":
		s.transferMu.Lock()
		incoming := make([]transfer.TaskState, 0, len(s.incoming))
		for _, t := range s.incoming {
			incoming = append(incoming, t)
		}
		s.transferMu.Unlock()
		return Object{"incoming": incoming}, nil
	case "transfer_status":
		list, err := s.onlineTasks()
		if err != nil {
			return nil, err
		}
		if taskID, _ := r["task_id"].(string); taskID != "" {
			for _, t := range list {
				if t.ID == taskID {
					return Object{"task": t}, nil
				}
			}
			return nil, errors.New("TARGET_UNAVAILABLE")
		}
		return Object{"tasks": list}, nil
	case "transfer_cancel":
		taskID, _ := r["task_id"].(string)
		if taskID == "" {
			return nil, errors.New("INVALID_ARGUMENT")
		}
		at, wasActive := s.cancelActiveTransfer(taskID, "cancelled")
		if wasActive {
			select {
			case <-at.done:
			case <-s.serviceContext().Done():
				return nil, errors.New("CHANNEL_FAILED")
			case <-time.After(15 * time.Second):
				return nil, errors.New("CONTROL_TIMEOUT")
			}
			st, ok, err := transfer.GetTask(s.node.Home, taskID)
			if err != nil {
				return nil, transferQueueError(err)
			}
			if !ok {
				return nil, errors.New("TARGET_UNAVAILABLE")
			}
			if st.Status == "cancelled" {
				return Object{"task": st, "cancelled_live": true}, nil
			}
			st, err = transfer.UpdateTaskStatus(s.node.Home, taskID, "cancelled")
			if err != nil {
				return nil, transferQueueError(err)
			}
			return Object{"task": st, "cancelled_live": true}, nil
		}
		st, err := transfer.UpdateTaskStatus(s.node.Home, taskID, "cancelled")
		if err != nil {
			return nil, transferQueueError(err)
		}
		return Object{"task": st, "cancelled_live": false}, nil
	case "transfer_pause":
		taskID, _ := r["task_id"].(string)
		if taskID == "" {
			return nil, errors.New("INVALID_ARGUMENT")
		}
		at, wasActive := s.cancelActiveTransfer(taskID, "paused")
		if wasActive {
			select {
			case <-at.done:
			case <-s.serviceContext().Done():
				return nil, errors.New("CHANNEL_FAILED")
			case <-time.After(15 * time.Second):
				return nil, errors.New("CONTROL_TIMEOUT")
			}
			st, ok, err := transfer.GetTask(s.node.Home, taskID)
			if err != nil {
				return nil, transferQueueError(err)
			}
			if !ok {
				return nil, errors.New("TARGET_UNAVAILABLE")
			}
			if st.Status == "paused" {
				return Object{"task": st, "paused_live": true}, nil
			}
			st, err = transfer.UpdateTaskStatus(s.node.Home, taskID, "paused")
			if err != nil {
				return nil, transferQueueError(err)
			}
			return Object{"task": st, "paused_live": true}, nil
		}
		st, err := transfer.UpdateTaskStatus(s.node.Home, taskID, "paused")
		if err != nil {
			return nil, transferQueueError(err)
		}
		return Object{"task": st, "paused_live": false}, nil
	case "transfer_resume":
		taskID, _ := r["task_id"].(string)
		if taskID == "" {
			return nil, errors.New("INVALID_ARGUMENT")
		}
		return s.resumeTransferTask(taskID)
	case "transfer_query":
		taskID, _ := r["task_id"].(string)
		if taskID == "" {
			return nil, errors.New("INVALID_ARGUMENT")
		}
		return s.queryTransferTask(taskID)
	case "block_set":
		on, _ := r["isolated"].(bool)
		s.isolated.Store(on)
		if on && s.store != nil {
			s.store.NotifyIsolation("", "node_isolated")
			if s.node.IsServer() {
				s.store.SetQuorum(false)
			}
		} else if !on && s.node.IsServer() && s.store != nil {
			s.store.SetQuorum(true)
			s.syncCluster()
		}
		return Object{"device": s.node.Device, "isolated": on}, nil
	case "logs":
		out := Object{"entries": s.store.AuditLog()}
		s.attachStoreWarnings(out)
		return out, nil
	case "signal_send":
		target, _ := r["target"].(string)
		name, _ := r["name"].(string)
		payload, _ := r["payload"].(string)
		pathMode, _ := r["path"].(string)
		return s.sendSignalLive(target, name, payload, pathMode)
	case "signal_list":
		return Object{"signals": s.listSignals()}, nil
	case "signal_clear":
		return Object{"cleared": s.clearSignals()}, nil
	case "admin_status", "admin_claim", "admin_handover", "admin_lease", "admin_takeover", "admin_write":
		if !s.node.IsServer() {
			return s.forwardAdminToCoordinator(action, r)
		}
		return s.handleCoordinatorAdmin(action, s.node.Device, s.node.RoleName(), r)
	case "probe":
		target, _ := r["target"].(string)
		if !ValidDeviceID(target) || target == peer {
			return nil, errors.New("TARGET_UNAVAILABLE")
		}
		if slices.Contains(s.settings.Blocked, target) {
			return nil, errors.New("POLICY_DENIED")
		}
		candidates := s.active()
		if !server {
			candidates = s.servers()
			inServers := false
			for _, a := range candidates {
				if a.Device == target {
					inServers = true
					break
				}
			}
			if !inServers {
				for _, a := range candidates {
					found, err := Call(s.node, a, Object{"action": "lookup", "target": target})
					if err != nil {
						continue
					}
					port, ok := found["port"].(float64)
					if !ok || found["target"] != target || port != float64(int(port)) {
						continue
					}
					host, _ := found["host"].(string)
					if host == "" {
						host = Host
					}
					candidates = append(candidates, Address{Device: target, Host: host, Port: int(port)})
				}
			}
		}
		for _, a := range candidates {
			if a.Device != target {
				continue
			}
			reply, err := Call(s.node, a, Object{"action": "status"})
			if err != nil {
				return nil, err
			}
			return Object{"target": target, "state": reply["state"], "path": "direct", "tls": "TLS1.3"}, nil
		}
		return nil, errors.New("TARGET_UNAVAILABLE")
	}
	return nil, errors.New("UNSUPPORTED")
}

func (s *Service) handle(raw net.Conn, stop context.CancelFunc) {
	defer raw.Close()
	raw.SetDeadline(time.Now().Add(15 * time.Second))
	conn := tls.Server(raw, s.node.Config)
	if conn.Handshake() != nil {
		return
	}
	defer conn.Close()
	defer s.watchTLS(conn)()
	cert := conn.ConnectionState().PeerCertificates[0]
	peer := cert.Subject.CommonName
	if !ValidDeviceID(peer) || cert.VerifyHostname(peer) != nil || s.node.IsRevoked(cert.Raw) {
		return
	}
	peerRole, roleErr := CertRole(cert)
	if roleErr != nil {
		return
	}
	if peerRole == "" {
		peerRole = InferDeviceRole(peer)
	}
	if !s.healthOnly && s.store != nil {
		s.store.SetDeviceRole(peer, peerRole)
	}
	req, err := Receive(conn)
	if err != nil {
		return
	}
	if req["action"] == "relay" {
		s.handleRelay(conn, peer, req)
		return
	}
	if req["action"] == "file_put" {
		s.handleFilePut(conn, peer, req)
		return
	}
	if req["action"] == "file_get" {
		s.handleFileGet(conn, peer, req)
		return
	}
	if req["action"] == "speedtest_sink" {
		s.handleSpeedtestSink(conn, peer, req)
		return
	}
	if req["action"] == "tunnel_open" {
		s.handleTunnelOpen(conn, peer, req)
		return
	}
	if req["action"] == "tcp_connect" {
		s.handleTCPConnect(conn, peer, peerRole, req, "tcp")
		return
	}
	if action, _ := req["action"].(string); isLongTransferAction(action) {
		_ = conn.SetDeadline(time.Time{})
	}
	remoteHost := Host
	if ra := raw.RemoteAddr(); ra != nil {
		if h, _, splitErr := net.SplitHostPort(ra.String()); splitErr == nil && h != "" {
			remoteHost = h
		}
	}
	reply, err := s.processAuthenticated(peer, remoteHost, peerRole, fmt.Sprintf("%x", sha256.Sum256(cert.Raw)), req)
	if err != nil {
		errCode := err.Error()
		if strings.HasPrefix(errCode, "PERSIST_FAILED") {
			errCode = "PERSIST_FAILED"
		}
		reply = Object{"error": errCode}
	}
	reply["device"] = s.node.Device
	reply["version"] = 1
	if op, ok := req["operation_id"].(string); ok && len(op) == 32 {
		reply["operation_id"] = op
	}
	_ = conn.SetWriteDeadline(time.Now().Add(15 * time.Second))
	if sendErr := Send(conn, reply); sendErr == nil && req["action"] != "stop" {
		finishFrames(conn)
	}
	if err == nil && req["action"] == "stop" {
		stop()
	}
}

func Serve(parent context.Context, n *Node, port int, ready func(Address)) error {
	return ServeHost(parent, n, Host, port, ready)
}

func ServeHost(parent context.Context, n *Node, bindHost string, port int, ready func(Address)) error {
	return ServeHostTCP(parent, n, bindHost, port, ready, TCPPolicy{})
}

// ServeHostTCP explicitly enables a TCP exit on a server. Zero policy is disabled.
func ServeHostTCP(parent context.Context, n *Node, bindHost string, port int, ready func(Address), policy TCPPolicy) error {
	return ServeHostWithOptions(parent, n, bindHost, port, ready, ServiceOptions{TCPExit: policy})
}

// ServiceOptions applies to this invocation only. The zero value preserves
// the existing directory and relay service, with no TCP exit.
type ServiceOptions struct {
	PortRange    string
	TCPExit      TCPPolicy
	UDPExit      TCPPolicy
	IPHandler    func(context.Context, string, net.Conn)
	DisableRelay bool
	EnableQUIC   bool
}

func ServeHostWithOptions(parent context.Context, n *Node, bindHost string, port int, ready func(Address), options ServiceOptions) error {
	if n == nil {
		return errors.New("INVALID_ARGUMENT")
	}
	if options.DisableRelay && !n.IsServer() {
		return errors.New("POLICY_DENIED")
	}
	exit, err := options.TCPExit.compile()
	if err != nil {
		return err
	}
	udpExit, err := options.UDPExit.compile()
	if err != nil {
		return err
	}
	if (udpExit != nil || options.IPHandler != nil) && (!n.IsServer() || udpExit != nil && udpExit.clients[n.Device] != nil) {
		return errors.New("POLICY_DENIED")
	}
	if options.EnableQUIC && exit == nil && udpExit == nil && options.IPHandler == nil || !options.EnableQUIC && (udpExit != nil || options.IPHandler != nil) {
		return errors.New("INVALID_SETTINGS")
	}
	if exit != nil && (!n.IsServer() || exit.clients[n.Device] != nil) {
		return errors.New("POLICY_DENIED")
	}
	if bindHost == "" {
		bindHost = Host
	}
	if options.PortRange != "" {
		if _, _, e := ParsePortRange(options.PortRange); e != nil || port != 0 {
			return errors.New("INVALID_PORT_RANGE")
		}
	}
	lock, err := lockNode(filepath.Join(n.Home, "runtime.lock"))
	if err != nil {
		return err
	}
	defer lock.Close()
	state, err := n.readState()
	if err != nil {
		return err
	}
	if port < 0 {
		port = state.Current.Port
	}
	ownerToken, _ := ReadOwnerToken(n.Home)
	store := control.NewStore(n.Network, ownerToken, n.Home)
	if persistErr := store.LastPersistError(); persistErr != nil {
		return fmt.Errorf("PERSIST_FAILED: %w", persistErr)
	}
	store.SetDeviceRole(n.Device, n.RoleName())
	if !n.IsServer() {
		store.SetQuorum(false)
	}
	if persistErr := store.LastPersistError(); persistErr != nil {
		return fmt.Errorf("PERSIST_FAILED: %w", persistErr)
	}
	if _, err := transfer.RecoverInterruptedTasks(n.Home); err != nil {
		return fmt.Errorf("PERSIST_FAILED: %w", err)
	}
	listener, err := listenWithinRange("tcp", net.JoinHostPort(bindHost, strconv.Itoa(port)), options.PortRange)
	if err != nil {
		if options.PortRange != "" {
			return err
		}
		return errors.New("LOCAL_CONFLICT")
	}
	defer listener.Close()
	var quicListener *quicExitListener
	if options.EnableQUIC {
		quicListener, err = listenQUICExit(n, listener.Addr().(*net.TCPAddr), udpExit != nil || options.IPHandler != nil)
		if err != nil {
			return err
		}
		defer quicListener.close()
		if exit != nil {
			exit.quicEnabled = true
		}
		if udpExit != nil {
			udpExit.quicEnabled = true
		}
	}
	ctx, stop := context.WithCancel(parent)
	defer stop()
	s := &Service{
		tcpExit: exit, udpExit: udpExit, ipHandler: options.IPHandler, ipSlots: make(chan struct{}, 8),
		disableRelay:    options.DisableRelay,
		ctx:             ctx,
		settings:        state.Current,
		node:            n,
		address:         Address{Device: n.Device, Host: bindHost, Port: listener.Addr().(*net.TCPAddr).Port},
		records:         map[string]record{},
		locators:        map[string]Address{},
		probedStatic:    map[string]bool{},
		store:           store,
		activeTransfers: map[string]*activeTransfer{},
	}
	if n.IsServer() && n.Coordinator == n.Device {
		if err = s.reconcileMembershipGrants(); err != nil {
			return err
		}
	}
	path := filepath.Join(n.Home, "runtime.json")
	if err = Save(path, s.address); err != nil {
		return err
	}
	defer os.Remove(path)
	ready(s.address)
	var wg sync.WaitGroup
	var quicErr error
	if n.IsServer() && n.Coordinator == n.Device {
		wg.Go(func() {
			tick := time.NewTicker(time.Second)
			defer tick.Stop()
			for {
				select {
				case <-ctx.Done():
					return
				case <-tick.C:
					_ = s.reconcileMembershipGrants()
				}
			}
		})
	}
	if quicListener != nil {
		wg.Go(func() { quicErr = s.serveQUIC(quicListener, stop) })
	}
	wg.Go(func() { <-ctx.Done(); listener.Close() })
	if !s.healthOnly {
		wg.Go(func() { s.runQueue(ctx) })
	}
	wg.Go(func() {
		ticker := time.NewTicker(15 * time.Second)
		defer ticker.Stop()
		s.restoreMembership()
		for {
			select {
			case <-ctx.Done():
				return
			case <-ticker.C:
				if !s.isolated.Load() {
					for _, a := range s.servers() {
						s.register(a)
					}
					s.restoreMembership()
				}
				if s.node.IsServer() {
					s.syncCluster()
				}
			}
		}
	})
	slots := make(chan struct{}, 32)
	for {
		raw, e := listener.Accept()
		if e != nil {
			if ctx.Err() == nil {
				err = e
			}
			break
		}
		select {
		case slots <- struct{}{}:
			wg.Go(func() {
				defer func() { <-slots }()
				closeOnStop := context.AfterFunc(ctx, func() { raw.Close() })
				defer closeOnStop()
				s.handle(raw, stop)
			})
		default:
			raw.Close()
		}
	}
	stop()
	wg.Wait()
	s.transferWG.Wait()
	if err == nil {
		return quicErr
	}
	return err
}

func extractOpID(r Object) string {
	if op, _ := r["op_id"].(string); op != "" {
		return op
	}
	if op, _ := r["op"].(string); op != "" {
		return op
	}
	op, _ := r["operation_id"].(string)
	return op
}

func snapshotToObject(snap control.ReplicationSnapshot) (Object, error) {
	snap.Admin.OwnerTokenHash = ""
	b, err := json.Marshal(snap)
	if err != nil {
		return nil, err
	}
	var obj Object
	if err := json.Unmarshal(b, &obj); err != nil {
		return nil, err
	}
	return obj, nil
}

func objectToSnapshot(raw any) (control.ReplicationSnapshot, error) {
	var snap control.ReplicationSnapshot
	b, err := json.Marshal(raw)
	if err != nil {
		return snap, err
	}
	if err := json.Unmarshal(b, &snap); err != nil {
		return snap, err
	}
	return snap, nil
}

func (s *Service) attachStoreWarnings(out Object) {
	if s.store == nil || out == nil {
		return
	}
	w := s.store.Warnings()
	var warnings []string
	if w.PersistError != "" {
		out["persist_error"] = w.PersistError
		out["persist_error_count"] = w.PersistErrorCount
		warnings = append(warnings, "persist_error: "+w.PersistError)
	}
	if w.AuditError != "" {
		out["audit_error"] = w.AuditError
		out["audit_error_count"] = w.AuditErrorCount
		warnings = append(warnings, "audit_error: "+w.AuditError)
	}
	if len(warnings) > 0 {
		out["warnings"] = warnings
	}
}

func (s *Service) callNodeWithTimeout(address Address, request Object, timeout time.Duration) (Object, error) {
	if !ValidDeviceID(address.Device) || address.Port < 1 || address.Port > 65535 {
		return nil, errors.New("INVALID_ARGUMENT")
	}
	host := address.Host
	if host == "" {
		host = Host
	}
	cfg, err := s.node.currentTLSConfig()
	if err != nil {
		return nil, err
	}
	cfg.ServerName = address.Device
	if request["action"] == "member_check" {
		// Do not recurse into a second membership query for this connection.
		cfg.VerifyConnection = func(cs tls.ConnectionState) error {
			if len(cs.PeerCertificates) == 0 || cs.PeerCertificates[0].Subject.CommonName != s.node.Coordinator {
				return errors.New("IDENTITY_MISMATCH")
			}
			return s.node.verifyMember(cs)
		}
	}
	dialer, err := s.node.tcpDialer(host, timeout)
	if err != nil {
		return nil, err
	}
	conn, err := tls.DialWithDialer(dialer, "tcp", net.JoinHostPort(host, strconv.Itoa(address.Port)), cfg)
	if err != nil {
		var certErr *tls.CertificateVerificationError
		if errors.As(err, &certErr) {
			return nil, errors.New("IDENTITY_MISMATCH")
		}
		return nil, errors.New("TARGET_UNAVAILABLE")
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(timeout))
	msg := Object{"network": s.node.Network, "version": 1, "operation_id": ID()}
	for k, v := range request {
		if _, reserved := msg[k]; !reserved {
			msg[k] = v
		}
	}
	if err = Send(conn, msg); err != nil {
		return nil, errors.New("CHANNEL_FAILED")
	}
	reply, err := Receive(conn)
	if err != nil {
		return nil, errors.New("CHANNEL_FAILED")
	}
	if reply["operation_id"] != msg["operation_id"] || reply["device"] != address.Device || reply["version"] != float64(1) {
		return nil, errors.New("INCOMPATIBLE")
	}
	finishFrames(conn)
	if code, ok := reply["error"].(string); ok {
		if strings.HasPrefix(code, "PERSIST_FAILED") {
			return nil, errors.New("PERSIST_FAILED")
		}
		switch code {
		case "POLICY_DENIED", "GRANT_REQUIRED", "TARGET_UNAVAILABLE", "TARGET_EXISTS", "PATH_ESCAPE", "SYMLINK_ESCAPE", "IDENTITY_MISMATCH", "INCOMPATIBLE", "UNSUPPORTED", "INVALID_ARGUMENT", "CHANNEL_FAILED", "BUSY", "INTEGRITY_MISMATCH", "QUORUM_UNAVAILABLE", "ALREADY_CLAIMED", "STALE_GENERATION", "RESULT_UNKNOWN", "CONTROL_TIMEOUT", "CANCELLED", "PAUSED", "INVALID_STATE", "IO_FAILED", "PERSIST_FAILED":
			return nil, errors.New(code)
		}
		return nil, errors.New("CHANNEL_FAILED")
	}
	return reply, nil
}

func (s *Service) clientServerCandidates() []Address {
	seen := map[string]bool{}
	var out []Address
	for _, a := range s.servers() {
		if !seen[a.Device] {
			seen[a.Device] = true
			out = append(out, a)
		}
	}
	if peers, err := s.node.ReadStaticPeers(); err == nil {
		for _, a := range peers {
			if a.Device == s.node.Device || seen[a.Device] {
				continue
			}
			if s.store.DeviceRole(a.Device) == "server" {
				seen[a.Device] = true
				out = append(out, a)
			}
		}
	}
	slices.SortFunc(out, func(a, b Address) int { return strings.Compare(a.Device, b.Device) })
	return out
}

func (s *Service) forwardAdminToCoordinator(action string, r Object) (Object, error) {
	if s.isolated.Load() {
		return nil, errors.New("QUORUM_UNAVAILABLE")
	}
	candidates := s.clientServerCandidates()
	if len(candidates) == 0 {
		return nil, errors.New("QUORUM_UNAVAILABLE")
	}
	fwd := Object{"action": "authority_" + action}
	if opID := extractOpID(r); opID != "" {
		fwd["op_id"] = opID
	}
	for _, k := range []string{"owner_token", "new_r", "reason", "resource", "ttl_seconds", "generation", "value"} {
		if v, ok := r[k]; ok {
			fwd[k] = v
		}
	}
	for _, srv := range candidates {
		rep, err := s.callNodeWithTimeout(srv, fwd, 5*time.Second)
		if err == nil {
			if action == "admin_status" {
				s.attachStoreWarnings(rep)
			}
			return rep, nil
		}
		if err.Error() == "TARGET_UNAVAILABLE" || err.Error() == "CHANNEL_FAILED" {
			if action != "admin_status" && err.Error() == "CHANNEL_FAILED" {
				return nil, errors.New("RESULT_UNKNOWN")
			}
			continue
		}
		return nil, err
	}
	return nil, errors.New("QUORUM_UNAVAILABLE")
}

func (s *Service) resolveCoordinatorActor(peer, peerRole string, r Object) (string, string, error) {
	if peerRole == "server" {
		if obo, _ := r["on_behalf_of"].(string); obo != "" {
			if !ValidDeviceID(obo) {
				return "", "", errors.New("INVALID_ARGUMENT")
			}
			oboRole, _ := r["on_behalf_of_role"].(string)
			oboRole = strings.ToLower(strings.TrimSpace(oboRole))
			if oboRole != "server" && oboRole != "client" {
				oboRole = s.store.DeviceRole(obo)
			} else {
				s.store.SetDeviceRole(obo, oboRole)
			}
			return obo, oboRole, nil
		}
	}
	return peer, peerRole, nil
}

func (s *Service) buildCoordinatorForward(action, actor, actorRole string, r Object) Object {
	fwd := Object{
		"action":            "authority_" + action,
		"on_behalf_of":      actor,
		"on_behalf_of_role": actorRole,
	}
	if opID := extractOpID(r); opID != "" {
		fwd["op_id"] = opID
	}
	for _, k := range []string{"owner_token", "new_r", "reason", "resource", "ttl_seconds", "generation", "value"} {
		if v, ok := r[k]; ok {
			fwd[k] = v
		}
	}
	return fwd
}

type clusterPeerSnap struct {
	addr Address
	snap control.ReplicationSnapshot
}

func (s *Service) readAuthorityPeers() (members []Address, err error) {
	defer func() { s.store.SetMembershipError(err != nil) }()
	peers, err := s.node.ReadStaticPeers()
	if err != nil {
		return nil, err
	}
	if peers == nil {
		return nil, errors.New("INVALID_SETTINGS")
	}
	// ReadStaticPeers treats a missing file as an empty list for new nodes.
	present := true
	if len(peers) == 0 {
		_, statErr := os.Stat(s.node.peersPath())
		if statErr != nil && !os.IsNotExist(statErr) {
			return nil, statErr
		}
		present = statErr == nil
	}
	if !s.store.CheckPeerFile(present) {
		return nil, errors.New("INVALID_SETTINGS")
	}
	seen := make(map[string]bool, len(peers))
	for _, p := range peers {
		if !ValidDeviceID(p.Device) || seen[p.Device] || p.Port < 1 || p.Port > 65535 {
			return nil, errors.New("INVALID_SETTINGS")
		}
		seen[p.Device] = true
	}
	return peers, nil
}

func (s *Service) configuredServerPeers() ([]Address, error) {
	peers, err := s.readAuthorityPeers()
	if err != nil {
		return nil, err
	}
	var probeTargets []Address
	s.mu.Lock()
	for _, p := range peers {
		if p.Device == s.node.Device {
			continue
		}
		if !s.probedStatic[p.Device] {
			probeTargets = append(probeTargets, p)
		}
	}
	s.mu.Unlock()

	if len(probeTargets) > 0 {
		var wg sync.WaitGroup
		for _, target := range probeTargets {
			p := target
			wg.Go(func() {
				rep, err := s.callNodeWithTimeout(p, Object{"action": "status"}, 1200*time.Millisecond)
				if err != nil {
					return
				}
				roleStr, _ := rep["role"].(string)
				roleStr = strings.ToLower(strings.TrimSpace(roleStr))
				if roleStr == "server" || roleStr == "client" {
					s.store.SetDeviceRole(p.Device, roleStr)
				}
				s.mu.Lock()
				if s.probedStatic == nil {
					s.probedStatic = map[string]bool{}
				}
				s.probedStatic[p.Device] = true
				s.mu.Unlock()
			})
		}
		wg.Wait()
	}

	var serverPeers []Address
	isServer := s.node.IsServer()
	for _, p := range peers {
		if p.Device == s.node.Device {
			continue
		}
		role, known := s.store.HasExplicitDeviceRole(p.Device)
		if isServer {
			if role == "server" || !known {
				serverPeers = append(serverPeers, p)
			}
		} else if role == "server" {
			serverPeers = append(serverPeers, p)
		}
	}
	slices.SortFunc(serverPeers, func(a, b Address) int { return strings.Compare(a.Device, b.Device) })
	return serverPeers, nil
}

func (s *Service) syncCluster() (totalServers int, majority int, primary Address, reachable []clusterPeerSnap, quorum bool) {
	serverPeers, err := s.configuredServerPeers()
	if err != nil {
		// An unreadable membership file is not an empty single-node cluster.
		return 0, 0, s.address, nil, false
	}
	totalServers = 1 + len(serverPeers)
	majority = (totalServers / 2) + 1
	selfSnap := s.store.ExportSnapshot()
	if totalServers == 1 {
		if s.isolated.Load() {
			return 1, 1, s.address, nil, false
		}
		return 1, 1, s.address, []clusterPeerSnap{{addr: s.address, snap: selfSnap}}, s.store.Admin().Quorum
	}
	if s.isolated.Load() {
		s.store.SetQuorum(false)
		return totalServers, majority, s.address, nil, false
	}

	results := make(chan clusterPeerSnap, len(serverPeers))
	var wg sync.WaitGroup
	for _, p := range serverPeers {
		peerAddr := p
		wg.Go(func() {
			rep, err := s.callNodeWithTimeout(peerAddr, Object{"action": "authority_snapshot"}, 1500*time.Millisecond)
			if err != nil {
				return
			}
			if iso, _ := rep["isolated"].(bool); iso || rep["committed"] != true {
				return
			}
			snap, err := objectToSnapshot(rep["snapshot"])
			if err != nil {
				return
			}
			results <- clusterPeerSnap{addr: peerAddr, snap: snap}
		})
	}
	wg.Wait()
	close(results)

	reachable = []clusterPeerSnap{{addr: s.address, snap: selfSnap}}
	for item := range results {
		reachable = append(reachable, item)
	}
	slices.SortFunc(reachable, func(a, b clusterPeerSnap) int { return strings.Compare(a.addr.Device, b.addr.Device) })
	quorum = len(reachable) >= majority
	s.store.SetQuorum(quorum)
	primary = reachable[0].addr

	if quorum {
		best := reachable[0].snap
		for _, r := range reachable[1:] {
			if control.CompareSnapshots(r.snap, best) > 0 {
				best = r.snap
			}
		}
		// A tie on revision alone cannot resolve two different owners or writes.
		for _, r := range reachable {
			if control.CompareSnapshots(r.snap, best) == 0 && !control.SameAuthority(r.snap, best) {
				s.store.SetQuorum(false)
				return totalServers, majority, primary, reachable, false
			}
		}
		if control.CompareSnapshots(best, selfSnap) > 0 {
			if _, err := s.store.ApplySnapshot(best, false); err != nil {
				s.store.SetQuorum(false)
				return totalServers, majority, primary, reachable, false
			}
		}
		if primary.Device == s.node.Device {
			cur := s.store.ExportSnapshot()
			if snapObj, err := snapshotToObject(cur); err == nil {
				for _, r := range reachable {
					if r.addr.Device == s.node.Device {
						continue
					}
					if control.CompareSnapshots(cur, r.snap) > 0 {
						_, _ = s.callNodeWithTimeout(r.addr, Object{"action": "authority_replicate", "snapshot": snapObj, "committed": true}, 1500*time.Millisecond)
					}
				}
			}
		}
	}
	return totalServers, majority, primary, reachable, quorum
}

func (s *Service) replicateSnapshotToPeers(snap control.ReplicationSnapshot, reachable []clusterPeerSnap, committed bool) int {
	snapObj, err := snapshotToObject(snap)
	if err != nil {
		return 0
	}
	action := "authority_prepare"
	if committed {
		action = "authority_replicate"
	}
	var acks atomic.Int32
	var wg sync.WaitGroup
	for _, r := range reachable {
		if r.addr.Device == s.node.Device {
			continue
		}
		peerAddr := r.addr
		wg.Go(func() {
			rep, err := s.callNodeWithTimeout(peerAddr, Object{"action": action, "snapshot": snapObj, "committed": committed}, 2*time.Second)
			if err != nil || rep["generation"] != float64(snap.Admin.Generation) || rep["next_seq"] != float64(snap.NextSeq) {
				return
			}
			if (!committed && rep["prepared"] == true) ||
				(committed && rep["replicated"] == true && (rep["applied"] == true || rep["already_current"] == true)) {
				acks.Add(1)
			}
		})
	}
	wg.Wait()
	return int(acks.Load())
}

func (s *Service) handleCoordinatorAdmin(action, actor, actorRole string, r Object) (Object, error) {
	if !s.node.IsServer() {
		return nil, errors.New("POLICY_DENIED")
	}
	if s.isolated.Load() {
		if action == "admin_status" {
			st := s.store.Admin()
			st.Quorum = false
			out := Object{"admin": st}
			s.attachStoreWarnings(out)
			return out, nil
		}
		return nil, errors.New("QUORUM_UNAVAILABLE")
	}
	totalServers, majority, primary, reachable, quorum := s.syncCluster()
	if !quorum {
		if action == "admin_status" {
			out := Object{"admin": s.store.Admin()}
			s.attachStoreWarnings(out)
			return out, nil
		}
		return nil, errors.New("QUORUM_UNAVAILABLE")
	}
	if primary.Device != s.node.Device {
		fwd := s.buildCoordinatorForward(action, actor, actorRole, r)
		rep, err := s.callNodeWithTimeout(primary, fwd, 5*time.Second)
		if err == nil {
			if action == "admin_status" {
				s.attachStoreWarnings(rep)
			}
			return rep, nil
		}
		if err.Error() != "TARGET_UNAVAILABLE" && err.Error() != "CHANNEL_FAILED" {
			return nil, err
		}
		if action != "admin_status" && err.Error() == "CHANNEL_FAILED" {
			return nil, errors.New("RESULT_UNKNOWN")
		}
		totalServers, majority, primary, reachable, quorum = s.syncCluster()
		if !quorum {
			return nil, errors.New("QUORUM_UNAVAILABLE")
		}
		if primary.Device != s.node.Device {
			return s.callNodeWithTimeout(primary, fwd, 5*time.Second)
		}
	}
	if action == "admin_status" {
		out := Object{"admin": s.store.Admin()}
		s.attachStoreWarnings(out)
		return out, nil
	}

	s.coordMu.Lock()
	totalServers, majority, primary, reachable, quorum = s.syncCluster()
	if !quorum {
		s.coordMu.Unlock()
		return nil, errors.New("QUORUM_UNAVAILABLE")
	}
	if primary.Device != s.node.Device {
		s.coordMu.Unlock()
		fwd := s.buildCoordinatorForward(action, actor, actorRole, r)
		return s.callNodeWithTimeout(primary, fwd, 5*time.Second)
	}
	defer s.coordMu.Unlock()

	if actorRole == "server" || actorRole == "client" {
		s.store.SetDeviceRole(actor, actorRole)
	}
	if totalServers == 1 {
		out, err := applyAdminAction(s.store, action, actor, r)
		if err == nil {
			s.attachStoreWarnings(out)
		}
		return out, err
	}
	var out Object
	decision, err := s.store.ProposeAuthority(func(draft *control.Store) error {
		var applyErr error
		out, applyErr = applyAdminAction(draft, action, actor, r)
		return applyErr
	}, func(next control.ReplicationSnapshot) error {
		if 1+s.replicateSnapshotToPeers(next, reachable, false) < majority || s.isolated.Load() {
			return errors.New("QUORUM_UNAVAILABLE")
		}
		return nil
	})
	if err != nil {
		if err.Error() == "QUORUM_UNAVAILABLE" {
			s.store.SetQuorum(false)
		}
		return nil, err
	}
	// A majority accepted the proposal and the local decision is durable.
	// Lost commit replies cannot safely be treated as a rollback.
	if 1+s.replicateSnapshotToPeers(decision, reachable, true) < majority {
		s.store.SetQuorum(false)
		return nil, errors.New("RESULT_UNKNOWN")
	}
	s.attachStoreWarnings(out)
	return out, nil
}

func applyAdminAction(store *control.Store, action, actor string, r Object) (Object, error) {
	opID := extractOpID(r)
	var out Object
	switch action {
	case "admin_claim":
		tok, _ := r["owner_token"].(string)
		st, err := store.ClaimR(actor, tok, opID)
		if err != nil {
			return nil, err
		}
		out = Object{"admin": st}
	case "admin_handover":
		newR, _ := r["new_r"].(string)
		tok, _ := r["owner_token"].(string)
		reason, _ := r["reason"].(string)
		st, err := store.HandoverR(actor, newR, tok, reason, opID)
		if err != nil {
			return nil, err
		}
		out = Object{"admin": st}
	case "admin_lease":
		res, _ := r["resource"].(string)
		ttlF, _ := r["ttl_seconds"].(float64)
		l, err := store.AcquireLease(res, actor, time.Duration(ttlF)*time.Second, opID)
		if err != nil {
			return nil, err
		}
		out = Object{"lease": l}
	case "admin_takeover":
		res, _ := r["resource"].(string)
		genF, _ := r["generation"].(float64)
		reason, _ := r["reason"].(string)
		ttlF, _ := r["ttl_seconds"].(float64)
		l, err := store.TakeoverLease(res, actor, uint64(genF), reason, time.Duration(ttlF)*time.Second, opID)
		if err != nil {
			return nil, err
		}
		out = Object{"lease": l}
	case "admin_write":
		res, _ := r["resource"].(string)
		genF, _ := r["generation"].(float64)
		val, _ := r["value"].(string)
		replayed, err := store.WriteResource(res, actor, uint64(genF), opID, val)
		if err != nil {
			return nil, err
		}
		out = Object{"replayed": replayed, "resource": res, "value": store.ReadResource(res)}
	default:
		return nil, errors.New("UNSUPPORTED")
	}

	return out, nil
}
