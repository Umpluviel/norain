package nrp

import (
	"crypto/sha256"
	"crypto/tls"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"norain.local/norain/internal/statefile"
)

// A network created with CreateNetwork has one issuer. Its public roster
// (not its private key) is sufficient to check a live peer's identity.
func (n *Node) roster() (CAState, error) {
	var st CAState
	if n == nil || !n.IsServer() || n.Coordinator != n.Device {
		return st, errors.New("POLICY_DENIED")
	}
	b, _, e := statefile.ReadSnapshot(filepath.Join(n.Home, "authority", "ca.json"), 16<<20)
	if e != nil {
		return st, e
	}
	if json.Unmarshal(b, &st) != nil || st.Network != n.Network || !currentMember(st, n.Device, n.Fingerprint, "server") {
		return CAState{}, errors.New("IDENTITY_MISMATCH")
	}
	return st, nil
}

func currentMember(st CAState, id, fp, role string) bool {
	d, ok := st.Devices[id]
	return ok && d.Device == id && d.Role == role && d.RemovedAt == nil && len(fp) == 64 && d.Fingerprint == fp
}
func memberName(d IssuedDevice) string {
	if d.DisplayName != "" {
		return d.DisplayName
	}
	return d.Device
}
func validLabel(text string, limit int) bool {
	return utf8.ValidString(text) && utf8.RuneCountInString(text) <= limit && strings.TrimSpace(text) == text && strings.IndexFunc(text, func(r rune) bool { return !unicode.IsPrint(r) && r != ' ' }) < 0
}

func (n *Node) Members() ([]IssuedDevice, error) {
	st, e := n.roster()
	if e != nil {
		return nil, e
	}
	return memberList(st)
}
func memberList(st CAState) ([]IssuedDevice, error) {
	list := make([]IssuedDevice, 0, len(st.Devices))
	for id, d := range st.Devices {
		if !ValidDeviceID(id) || d.Device != id || len(d.Fingerprint) != 64 || !validLabel(d.DisplayName, 48) || !validLabel(d.Note, 128) {
			return nil, errors.New("INVALID_SETTINGS")
		}
		d.DisplayName = memberName(d)
		list = append(list, d)
	}
	slices.SortFunc(list, func(a, b IssuedDevice) int { return strings.Compare(a.Device, b.Device) })
	return list, nil
}

// ChangeMember serializes with redemption and key rotation. Pin the selected
// certificate when applying a change to avoid acting on a different device.
func (n *Node) ChangeMember(id, expected string, name, note *string, remove, preview bool) (IssuedDevice, error) {
	var zero IssuedDevice
	if n == nil || n.Coordinator != n.Device || !n.IsServer() {
		return zero, errors.New("POLICY_DENIED")
	}
	if !ValidDeviceID(id) || remove == (name != nil || note != nil) || name != nil && (*name == "" || !validLabel(*name, 48)) || note != nil && !validLabel(*note, 128) {
		return zero, errors.New("INVALID_ARGUMENT")
	}
	dir := filepath.Join(n.Home, "authority")
	if !preview {
		lock, e := lockNode(filepath.Join(dir, "issue.lock"))
		if e != nil {
			return zero, e
		}
		defer lock.Close()
	}
	st, e := n.roster()
	if e != nil {
		return zero, e
	}
	return changeMember(st, dir, id, expected, name, note, remove, preview)
}

func changeMember(st CAState, dir, id, expected string, name, note *string, remove, preview bool) (IssuedDevice, error) {
	var zero IssuedDevice
	d, ok := st.Devices[id]
	if !ok || d.Device != id || len(d.Fingerprint) != 64 {
		return zero, errors.New("TARGET_UNAVAILABLE")
	}
	if (!preview || expected != "") && d.Fingerprint != expected {
		return zero, errors.New("STALE_GENERATION")
	}
	if d.RemovedAt != nil {
		return zero, errors.New("MEMBER_REMOVED")
	}
	if remove {
		if d.Role != "client" {
			return zero, errors.New("POLICY_DENIED")
		}
		now := time.Now().UTC()
		if !preview {
			d.RemovedAt = &now
		}
	} else {
		if name != nil {
			d.DisplayName = *name
		}
		if note != nil {
			d.Note = *note
		}
	}
	if !preview {
		st.Devices[id] = d
		if e := Save(filepath.Join(dir, "ca.json"), st); e != nil {
			return zero, e
		}
	}
	d.DisplayName = memberName(d)
	return d, nil
}

// Grants, queued destinations and exit allow-lists are keyed by immutable
// device ID. Never recycle the old ID even when retaining a familiar label.
func nextMemberID(st CAState, retired string) (string, error) {
	old, ok := st.Devices[retired]
	if !ok || !ValidDeviceID(retired) || old.Device != retired || old.Role != "client" || old.RemovedAt == nil || old.ReplacedBy != "" {
		return "", errors.New("INVALID_STATE")
	}
	if _, e := hex.DecodeString(old.Fingerprint); e != nil || len(old.Fingerprint) != 64 {
		return "", errors.New("INVALID_SETTINGS")
	}
	id := retired[:min(len(retired), 21)] + "-" + old.Fingerprint[:10]
	for existing := range st.Devices {
		if strings.EqualFold(existing, id) {
			return "", errors.New("ALREADY_EXISTS")
		}
	}
	return id, nil
}

func (n *Node) NextMemberID(retired string) (string, error) {
	st, e := n.roster()
	if e != nil {
		return "", e
	}
	return nextMemberID(st, retired)
}

func joinedCoordinator(home, network string) (string, error) {
	var m struct{ Network, Server string }
	b, _, e := statefile.ReadSnapshot(filepath.Join(home, "membership.json"), MaxControl)
	if e != nil {
		return "", e
	}
	if json.Unmarshal(b, &m) != nil || m.Network != network || !ValidDeviceID(m.Server) {
		return "", errors.New("INVALID_SETTINGS")
	}
	return m.Server, nil
}

func (n *Node) configureMembership() error {
	// Also recognize dev.1–3 homes, which predate the coordinator marker.
	if n.IsServer() {
		_, e := os.Lstat(filepath.Join(n.Home, "authority"))
		if os.IsNotExist(e) && n.Coordinator == "" {
			return nil
		}
		if e != nil || n.Coordinator != "" && n.Coordinator != n.Device {
			return errors.New("INVALID_SETTINGS")
		}
		n.Coordinator = n.Device
	} else {
		name, e := joinedCoordinator(n.Home, n.Network)
		if os.IsNotExist(e) && n.Coordinator == "" {
			return nil
		}
		if e != nil || name == n.Device || n.Coordinator != "" && name != n.Coordinator {
			return errors.New("INVALID_SETTINGS")
		}
		n.Coordinator = name
	}
	n.Config.VerifyConnection = n.verifyMember
	return nil
}

func (n *Node) verifyMember(state tls.ConnectionState) error {
	denied := errors.New("POLICY_DENIED")
	if len(state.PeerCertificates) == 0 {
		return denied
	}
	cert := state.PeerCertificates[0]
	id := cert.Subject.CommonName
	role, e := CertRole(cert)
	if e != nil || !ValidDeviceID(id) || cert.VerifyHostname(id) != nil || n.IsRevoked(cert.Raw) {
		return denied
	}
	fp := fmt.Sprintf("%x", sha256.Sum256(cert.Raw))
	if id == n.Device {
		if fp == n.Fingerprint {
			return nil
		}
		return denied
	}
	if n.IsServer() {
		st, e := n.roster()
		if e != nil || !currentMember(st, id, fp, role) {
			return denied
		}
		return nil
	}
	if id == n.Coordinator && role == "server" {
		return nil
	}
	if role != "client" || id == n.Coordinator {
		return denied
	}
	// For client-to-client streams ask the issuer over a separate mTLS RPC.
	// A managed node must not bypass a removal through a static IP or relay.
	peers, e := n.ReadStaticPeers()
	if e != nil {
		return denied
	}
	for _, a := range peers {
		if a.Device != n.Coordinator {
			continue
		}
		result, e := (&Service{node: n}).callNodeWithTimeout(a, Object{"action": "member_check", "target": id, "fingerprint": fp}, 3*time.Second)
		if e == nil && result["active"] == true && result["target"] == id && result["fingerprint"] == fp {
			return nil
		}
		break
	}
	return denied
}

// Keep existing streams subject to removal. Most control connections finish
// before the first tick. A missed membership check fails closed.
func (s *Service) watchMember(state tls.ConnectionState, closePeer func()) func() {
	n := s.node
	if n == nil || n.Coordinator == "" || len(state.PeerCertificates) == 0 {
		return func() {}
	}
	id := state.PeerCertificates[0].Subject.CommonName
	if id == n.Device || id == n.Coordinator {
		return func() {}
	}
	done := make(chan struct{})
	go func() {
		tick := time.NewTicker(time.Second)
		defer tick.Stop()
		for {
			select {
			case <-done:
				return
			case <-s.serviceContext().Done():
				return
			case <-tick.C:
				if n.verifyMember(state) != nil {
					select {
					case <-done:
						return
					default:
					}
					closePeer()
					return
				}
			}
		}
	}()
	return func() { close(done) }
}

func (s *Service) watchTLS(conn *tls.Conn) func() {
	if conn == nil {
		return func() {}
	}
	return s.watchMember(conn.ConnectionState(), func() { _ = conn.NetConn().Close() })
}
