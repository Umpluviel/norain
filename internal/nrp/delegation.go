package nrp

import (
	"errors"
	"path/filepath"
	"slices"

	"norain.local/norain/internal/control"
)

// Replies stay below the control-frame cap. Callers page by immutable ID.
const managementPage = 10

func (s *Service) permissionPage(actor, scope string, r Object) Object {
	after, _ := r["after"].(string)
	rows := make([]control.Grant, 0, managementPage)
	out := Object{}
	for _, g := range s.store.ListGrants("") {
		if g.ID <= after || g.Network != s.node.Network || g.Target != s.node.Device {
			continue
		}
		if scope != "" {
			if g.Action != control.ManagedService(scope) || g.Actor == actor {
				continue
			}
		} else if actor != "" && g.Actor != actor {
			continue
		}
		if len(rows) == managementPage {
			out["next_after"] = rows[len(rows)-1].ID
			break
		}
		if actor != "" {
			g.ManagerFingerprint = ""
			g.Reason = ""
			g.DelegationID = ""
		}
		rows = append(rows, g)
	}
	out["grants"] = rows
	return out
}

// Only self-authenticated local RPCs reach this forwarding method. Never
// forward arbitrary actions or client-supplied actor names to the coordinator.
func (s *Service) sendManagement(r Object) (Object, error) {
	target, _ := r["target"].(string)
	if s.isolated.Load() || !ValidDeviceID(target) || target == s.node.Device || slices.Contains(s.settings.Blocked, target) {
		return nil, errors.New("POLICY_DENIED")
	}
	action := "permission_status"
	if r["action"] == "manage_send" {
		if !s.node.IsClient() || target != s.node.Coordinator {
			return nil, errors.New("POLICY_DENIED")
		}
		action = "manage"
	}
	q := Object{"action": action}
	for _, k := range []string{"scope", "operation", "subject", "fingerprint", "name", "id", "after", "preview"} {
		if v, ok := r[k]; ok {
			q[k] = v
		}
	}
	direct, relay, ok, via := s.locateTarget(target)
	if ok {
		return Call(s.node, direct, q)
	}
	if via && action == "permission_status" {
		return CallViaRelay(s.node, relay, target, q)
	}
	return nil, errors.New("TARGET_UNAVAILABLE")
}

func (s *Service) manage(peer, fp string, r Object) (Object, error) {
	denied := errors.New("POLICY_DENIED")
	scope, _ := r["scope"].(string)
	op, _ := r["operation"].(string)
	opID, _ := r["operation_id"].(string)
	preview, hasPreview := r["preview"].(bool)
	if !control.IsManagement(scope) || !s.store.CanManage(peer, fp, s.node.Device, scope) {
		return nil, denied
	}
	if op != "list" && !hasPreview {
		return nil, errors.New("INVALID_ARGUMENT")
	}
	dir := filepath.Join(s.node.Home, "authority")
	if op != "list" && !preview {
		lock, e := lockNode(filepath.Join(dir, "issue.lock"))
		if e != nil {
			return nil, e
		}
		defer lock.Close()
	}
	st, e := s.node.roster()
	if e != nil || !currentMember(st, peer, fp, "client") {
		return nil, denied
	}
	if scope != "manage_members" {
		if op == "list" {
			return s.permissionPage(peer, scope, r), nil
		}
		id, _ := r["id"].(string)
		g, err := s.store.DecideService(peer, fp, s.node.Device, scope, id, op, opID, preview)
		if err != nil {
			return nil, err
		}
		g.DelegationID = ""
		return Object{"grant": g, "applied": !preview}, nil
	}
	if op == "list" {
		rows, err := memberList(st)
		if err != nil {
			return nil, err
		}
		after, _ := r["after"].(string)
		members := make([]Object, 0, managementPage)
		out := Object{}
		for _, d := range rows {
			if d.Device <= after || d.Role != "client" || d.Device == peer || d.RemovedAt != nil {
				continue
			}
			if len(members) == managementPage {
				out["next_after"] = members[len(members)-1]["device"]
				break
			}
			members = append(members, Object{"device": d.Device, "display_name": d.DisplayName, "fingerprint": d.Fingerprint})
		}
		out["members"] = members
		return out, nil
	}
	id, _ := r["subject"].(string)
	expected, _ := r["fingerprint"].(string)
	name, _ := r["name"].(string)
	if !ValidDeviceID(id) || len(expected) != 64 || op == "rename" && (name == "" || !validLabel(name, 48)) || op == "remove" && name != "" {
		return nil, errors.New("INVALID_ARGUMENT")
	}
	if st.Devices[id].Role != "client" {
		return nil, denied
	}
	var label *string
	if op == "rename" {
		label = &name
	}
	var d IssuedDevice
	err := s.store.ManageMember(peer, fp, s.node.Device, id, op, opID, preview, func() error {
		var err error
		d, err = changeMember(st, dir, id, expected, label, nil, op == "remove", preview)
		return err
	})
	if err != nil {
		return nil, err
	}
	return Object{"subject": id, "display_name": d.DisplayName, "applied": !preview}, nil
}

func (s *Service) reconcileMembershipGrants() error {
	// Take the grant snapshot first so a concurrent enrollment cannot revoke a
	// newer approval using an older roster. Ordinary permissions follow the
	// immutable device ID. Management permissions also pin the certificate.
	grants := s.store.ListGrants(s.node.Device)
	var st CAState
	for _, g := range grants {
		if g.Target != s.node.Device || g.Status != "approved" && g.Status != "pending" {
			continue
		}
		if st.Devices == nil {
			var err error
			st, err = s.node.roster()
			if err != nil {
				return err
			}
		}
		reason := ""
		if device, ok := st.Devices[g.Actor]; ok && device.RemovedAt != nil {
			reason = "member_removed"
		}
		if control.IsManagement(g.Action) && (!currentMember(st, g.Actor, g.ManagerFingerprint, "client") || slices.Contains(s.settings.Blocked, g.Actor)) {
			reason = "manager_identity_changed"
		}
		if reason != "" {
			if _, err := s.store.Revoke(g.ID, s.node.Device, reason, ""); err != nil {
				return err
			}
		}
	}
	return nil
}
