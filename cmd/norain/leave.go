package main

import (
	"bytes"
	"errors"

	"norain.local/norain/internal/identity"
)

func (d profile) RemoveSignedSelf(peer identity.Member, request identity.LeaveRequest) (identity.Roster, error) {
	return d.removeLeavingMember(peer, &request)
}

// Re-check the authenticated member's enrollment and the required protocol
// against the revision on disk while holding the same lock as all other edits.
func (d profile) removeLeavingMember(peer identity.Member, request *identity.LeaveRequest) (next identity.Roster, err error) {
	err = d.locked(func() error {
		k, e := d.keys()
		if e != nil {
			return e
		}
		r, e := d.read()
		if e != nil {
			return e
		}
		current, ok := r.Find(peer.ID())
		if !ok || current.Joined != peer.Joined || current.Name != peer.Name || !bytes.Equal(current.WireKey, peer.WireKey) {
			return errors.New("成员资格已变更")
		}
		// A shared network's permanent fingerprint may refer to a departed
		// creator. It must never grant an absent device signing authority.
		if _, present := r.Find(k.Device.ID()); !present || k.Device.ID() == peer.ID() {
			return errors.New("只有其他在网成员可以确认退网")
		}
		switch {
		case r.Authority == nil && request == nil && r.Owner() == k.Device.ID():
			next, e = r.Remove(k, current.Name)
		case r.Authority != nil && request != nil:
			next, e = r.ConfirmLeave(k, current, *request)
		default:
			return errors.New("成员表或退网授权已变更，请同步后重试")
		}
		if e != nil {
			return e
		}
		return d.save(next)
	})
	return
}

func (d profile) recordLeave(next identity.Roster) error {
	k, e := d.keys()
	if e != nil {
		return e
	}
	if _, ok := next.Find(k.Device.ID()); ok {
		return errors.New("成员资格仍有效")
	}
	current, e := d.read()
	if e != nil {
		return e
	}
	// Control synchronization can install the same signed confirmation while
	// the member endpoint is sending its reply. Never accept another branch.
	if current.Version == next.Version && bytes.Equal(current.Signature, next.Signature) {
		if e := next.Verify(current.Owner()); e != nil {
			return e
		}
		if !d.verifiedDeparture(k.Device.ID(), current) {
			return errors.New("退网版本记录不匹配")
		}
		return nil
	}
	if me, ok := current.Find(k.Device.ID()); !ok || me.Name != k.Device.Name || !bytes.Equal(me.WireKey, k.Device.WireKey) {
		return errors.New("当前成员资格与本机身份不匹配")
	}
	return d.save(next)
}
