package identity

import (
	"bytes"
	"crypto/ed25519"
	"errors"
	"time"
)

// VerifyCheckpoint accepts an exact durable checkpoint or an advance from it.
// Legacy snapshots contain no earlier signatures. Only an explicitly legacy
// checkpoint may use the original same-owner monotonic-version rule.
func (r Roster) VerifyCheckpoint(owner string, version uint64, signature []byte, managed ...bool) error {
	return r.VerifyAdvance(owner, version, signature, len(managed) > 0 && managed[0], nil)
}

// VerifyAdvance additionally accepts the local witness of an earlier
// combined invitation set that is no longer a prefix after another merge.
func (r Roster) VerifyAdvance(owner string, version uint64, signature []byte, anchored bool, witness []byte) error {
	if err := r.Verify(r.Owner()); err != nil {
		return err
	}
	conflict := errors.New("网络身份变化、成员表倒退或管理签名历史冲突，请核对最新签名成员表")
	if version == 0 || version > r.Version || len(signature) != ed25519.SignatureSize || owner == "" {
		return conflict
	}
	if r.Shared() {
		if owner == r.RootOwner() && r.Authority.containsShared(version, signature, witness) {
			return nil
		}
		return conflict
	}
	if r.Authority != nil {
		if err := r.verifyNewActions(version, false); err != nil {
			return err
		}
		current := r.RootOwner()
		for _, c := range r.Authority.Changes {
			if c.Action == "transfer" {
				current = c.Target
			}
			if c.Version == version {
				if current != owner || !bytes.Equal(signature, c.Signature) {
					return conflict
				}
				return nil
			}
		}
		r = r.Authority.baseRoster()
	}
	if anchored || r.Owner() != owner || version > r.Version || version == r.Version && !bytes.Equal(signature, r.Signature) {
		return conflict
	}
	return nil
}

func (r Roster) VerifySuccessor(old Roster) error {
	if old.Dissolved() || r.Version <= old.Version {
		return errors.New("拒绝解散后、相同或更早的成员表")
	}
	if err := old.Verify(old.Owner()); err != nil {
		return err
	}
	return r.VerifyAdvance(old.Owner(), old.Version, old.Signature, old.Authority != nil, old.InvitationWitness())
}

// ProvesDeparture recognizes an interrupted pre-transaction commit. A
// legacy snapshot alone cannot establish that the absent device ever
// belonged to this network. Require the exact signed ancestor containing it.
func (r Roster) ProvesDeparture(id, owner string, version uint64, signature []byte, managed bool) bool {
	if r.Authority == nil || version >= r.Version || r.VerifyCheckpoint(owner, version, signature, managed) != nil {
		return false
	}
	if _, present := r.Find(id); present {
		return false
	}
	a := *r.Authority
	at := a.baseRoster()
	if version != at.Version {
		if version < at.Version || version-at.Version > uint64(len(a.Changes)) {
			return false
		}
		a.Changes = a.Changes[:version-at.Version]
		var err error
		at, _, err = a.evaluate()
		if err != nil {
			return false
		}
	}
	_, wasMember := at.Find(id)
	return wasMember && at.Version == version && bytes.Equal(at.Signature, signature)
}

// VerifyInvitation also requires a post-handover signature from the claimed
// new owner. Merely naming a public device in a transfer is not proof that
// this device has ever signed anything for the network.
func (r Roster) VerifyInvitation(owner string) error {
	if err := r.Verify(owner); err != nil {
		return err
	}
	if r.Dissolved() {
		return errors.New("网络已解散")
	}
	return r.verifyNewActions(0, true)
}

// A delegate's own timestamp is not a trusted clock. Newly seen actions
// from a now-expired delegate require a later owner signature ratifying
// that history. Already recorded memberships remain valid after expiry.
func (r Roster) verifyNewActions(after uint64, joining bool) error {
	if r.Authority == nil {
		return nil
	}
	grants := map[string]time.Time{}
	owner := r.RootOwner()
	confirmed := true
	expired := false
	now := time.Now()
	for _, c := range r.Authority.Changes {
		if c.Actor == owner {
			confirmed = true
			expired = false
		} else if end := grants[c.Actor]; c.Version > after && !end.IsZero() && !now.Before(end) {
			expired = true
		}
		switch c.Action {
		case "transfer":
			owner = c.Target
			confirmed = false
			clear(grants)
		case "delegate":
			grants[c.Target] = c.Expires
		}
	}
	if joining && !confirmed {
		return errors.New("建网权已变更，请取得新建网者确认的邀请")
	}
	if expired {
		return errors.New("新收到的操作对应的授权已经过期，请取得建网者确认的最新成员表")
	}
	return nil
}
