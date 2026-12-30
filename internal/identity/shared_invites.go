package identity

import (
	"bytes"
	"crypto/ed25519"
	"crypto/sha512"
	"errors"
	"fmt"
	"slices"
	"time"
)

// The first free address remains the default for single-owner networks.
// On the same shared roster each issuer starts at a different free slot
// while there are enough addresses. The signed preference also survives
// additional offline invitations. Replay resolves collisions in one order.
func (r Roster) preferredHost(issuer string) byte {
	var used [256]bool
	rank := 0
	for i, m := range r.Members {
		used[m.IP.As4()[3]] = true
		if m.ID() == issuer {
			rank = i
		}
	}
	if free := 254 - len(r.Members); free > 0 {
		rank %= free
	}
	for i := 1; i <= 254; i++ {
		if !used[i] {
			if rank == 0 {
				return byte(i)
			}
			rank--
		}
	}
	return 0
}

// A removal, departure, or dissolution closes the preceding run. Only
// invitations signed after the identical boundary can be combined.
func (a *Authority) inviteRun() (int, []byte) {
	i := len(a.Changes)
	for i > 0 && a.Changes[i-1].Action == "invite" {
		i--
	}
	if i == 0 {
		return i, a.Base.Signature
	}
	return i, a.Changes[i-1].Signature
}

func compareInvites(x, y change) int {
	if x.Version < y.Version {
		return -1
	}
	if x.Version > y.Version {
		return 1
	}
	return bytes.Compare(x.Signature, y.Signature)
}

// A linear history still has its original last Ed25519 signature. For a
// concurrent set, use a domain-separated identifier of every verified
// signature, in canonical order. This identifier authorizes nothing on
// its own. Each action is verified against the issuer's original view.
func inviteState(base uint64, previous []byte, events []change) []byte {
	if len(events) == 0 {
		return previous
	}
	last := events[len(events)-1]
	if last.Version == base+uint64(len(events)) {
		return last.Signature
	}
	h := sha512.New()
	h.Write([]byte("norain/shared/invite-set/1\x00"))
	h.Write(previous)
	for _, e := range events {
		h.Write(e.Signature)
	}
	return h.Sum(nil)
}

// The usual case is a prefix, requiring no witness on the wire.
func (c change) priorIndex(i int) int {
	if len(c.Prior) == 0 {
		return i
	}
	return int(c.Prior[i])
}

// Verify the signed input of each invitation, including its causal
// predecessors. An issuer must already be a member in that exact view.
// The combined roster is built only from validated, unique requests.
func (r *Roster) replayInvitations(events []change, earliest, latest time.Time) (time.Time, error) {
	invalid := errors.New("共管邀请的签名、签发人或历史版本不匹配")
	base := r.Version
	last := earliest
	joined := make(map[string]int)
	for i, c := range events {
		if c.Version <= base || c.Version > base+uint64(i)+1 || c.At.IsZero() || c.At.Before(earliest) || c.At.After(latest) ||
			(i > 0 && compareInvites(events[i-1], c) >= 0) {
			return earliest, invalid
		}
		count := int(c.Version - base - 1)
		if len(c.Prior) != 0 && len(c.Prior) != count {
			return earliest, invalid
		}
		view := events[:count]
		if len(c.Prior) != 0 {
			view = make([]change, 0, count)
			selected := make([]bool, i)
			for j, index := range c.Prior {
				p := int(index)
				if p >= i || j > 0 && index <= c.Prior[j-1] {
					return earliest, invalid
				}
				prior := events[p]
				for k := 0; k < int(prior.Version-base-1); k++ {
					if !selected[prior.priorIndex(k)] {
						return earliest, invalid
					}
				}
				selected[p] = true
				view = append(view, prior)
			}
			// A prefix must use the canonical empty encoding.
			if int(c.Prior[count-1]) == count-1 {
				return earliest, invalid
			}
		}
		actor, ok := r.Find(c.Actor)
		if !ok {
			return earliest, invalid
		}
		_, newcomer := joined[c.Actor]
		authorized := !newcomer
		for _, p := range view {
			if p.At.After(c.At) || p.Target == c.Target {
				return earliest, invalid
			}
			authorized = authorized || p.Target == c.Actor
		}
		if !authorized {
			return earliest, invalid
		}
		prev := inviteState(base, r.Signature, view)
		if !ed25519.Verify(actor.Public(), c.body(prev), c.Signature) {
			return earliest, invalid
		}
		if earlier, duplicate := joined[c.Target]; duplicate {
			// Neither issuer had already registered this request in their
			// signed view. Keep both approvals, but allocate only once.
			if c.Host == 255 || c.checkParameters() != nil ||
				!bytes.Equal(encoded(events[earlier].Invitation), encoded(c.Invitation)) {
				return earliest, invalid
			}
		} else if err := r.applyChange(c, nil, true); err != nil {
			return earliest, fmt.Errorf("共管邀请 v%d: %w", c.Version, err)
		} else {
			joined[c.Target] = i
		}
		if last.Before(c.At) {
			last = c.At
		}
	}
	r.Signature = inviteState(base, r.Signature, events)
	r.Version += uint64(len(events))
	return last, nil
}

// MergeInvitations combines only divergent invitation histories of the
// same shared network. Neither a higher version nor a newer timestamp
// can override a removal, a conflicting identity, or a dissolution.
func (r Roster) MergeInvitations(other Roster) (Roster, error) {
	conflict := errors.New("网络管理历史冲突，只有同一共管网络中互不冲突的入网邀请可以合并")
	if !r.Shared() || !other.Shared() || r.Dissolved() || other.Dissolved() || r.Owner() != other.Owner() {
		return Roster{}, conflict
	}
	if err := r.Verify(r.Owner()); err != nil {
		return Roster{}, err
	}
	if err := other.Verify(r.Owner()); err != nil {
		return Roster{}, err
	}
	offset, anchor := r.Authority.inviteRun()
	right, boundary := other.Authority.inviteRun()
	if offset != right || !bytes.Equal(anchor, boundary) {
		return Roster{}, conflict
	}
	base := r.Authority.Base.Version + uint64(offset)
	// Preserve the full signed context. Indices change after sorting, so
	// translate each old index through the corresponding original signature.
	type origin struct {
		events []change
		index  int
	}
	sources := make(map[string]origin)
	var union []change
	for _, a := range []*Authority{r.Authority, other.Authority} {
		events := a.Changes[offset:]
		for i, c := range events {
			id := string(c.Signature)
			if _, ok := sources[id]; !ok {
				sources[id] = origin{events, i}
				union = append(union, c)
			}
		}
	}
	if len(union)+offset <= max(len(r.Authority.Changes), len(other.Authority.Changes)) {
		return Roster{}, conflict
	}
	if len(union)+offset >= maxChanges {
		return Roster{}, errors.New("合并后管理记录超出容量，请迁移网络")
	}
	slices.SortFunc(union, compareInvites)
	index := make(map[string]uint16, len(union))
	for i, c := range union {
		raw := sources[string(c.Signature)]
		original := raw.events[raw.index]
		count := int(original.Version - base - 1)
		prior := make([]uint16, count)
		prefix := true
		for j := range prior {
			id := string(raw.events[original.priorIndex(j)].Signature)
			pos, ok := index[id]
			if !ok {
				return Roster{}, conflict
			}
			prior[j] = pos
			prefix = prefix && int(pos) == j
		}
		if prefix {
			prior = nil
		}
		union[i].Prior = prior
		index[string(c.Signature)] = uint16(i)
	}
	a := *r.Authority
	a.Changes = append(slices.Clone(a.Changes[:offset]), union...)
	merged, _, err := a.evaluate()
	if err != nil {
		return Roster{}, fmt.Errorf("共管邀请无法安全合并，请核对重名或重复的设备: %w", err)
	}
	merged.Authority = &a
	if len(encoded(merged)) > maxRosterSize-1024 {
		return Roster{}, errors.New("合并后成员表过大，请迁移网络")
	}
	return merged, nil
}

// Only a non-linear tip needs a witness. Store public signatures, never
// addresses or keys supplied by the caller, and check them against replay.
func (r Roster) InvitationWitness() []byte {
	if !r.Shared() {
		return nil
	}
	a := r.Authority
	if len(a.Changes) == 0 || a.Changes[len(a.Changes)-1].Version == r.Version {
		return nil
	}
	start, _ := a.inviteRun()
	var out []byte
	for _, c := range a.Changes[start:] {
		out = append(out, c.Signature...)
	}
	return out
}

// Called only after verifying the entire roster. A linear tip is proved
// by its original signature, even if it moved after a concurrent insertion.
func (a *Authority) containsShared(version uint64, signature, witness []byte) bool {
	if version == 1 {
		return bytes.Equal(signature, a.Base.Signature)
	}
	for _, c := range a.Changes {
		if c.Version == version && bytes.Equal(c.Signature, signature) {
			return true
		}
	}
	end := int(version - 1)
	if end < 1 || end > len(a.Changes) || a.Changes[end-1].Action != "invite" {
		return false
	}
	start := end
	for start > 0 && a.Changes[start-1].Action == "invite" {
		start--
	}
	base := a.Base.Signature
	if start > 0 {
		base = a.Changes[start-1].Signature
	}
	view := a.Changes[start:end]
	if len(witness) != 0 {
		if len(witness) != len(view)*ed25519.SignatureSize {
			return false
		}
		view = nil
		for _, c := range a.Changes[start:] {
			if len(witness) == 0 || c.Action != "invite" {
				break
			}
			if bytes.Equal(witness[:ed25519.SignatureSize], c.Signature) {
				view = append(view, c)
				witness = witness[ed25519.SignatureSize:]
			}
		}
		if len(witness) != 0 {
			return false
		}
	}
	return bytes.Equal(inviteState(uint64(start)+1, base, view), signature)
}
