package identity_test

import (
	"bytes"
	"encoding/json"
	"slices"
	"testing"

	"norain.local/norain/internal/identity"
)

func TestSharedInvitationMerge(t *testing.T) {
	ok := func(r identity.Roster, err error) identity.Roster {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
		return r
	}
	a, b, c := device(t, "A"), device(t, "B"), device(t, "C")
	d, e, f, g := device(t, "D"), device(t, "E"), device(t, "F"), device(t, "G")
	home := ok(identity.CreateShared(a))
	base := ok(home.Invite(a, b.Request()))
	left := ok(base.Invite(a, c.Request()))
	right := ok(base.Invite(b, d.Request()))
	third := ok(base.Invite(b, e.Request()))
	t.Run("independent orders and reindexed witnesses", func(t *testing.T) {
		x := ok(left.MergeInvitations(right))
		y := ok(third.MergeInvitations(right))
		z := ok(left.MergeInvitations(third))
		all := ok(x.MergeInvitations(third))
		wire := func(r identity.Roster) []byte {
			data, err := json.Marshal(r)
			if err != nil {
				t.Fatal(err)
			}
			var parsed identity.Roster
			if json.Unmarshal(data, &parsed) != nil || parsed.VerifyInvitation(home.Owner()) != nil {
				t.Fatal("invalid wire roster")
			}
			return data
		}
		for _, other := range []identity.Roster{ok(y.MergeInvitations(left)), ok(right.MergeInvitations(z))} {
			if !bytes.Equal(wire(all), wire(other)) {
				t.Fatal("arrival order changed roster")
			}
		}
		after := ok(x.Invite(d, f.Request()))
		more := ok(after.MergeInvitations(y))
		more = ok(more.Invite(f, g.Request()))
		seen := map[string]bool{}
		for _, m := range more.Members {
			if seen[m.IP.String()] {
				t.Fatal("address collision")
			}
			seen[m.IP.String()] = true
		}
		if len(seen) != 7 {
			t.Fatal("missing member")
		}
		for _, prior := range []identity.Roster{base, left, right, third, x, y, z, all, after} {
			if err := more.VerifySuccessor(prior); err != nil {
				t.Fatal(prior.Version, err)
			}
		}
		witness := slices.Clone(y.InvitationWitness())
		witness[0] ^= 1
		if more.VerifyAdvance(y.Owner(), y.Version, y.Signature, true, witness) == nil {
			t.Fatal("accepted different witness")
		}
		removed := ok(more.Remove(c, "B"))
		if _, err := removed.Invite(b, device(t, "H").Request()); err == nil {
			t.Fatal("removed inviter still active")
		}
		rejoined := ok(removed.Invite(g, b.Request()))
		member, _ := rejoined.Find(b.Device.ID())
		if member.Joined <= removed.Version {
			t.Fatal("revived old membership")
		}
		final := ok(rejoined.Dissolve(b))
		if !final.Dissolved() || final.VerifySuccessor(x) != nil {
			t.Fatal("dissolution did not preserve history")
		}
	})
	t.Run("same request from two issuers", func(t *testing.T) {
		duplicate := ok(base.Invite(b, c.Request()))
		one := ok(duplicate.Invite(c, d.Request()))
		two := ok(left.Invite(c, e.Request()))
		both, err := one.MergeInvitations(two)
		if err != nil {
			t.Fatal(err)
		}
		if len(both.Members) != 5 || len(both.Audit()) != 5 || both.VerifySuccessor(one) != nil || both.VerifySuccessor(two) != nil {
			t.Fatal("duplicate registration lost a signature or allocated two addresses")
		}
		if _, err = both.Invite(a, c.Request()); err == nil {
			t.Fatal("accepted repeated sequential registration")
		}
	})
	t.Run("conflicting authority or identity", func(t *testing.T) {
		name := ok(base.Invite(b, device(t, "C").Request()))
		removal := ok(base.Remove(a, "B"))
		end := ok(base.Dissolve(b))
		leaver, _ := base.Find(b.Device.ID())
		leave := ok(base.ConfirmLeave(a, leaver, b.Leave(base)))
		changed := right
		changed.Signature = slices.Clone(changed.Signature)
		changed.Signature[0] ^= 1
		for _, conflict := range []identity.Roster{name, removal, end, leave, changed} {
			if _, err := left.MergeInvitations(conflict); err == nil {
				t.Fatal("accepted an incompatible history")
			}
			if _, err := conflict.MergeInvitations(left); err == nil {
				t.Fatal("order-dependent conflict")
			}
		}
	})
}
