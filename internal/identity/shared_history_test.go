package identity

import (
	"encoding/json"
	"slices"
	"testing"
)

func TestSharedInvitationHistoryBoundToOriginalView(t *testing.T) {
	must := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	key := func(name string) Keys { k, err := Generate(name, ""); must(err); return k }
	a, b, c, d, e, f := key("A"), key("B"), key("C"), key("D"), key("E"), key("F")
	base, err := CreateShared(a)
	must(err)
	base, err = base.Invite(a, b.Request())
	must(err)
	x, err := base.Invite(a, c.Request())
	must(err)
	y, err := base.Invite(b, d.Request())
	must(err)
	x, err = x.Invite(c, e.Request())
	must(err)
	y, err = y.Invite(d, f.Request())
	must(err)
	full, err := x.MergeInvitations(y)
	must(err)
	raw, err := json.Marshal(full)
	must(err)
	for _, scenario := range []string{"address", "parent", "index", "ordering", "actor", "approval", "signature"} {
		t.Run(scenario, func(t *testing.T) {
			var r Roster
			if err := json.Unmarshal(raw, &r); err != nil {
				t.Fatal(err)
			}
			changes := r.Authority.Changes
			i := slices.IndexFunc(changes, func(c change) bool { return len(c.Prior) > 0 })
			if i < 1 {
				t.Fatal("no non-prefix view in fixture")
			}
			action := &changes[i]
			switch scenario {
			case "address":
				action.Host++
			case "parent":
				action.Prior = nil
			case "index":
				action.Prior[len(action.Prior)-1] = 65535
			case "ordering":
				changes[1], changes[2] = changes[2], changes[1]
			case "actor":
				action.Actor = a.Device.ID()
			case "approval":
				action.Invitation.Signature[0] ^= 1
			case "signature":
				action.Signature[0] ^= 1
			}
			if r.Verify(full.Owner()) == nil || r.VerifySuccessor(x) == nil || r.VerifyInvitation(full.Owner()) == nil {
				t.Fatal("inconsistent invitation history accepted")
			}
		})
	}
}
