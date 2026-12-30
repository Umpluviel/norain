package identity

import "testing"

func TestSharedAliasCannotBecomeNewControlAddress(t *testing.T) {
	if _, err := Generate("A", "198.19.4.9:40711"); err == nil {
		t.Error("created a device listening on a local mesh alias")
	}
	k, err := Generate("A", "192.168.1.1:40711")
	if err != nil {
		t.Fatal(err)
	}
	// An older, signed roster with a now-reserved endpoint must still
	// verify. Address selection rejects it separately at runtime.
	k.Device.Address = "198.19.4.9:40711"
	if err := k.Validate(); err != nil {
		t.Fatal("legacy keys failed validation", err)
	}
	r, err := Create(k)
	if err != nil || r.Verify(k.Device.ID()) != nil {
		t.Fatal("legacy roster failed verification", err)
	}
	owner, err := Generate("Owner", "")
	if err != nil {
		t.Fatal(err)
	}
	for _, create := range []func(Keys) (Roster, error){Create, CreateShared} {
		network, err := create(owner)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := network.Invite(owner, k.Request()); err == nil {
			t.Error("registered a device using a local alias")
		}
	}
}
