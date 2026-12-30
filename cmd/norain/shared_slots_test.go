package main

import (
	"os"
	"strings"
	"testing"
)

func TestSharedSlotsFollowIdentities(t *testing.T) {
	d, _, _ := testOwner(t)
	must := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	add := func(name string) {
		t.Helper()
		catalogCall(t, d, true, "add", name)
		must(run(t.Context(), []string{"-dir", string(d), "-network", name, "network", "create", "-name", name}))
	}
	get := func(name string) networkRow {
		t.Helper()
		rows, e := d.networkRows()
		must(e)
		for _, r := range rows {
			if r.Name == name {
				return r
			}
		}
		t.Fatal("missing network", name)
		return networkRow{}
	}
	add("Lab")
	if get("default").Slot != 1 || get("Lab").Slot != 2 {
		t.Fatal("offline networks must keep their position")
	}
	catalogCall(t, d, true, "tun", "-map", "default=1", "-map", "Lab=8")
	if _, e := os.Stat(d.path(slotsFile)); !os.IsNotExist(e) {
		t.Fatal("preview or list persisted a choice")
	}
	save := func(spec ...string) {
		t.Helper()
		plan, e := d.sharedPlan(spec)
		must(e)
		must(d.saveSharedSlots(plan))
	}
	save("default=1", "Lab=8")
	id := get("Lab").DeviceID
	add("Alpha")
	if get("Lab").Slot != 8 || get("Alpha").Slot != 2 {
		t.Fatal("new network displaced remembered choice")
	}
	catalogCall(t, d, false, "tun", "-map", "default=8")
	catalogCall(t, d, true, "archive", "Lab", "-apply", "-device-id", id)
	catalogCall(t, d, false, "tun", "-map", "Alpha=8")
	catalogCall(t, d, true, "restore", "Lab", "-apply", "-device-id", id)
	if get("Lab").Slot != 8 {
		t.Fatal("archive lost address")
	}
	save("Lab=1", "default=8")
	if get("Lab").Slot != 1 || get("default").Slot != 8 {
		t.Fatal("explicit swap not atomic")
	}
	catalogCall(t, d, true, "archive", "Lab", "-apply", "-device-id", id)
	catalogCall(t, d, true, "delete", "Lab", "-apply", "-device-id", id)
	if get("Alpha").Slot != 1 {
		t.Fatal("permanent delete failed to free a slot")
	}
	must(os.WriteFile(d.path(slotsFile), []byte("{"), 0600))
	if row := get("Alpha"); row.State != "owner" || !strings.Contains(row.SlotError, slotsFile) {
		t.Fatal("damaged preferences affected registration or were not reported", row)
	}
	catalogCall(t, d, false, "tun", "-map", "Alpha=2")
}
