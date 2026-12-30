package main

import (
	"norain.local/norain/internal/identity"
	"testing"
)

func TestRegistrationInterruptedDissolution(t *testing.T) {
	for _, point := range []string{"prepared", "committed", "previous-build"} {
		t.Run(point, func(t *testing.T) {
			d := profile(t.TempDir())
			must := func(e error) {
				t.Helper()
				if e != nil {
					t.Fatal(e)
				}
			}
			cli := func(args ...string) error { return run(t.Context(), append([]string{"-dir", string(d)}, args...)) }
			must(cli("network", "create", "-name", "A", "-shared"))
			k, e := d.keys()
			must(e)
			first, e := d.read()
			must(e)
			done, e := first.Dissolve(k)
			must(e)
			if point != "previous-build" {
				before, after := checkpoint(k.Device.ID(), first), checkpoint(k.Device.ID(), done)
				before.Next = &after
				must(identity.Write(d.path(membershipFile), before))
			}
			if point == "prepared" {
				if row := d.describeNetwork("default"); row.State != "member" || row.RosterVersion != 1 {
					t.Fatal(row.State, row.Error)
				}
				must(cli("network", "authority", "dissolve", "-id", k.Device.ID(), "-version", "1", "-apply"))
			} else {
				must(identity.Write(d.path("network.nri"), done))
			}
			if row := d.describeNetwork("default"); row.State != "dissolved" {
				t.Fatal(row.State, row.Error)
			}
			if !checkReport(t, d, true, "-offline").Dissolved {
				t.Fatal("offline check did not recognize dissolution")
			}
			must(cli("up", "-loopback"))
			m, e := d.mark()
			must(e)
			if m.Next != nil || m.Version != 2 {
				t.Fatal("startup did not finalize committed state")
			}
			must(identity.Write(d.path("network.nri"), first))
			if _, e = d.read(); e == nil {
				t.Fatal("rolled back a completed dissolution")
			}
		})
	}
}
