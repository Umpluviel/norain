package main

import (
	"bytes"
	"errors"
	"fmt"
	"os"
	"testing"

	"norain.local/norain/internal/identity"
	"norain.local/norain/internal/network"
)

func TestRegistrationConcurrentLocalAndRemote(t *testing.T) {
	dir := profile(t.TempDir())
	must := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	must(run(t.Context(), []string{"-dir", string(dir), "network", "create", "-shared", "-name", "Owner"}))
	owner, err := dir.keys()
	must(err)
	base, err := dir.read()
	must(err)
	b, err := identity.Generate("B", "")
	must(err)
	base, err = base.Invite(owner, b.Request())
	must(err)
	must(dir.save(base))
	c, err := identity.Generate("C", "")
	must(err)
	d, err := identity.Generate("D", "")
	must(err)
	local, err := base.Invite(owner, c.Request())
	must(err)
	remote, err := base.Invite(b, d.Request())
	must(err)
	// The node verified remote against base. A CLI invite just won the disk lock.
	must(dir.save(local))
	if err = dir.syncRoster(remote); !errors.Is(err, network.ErrUpdated) {
		t.Fatalf("expected reload after merge, got %v", err)
	}
	merged, err := dir.read()
	must(err)
	must(merged.VerifySuccessor(local))
	must(merged.VerifySuccessor(remote))
	if len(merged.Members) != 4 {
		t.Fatal("dropped an invitation")
	}
	if err = dir.syncRoster(remote); !errors.Is(err, network.ErrUpdated) {
		t.Fatalf("stale peer caused a write: %v", err)
	}
	checkReport(t, dir, true, "-offline")
}

func TestRegistrationParallelSharedInvitations(t *testing.T) {
	nodes := map[string]profile{}
	ids := map[string]string{}
	must := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	cli := func(name string, args ...string) error {
		return run(t.Context(), append([]string{"-dir", string(nodes[name]), "network"}, args...))
	}
	for _, name := range []string{"A", "B", "C", "D", "E"} {
		nodes[name] = profile(t.TempDir())
		if name == "A" {
			must(cli(name, "create", "-shared", "-name", name))
		} else {
			must(cli(name, "request", "-name", name))
		}
		k, err := nodes[name].keys()
		must(err)
		ids[name] = k.Device.ID()
	}
	join := func(a, b string) {
		t.Helper()
		must(cli(a, "invite", "-id", ids[b], "-file", nodes[b].path(b+".request")))
		must(cli(b, "join", "-id", ids["A"], "-file", nodes[a].path("network.nri")))
	}
	join("A", "B")
	join("A", "C")
	join("B", "D")
	if nodes["C"].describeNetwork("default").IP == nodes["D"].describeNetwork("default").IP {
		t.Error("parallel issuers picked the same free address")
	}
	// Both branches are valid. One issuer continues before synchronization.
	join("B", "E")
	importFrom := func(target, source string) {
		t.Helper()
		path := nodes[target].path("network.nri")
		before, err := os.ReadFile(path)
		must(err)
		row := nodes[target].describeNetwork("default")
		args := []string{"authority", "import", "-file", nodes[source].path("network.nri"), "-id", ids["A"], "-version", fmt.Sprint(row.RosterVersion)}
		must(cli(target, args...))
		after, err := os.ReadFile(path)
		must(err)
		if !bytes.Equal(before, after) {
			t.Fatal("preview committed")
		}
		must(cli(target, append(args, "-apply")...))
	}
	importFrom("A", "B")
	importFrom("B", "C")
	importFrom("C", "B")
	importFrom("D", "B")
	importFrom("E", "A")
	expected, err := nodes["A"].read()
	must(err)
	seen := map[string]bool{}
	for name, d := range nodes {
		row := d.describeNetwork("default")
		if row.State != "member" || row.RosterVersion != 5 || row.DeviceID != ids[name] || !row.Shared || seen[row.IP] {
			t.Fatalf("invalid converged membership %s v%d ip %s %s", name, row.RosterVersion, row.IP, row.Error)
		}
		seen[row.IP] = true
		r, e := d.read()
		must(e)
		if !bytes.Equal(r.Signature, expected.Signature) || len(r.Members) != 5 {
			t.Fatal("inconsistent merged identity", name)
		}
		checkReport(t, d, true, "-offline")
	}
}

func TestRegistrationSharedDoubleApproval(t *testing.T) {
	guest := profile(t.TempDir())
	must := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	a, err := identity.Generate("A", "")
	must(err)
	b, err := identity.Generate("B", "")
	must(err)
	c, err := identity.Generate("C", "")
	must(err)
	base, err := identity.CreateShared(a)
	must(err)
	base, err = base.Invite(a, b.Request())
	must(err)
	left, err := base.Invite(a, c.Request())
	must(err)
	right, err := base.Invite(b, c.Request())
	must(err)
	must(identity.Write(guest.path("device.key"), c))
	must(guest.save(left))
	file := guest.path("second.nri")
	must(identity.Write(file, right))
	preview, hash, err := guest.checkInvitation(c, file, base.Owner(), "")
	must(err)
	must(preview.VerifySuccessor(left))
	must(preview.VerifySuccessor(right))
	must(run(t.Context(), []string{"-dir", string(guest), "network", "join", "-file", file, "-id", base.Owner(), "-sha256", hash}))
	final, err := guest.read()
	must(err)
	if !bytes.Equal(preview.Signature, final.Signature) || len(final.Members) != 3 {
		t.Fatal("duplicate approval changed membership")
	}
	if _, _, err = guest.checkInvitation(c, file, base.Owner(), ""); err == nil {
		t.Fatal("replayed an already included invite")
	}
}
