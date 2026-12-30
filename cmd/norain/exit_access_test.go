package main

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"testing"
	"time"

	"norain.local/norain/internal/app"
	"norain.local/norain/internal/identity"
	"norain.local/norain/internal/network"
	"norain.local/norain/internal/proxy"
)

func TestExitAccessProposalCLI(t *testing.T) {
	root, owner, r := testOwner(t)
	admin, _ := identity.Generate("Deputy", "")
	guest, _ := identity.Generate("Guest", "")
	r, _ = r.Invite(owner, admin.Request())
	r, _ = r.Invite(owner, guest.Request())
	r, err := r.Grant(owner, admin.Device.ID(), []string{"exit"}, time.Now().Add(time.Hour), false)
	if err != nil {
		t.Fatal(err)
	}
	d := profile(t.TempDir())
	if err := identity.Write(d.path("device.key"), admin); err != nil {
		t.Fatal(err)
	}
	if err := d.save(r); err != nil {
		t.Fatal(err)
	}
	file := filepath.Join(t.TempDir(), "request.nra")
	args := []string{"-dir", string(d), "proxy", "access", "grant", "-id", guest.Device.ID(), "-out", file}
	if err := run(t.Context(), args); err != nil {
		t.Fatal(err)
	}
	req, err := identity.Read[proxy.ExitAccess](file)
	if err != nil || req.Action != "grant" || req.Actor != admin.Device.ID() || req.Target != guest.Device.ID() {
		t.Fatal(req, err)
	}
	if err := run(t.Context(), args); err == nil {
		t.Fatal("existing file overwritten")
	}
	raw, _ := os.ReadFile(file)
	if bytes.Contains(raw, []byte("Seed")) || bytes.Contains(raw, []byte("WirePrivate")) {
		t.Fatal("leaked private material")
	}
	if err := run(t.Context(), []string{"-dir", string(d), "proxy", "access", "review", "-file", file}); err == nil {
		t.Fatal("offline delegate approved request")
	}
	if err := root.save(r); err != nil {
		t.Fatal(err)
	}
	service, err := root.local()
	if err != nil {
		t.Fatal(err)
	}
	defer service.close()
	node, err := network.Start(t.Context(), owner, r, network.Options{Loopback: true})
	if err != nil {
		t.Fatal(err)
	}
	defer node.Close()
	rt, err := app.New(t.Context(), node, r, string(root))
	if err != nil {
		t.Fatal(err)
	}
	defer rt.Close()
	service.active.Store(rt)
	defer service.active.Store(nil)
	if _, err := rt.Do(t.Context(), app.Request{Action: "provide", Allow: []string{"Deputy"}}); err != nil {
		t.Fatal(err)
	}
	var out bytes.Buffer
	if err := root.exitAccess(t.Context(), []string{"review", "-file", file, "-json"}, &out); err != nil {
		t.Fatal(err)
	}
	var v proxy.AccessReview
	if err := json.Unmarshal(out.Bytes(), &v); err != nil || v.Digest == "" || v.Target != guest.Device.ID() {
		t.Fatal(err, out.String())
	}
	approved := []string{"-dir", string(root), "proxy", "access", "review", "-file", file, "-approve", v.Digest}
	if err := run(t.Context(), approved); err != nil {
		t.Fatal(err)
	}
	if err := run(t.Context(), approved); err == nil {
		t.Fatal("duplicate approval")
	}
	out.Reset()
	if err := root.exitAccess(t.Context(), []string{"history"}, &out); err != nil {
		t.Fatal(err)
	}
	var history []proxy.AccessDecision
	if err := json.Unmarshal(out.Bytes(), &history); err != nil || len(history) != 1 || history[0].Actor != admin.Device.ID() || history[0].Owner != owner.Device.ID() {
		t.Fatal(err, out.String())
	}
	// Roster replacement is written before the active runtime is reloaded.
	// A reviewed request must not be approved during that transition.
	file = filepath.Join(t.TempDir(), "withdraw.nra")
	if err := run(t.Context(), []string{"-dir", string(d), "proxy", "access", "revoke", "-id", guest.Device.ID(), "-out", file}); err != nil {
		t.Fatal(err)
	}
	out.Reset()
	if err := root.exitAccess(t.Context(), []string{"review", "-file", file, "-json"}, &out); err != nil {
		t.Fatal(err)
	}
	if err := json.Unmarshal(out.Bytes(), &v); err != nil || v.Action != "revoke" {
		t.Fatal(err)
	}
	current, err := r.Revoke(owner, admin.Device.ID())
	if err != nil {
		t.Fatal(err)
	}
	if err := root.save(current); err != nil {
		t.Fatal(err)
	}
	if err := run(t.Context(), []string{"-dir", string(root), "proxy", "access", "review", "-file", file, "-approve", v.Digest}); err == nil {
		t.Fatal("revoked administrator approved before runtime reload")
	}
}

func TestExitAccessSharedCLI(t *testing.T) {
	creator, _ := identity.Generate("Creator", "")
	provider, _ := identity.Generate("Exit", "")
	applicant, _ := identity.Generate("Member", "")
	r, err := identity.CreateShared(creator)
	if err != nil {
		t.Fatal(err)
	}
	for _, key := range []identity.Keys{provider, applicant} {
		r, err = r.Invite(creator, key.Request())
		if err != nil {
			t.Fatal(err)
		}
	}
	setup := func(k identity.Keys) profile {
		d := profile(t.TempDir())
		if err := identity.Write(d.path("device.key"), k); err != nil {
			t.Fatal(err)
		}
		if err := d.save(r); err != nil {
			t.Fatal(err)
		}
		return d
	}
	d, exit := setup(applicant), setup(provider)
	file := filepath.Join(t.TempDir(), "shared.nra")
	args := []string{"-dir", string(d), "proxy", "access", "grant", "-id", applicant.Device.ID(), "-out", file}
	if err := run(t.Context(), args); err == nil {
		t.Fatal("defaulted to a creator in shared mode")
	}
	if err := run(t.Context(), append(args, "-provider", provider.Device.ID())); err != nil {
		t.Fatal(err)
	}
	service, err := exit.local()
	if err != nil {
		t.Fatal(err)
	}
	defer service.close()
	node, err := network.Start(t.Context(), provider, r, network.Options{Loopback: true})
	if err != nil {
		t.Fatal(err)
	}
	defer node.Close()
	rt, err := app.New(t.Context(), node, r, string(exit))
	if err != nil {
		t.Fatal(err)
	}
	defer rt.Close()
	service.active.Store(rt)
	defer service.active.Store(nil)
	var out bytes.Buffer
	review := []string{"review", "-file", file, "-json"}
	if err := exit.exitAccess(t.Context(), review, &out); err == nil {
		t.Fatal("not an active provider")
	}
	if _, err := rt.Do(t.Context(), app.Request{Action: "provide", Allow: []string{"Creator"}}); err != nil {
		t.Fatal(err)
	}
	out.Reset()
	if err := exit.exitAccess(t.Context(), review, &out); err != nil {
		t.Fatal(err)
	}
	var v proxy.AccessReview
	if err := json.Unmarshal(out.Bytes(), &v); err != nil || v.Provider != provider.Device.ID() || v.Target != applicant.Device.ID() || v.Digest == "" {
		t.Fatal(err, out.String())
	}
	out.Reset()
	if err := exit.exitAccess(t.Context(), append(review, "-approve", v.Digest), &out); err != nil {
		t.Fatal(err)
	}
	var applied proxy.AccessReview
	if err := json.Unmarshal(out.Bytes(), &applied); err != nil || applied.Approved.IsZero() || applied.Provider == applied.Owner {
		t.Fatal(err, out.String())
	}
}
