package main

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"encoding/base64"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"reflect"
	"testing"

	"norain.local/norain/internal/identity"
	"norain.local/norain/internal/proxy"
)

func TestSnapshotPreservesPrivateProxySettings(t *testing.T) {
	d, k, r := testOwner(t)
	peer, err := identity.Generate("Exit", "")
	if err != nil {
		t.Fatal(err)
	}
	r, err = r.Invite(k, peer.Request())
	if err != nil {
		t.Fatal(err)
	}
	if err = d.save(r); err != nil {
		t.Fatal(err)
	}
	// A pending ACME order has an account key and no issued certificate.
	// Use a non-resolving directory. Snapshotting must work completely offline.
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	account, err := x509.MarshalECPrivateKey(key)
	if err != nil {
		t.Fatal(err)
	}
	opts := proxy.TLSOptions{Host: "edge.example.net", Bind: "192.0.2.1", Directory: "https://test.invalid/directory", Port: 1443, HTTPS: 8443, Challenge: "http-01", AgreeTOS: true}
	if err = identity.Write(d.path("acme.key"), map[string]any{"Options": opts, "Account": account}); err != nil {
		t.Fatal(err)
	}
	password := rand.Text()
	if err = identity.Write(d.path("app-proxy.key"), map[string]any{
		"Owner": r.Owner(), "Device": k.Device.ID(), "ExitID": peer.Device.ID(), "Exit": peer.Device.Name,
		"Joined": r.Members[0].Joined, "ExitJoined": r.Members[1].Joined, "Port": 18443, "Startup": false,
		"Local": proxy.Grant{User: rand.Text(), Password: password},
	}); err != nil {
		t.Fatal(err)
	}
	dest := filepath.Join(t.TempDir(), "copy")
	var out bytes.Buffer
	if err = d.upgrade([]string{"snapshot", "-offline", "-out", dest, "-json"}, &out); err != nil {
		t.Fatal(err)
	}
	if bytes.Contains(out.Bytes(), []byte(password)) || bytes.Contains(out.Bytes(), []byte(base64.StdEncoding.EncodeToString(account))) {
		t.Fatal("snapshot exposed private settings")
	}
	for _, name := range []string{"acme.key", "app-proxy.key"} {
		a, err := os.ReadFile(d.path(name))
		if err != nil {
			t.Fatal(err)
		}
		b, err := os.ReadFile(filepath.Join(dest, name))
		if err != nil || !bytes.Equal(a, b) {
			t.Fatalf("lost %s: %v", name, err)
		}
	}
}

func TestUpgradeRejectsDepartedLiveHandoff(t *testing.T) {
	d := profile(t.TempDir())
	departedProfile(t, d)
	admin, err := d.openControl(true)
	if err != nil {
		t.Fatal(err)
	}
	defer admin.close()
	if got := checkReport(t, d, true, "-live"); got.State != "revoked" || got.IP != "" {
		t.Fatalf("unjoined desktop was reported as active: %+v", got)
	}
	if err := d.upgrade([]string{"health", "-install", "-pid", fmt.Sprint(os.Getpid()), "-timeout", "300ms"}, io.Discard); err == nil {
		t.Fatal("desktop waiting for an invitation was treated as an active network")
	}
}

func TestUpgradePreservesDissolvedRecord(t *testing.T) {
	d, k, _ := testOwner(t)
	if err := run(t.Context(), []string{"-dir", string(d), "network", "authority", "dissolve", "-id", k.Device.ID(), "-version", "1", "-apply"}); err != nil {
		t.Fatal(err)
	}
	dest := filepath.Join(t.TempDir(), "snapshot")
	if err := d.upgrade([]string{"snapshot", "-offline", "-out", dest}, io.Discard); err != nil {
		t.Fatal(err)
	}
	for _, p := range []profile{d, profile(dest)} {
		got := checkReport(t, p, true, "-offline")
		if got.State != "revoked" || !got.Dissolved || got.IP != "" || got.OwnerID != k.Device.ID() || got.RosterVersion != 2 {
			t.Fatalf("unexpected dissolved report: %+v", got)
		}
	}
}

func TestUpgradeRequiresExactDepartureEvidence(t *testing.T) {
	d := profile(t.TempDir())
	joined := departedProfile(t, d)
	m, err := d.mark()
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		name string
		mark membershipMark
	}{
		{"missing", membershipMark{}},
		{"stale", membershipMark{Device: m.Device, Owner: m.Owner, Version: joined.Version, Signature: joined.Signature}},
		{"wrong signer", membershipMark{Device: m.Device, Owner: m.Device, Version: m.Version, Signature: m.Signature}},
		{"wrong device", membershipMark{Device: m.Owner, Owner: m.Owner, Version: m.Version, Signature: m.Signature}},
		{"same version conflict", membershipMark{Device: m.Device, Owner: m.Owner, Version: m.Version, Signature: joined.Signature}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var err error
			if tc.mark.Version == 0 {
				err = os.Remove(d.path(membershipFile))
			} else {
				err = identity.Write(d.path(membershipFile), tc.mark)
			}
			if err != nil {
				t.Fatal(err)
			}
			before := profileFiles(t, d)
			checkReport(t, d, false, "-allow-empty", "-offline")
			if err := d.upgrade([]string{"snapshot", "-out", filepath.Join(t.TempDir(), "copy")}, io.Discard); err == nil {
				t.Fatal("snapshot accepted unverified departure")
			}
			if !reflect.DeepEqual(profileFiles(t, d), before) {
				t.Fatal("upgrade changed unverified profile")
			}
		})
	}
	if err := identity.Write(d.path(membershipFile), m); err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"transfers.json", "provider.key", "proxy-settings.json"} {
		if err := os.WriteFile(d.path(name), []byte("{"), 0600); err != nil {
			t.Fatal(err)
		}
		checkReport(t, d, false, "-offline")
		if err := os.Remove(d.path(name)); err != nil {
			t.Fatal(err)
		}
	}
	checkReport(t, d, true, "-offline")
}

func TestSnapshotRejectsArchivedNetworkDestination(t *testing.T) {
	root, _, _ := testOwner(t)
	if err := run(t.Context(), []string{"-dir", string(root), "networks", "add", "Child"}); err != nil {
		t.Fatal(err)
	}
	archive := root.path("networks-archive")
	if err := os.Mkdir(archive, 0700); err != nil {
		t.Fatal(err)
	}
	dest := filepath.Join(archive, "Copy")
	for _, src := range []profile{root, profile(root.path("networks/Child"))} {
		if err := src.upgrade([]string{"snapshot", "-out", dest}, io.Discard); err == nil {
			t.Fatalf("snapshot from %s appeared as a restorable network", src)
		}
		if _, err := os.Lstat(dest); !os.IsNotExist(err) {
			t.Fatal("unexpected data inside archive")
		}
	}
}

// A 3.3.0 member keeps the owner's signed removal and its matching checkpoint.
// Use the same public membership operations as an authenticated leave request.
func departedProfile(t *testing.T, d profile) identity.Roster {
	t.Helper()
	owner, _, _ := testOwner(t)
	must := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	must(run(t.Context(), []string{"-dir", string(d), "network", "request", "-name", "Guest"}))
	guest, err := d.keys()
	must(err)
	must(run(t.Context(), []string{"-dir", string(owner), "network", "invite", "-file", d.path("Guest.request"), "-id", guest.Device.ID()}))
	joined, err := owner.read()
	must(err)
	must(run(t.Context(), []string{"-dir", string(d), "network", "join", "-file", owner.path("network.nri"), "-id", joined.Owner()}))
	me, ok := joined.Find(guest.Device.ID())
	if !ok {
		t.Fatal("guest not enrolled")
	}
	left, err := owner.RemoveSelf(me)
	must(err)
	must(d.RecordLeave(left))
	return joined
}

func TestUpgradePreservesDepartedNetwork(t *testing.T) {
	root, _, _ := testOwner(t)
	if err := run(t.Context(), []string{"-dir", string(root), "networks", "add", "Former"}); err != nil {
		t.Fatal(err)
	}
	child, err := root.selectNetwork("Former")
	if err != nil {
		t.Fatal(err)
	}
	joined := departedProfile(t, child)
	checkReport(t, root, true, "-live")
	checkReport(t, root, true, "-offline")
	got := checkReport(t, child, true, "-offline")
	if got.State != "revoked" || got.IP != "" || got.DeviceID == "" || got.OwnerID != joined.Owner() || got.RosterVersion != joined.Version+1 {
		t.Fatalf("unexpected departure status: %+v", got)
	}
	dest := filepath.Join(t.TempDir(), "snapshot")
	if err := root.upgrade([]string{"snapshot", "-offline", "-out", dest}, io.Discard); err != nil {
		t.Fatal(err)
	}
	cp := profile(filepath.Join(dest, "networks", "Former"))
	for _, name := range []string{"device.key", "network.nri", membershipFile} {
		src, err := os.ReadFile(child.path(name))
		if err != nil {
			t.Fatal(err)
		}
		saved, err := os.ReadFile(cp.path(name))
		if err != nil || !bytes.Equal(src, saved) {
			t.Fatalf("snapshot changed %s: %v", name, err)
		}
	}
	if err := run(t.Context(), []string{"-dir", string(cp), "start", "-loopback"}); err == nil {
		t.Fatal("snapshot started a departed node")
	}
	old := filepath.Join(t.TempDir(), "old.nri")
	if err := identity.Write(old, joined); err != nil {
		t.Fatal(err)
	}
	if err := run(t.Context(), []string{"-dir", string(cp), "network", "join", "-file", old, "-id", joined.Owner()}); err == nil {
		t.Fatal("snapshot accepted an old invitation")
	}
}
