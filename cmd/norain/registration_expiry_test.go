package main

import (
	"fmt"
	"os"
	"strings"
	"testing"
	"testing/synctest"
	"time"

	"norain.local/norain/internal/identity"
)

func TestRegistrationRejectsExpiredIdentity(t *testing.T) {
	guest, owner, pending := profile(t.TempDir()), profile(t.TempDir()), profile(t.TempDir())
	synctest.Test(t, func(t *testing.T) {
		call := func(d profile, args ...string) error {
			return run(t.Context(), append([]string{"-dir", string(d), "network"}, args...))
		}
		must := func(e error) {
			t.Helper()
			if e != nil {
				t.Fatal(e)
			}
		}
		must(call(owner, "create", "-name", "Owner", "-shared"))
		must(call(guest, "request", "-name", "Guest"))
		must(call(pending, "request", "-name", "Pending"))
		key, e := guest.keys()
		must(e)
		late, e := pending.keys()
		must(e)
		issuer, e := owner.keys()
		must(e)
		must(call(owner, "invite", "-file", guest.path("Guest.request"), "-id", key.Device.ID()))
		// Let the signed invitation and two private identities age without
		// changing the host clock or obtaining any external certificates.
		if warning := key.Device.ExpiryWarning(); warning != "" {
			t.Fatal("warned on a fresh certificate", warning)
		}
		time.Sleep(150 * 24 * time.Hour)
		for _, days := range []int{30, 7, 1} {
			if warning := key.Device.ExpiryWarning(); !strings.Contains(warning, fmt.Sprintf("%d 天", days)) {
				t.Fatalf("missing renewal notice at %d days: %s", days, warning)
			}
			must(key.Device.CheckCurrent())
			switch days {
			case 30:
				time.Sleep(23 * 24 * time.Hour)
			case 7:
				time.Sleep(6 * 24 * time.Hour)
			case 1:
				time.Sleep(2 * 24 * time.Hour)
			}
		}
		if !strings.Contains(key.Device.ExpiryWarning(), "过期") {
			t.Fatal("expired certificate warning disappeared")
		}
		reject := func(err error) {
			t.Helper()
			if err == nil || !strings.Contains(err.Error(), "证书") {
				t.Errorf("missing certificate warning: %v", err)
			}
		}
		reject(call(guest, "request", "-name", "Guest"))
		reject(call(guest, "join", "-file", owner.path("network.nri"), "-id", issuer.Device.ID(), "-preview"))
		reject(call(guest, "join", "-file", owner.path("network.nri"), "-id", issuer.Device.ID()))
		if _, err := os.Lstat(guest.path("network.nri")); !os.IsNotExist(err) {
			t.Error("expired join committed")
		}
		reject(call(pending, "create", "-name", "Pending"))
		fresh, e := identity.Generate("Fresh", "")
		must(e)
		for _, create := range []func(identity.Keys) (identity.Roster, error){identity.Create, identity.CreateShared} {
			r, e := create(fresh)
			must(e)
			_, e = r.Invite(fresh, late.Request())
			reject(e)
		}
		seen, e := owner.read()
		must(e)
		if len(seen.Members) != 2 {
			t.Fatal("old signed membership must remain readable")
		}
	})
}
