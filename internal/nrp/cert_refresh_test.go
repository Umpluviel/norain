package nrp

import (
	"context"
	"path/filepath"
	"testing"
	"time"

	"norain.local/norain/internal/control"
)

func TestCertificateRefresh180DaysAndLiveTLS(t *testing.T) {
	root := filepath.Join(t.TempDir(), "lab")
	if _, e := Init(root); e != nil {
		t.Fatal(e)
	}
	authority := filepath.Join(t.TempDir(), "issuer")
	var csr, leaf, ca []byte
	var info Object
	for _, id := range []string{"S1", "C1"} {
		home := filepath.Join(root, id)
		var e error
		csr, info, e = CertificateRequest(home)
		if e != nil {
			t.Fatal(e)
		}
		leaf, ca, e = SignRefreshRequest(authority, info["network"].(string), id, info["role"].(string), info["key_sha256"].(string), csr, false)
		if e != nil {
			t.Fatal(e)
		}
		cert, _ := parsePEMCertificate(leaf)
		if cert.NotAfter.Sub(cert.NotBefore) > DeviceCertificateLifetime || time.Until(cert.NotAfter) < 179*24*time.Hour {
			t.Fatal("wrong validity")
		}
		if _, e = InstallRefreshedCertificate(home, leaf, ca, true); e != nil {
			t.Fatal(e)
		}
	}
	n, e := Load(filepath.Join(root, "C1"))
	if e != nil {
		t.Fatal(e)
	}
	previous := n.Fingerprint
	previousOwner, e := n.OperationOwner()
	if e != nil {
		t.Fatal(e)
	}
	leaf, ca, e = SignRefreshRequest(authority, n.Network, n.Device, "client", info["key_sha256"].(string), csr, true)
	if e != nil {
		t.Fatal(e)
	}
	if _, e = InstallRefreshedCertificate(n.Home, leaf, ca, false); e != nil {
		t.Fatal(e)
	}
	cfg, e := n.currentTLSConfig()
	if e != nil {
		t.Fatal(e)
	}
	if digestHex(cfg.Certificates[0].Certificate[0]) == previous {
		t.Fatal("live config kept old certificate")
	}
	if !n.certificateOwnerMatches(previous) {
		t.Fatal("same-key settings owner lost")
	}
	if owner, e := n.OperationOwner(); e != nil || owner != previousOwner {
		t.Fatal("managed operation ownership changed on renewal", e)
	}
	if _, _, e = SignRefreshRequest(authority, n.Network, n.Device, "client", "0000000000000000000000000000000000000000000000000000000000000000", csr, true); e == nil {
		t.Fatal("wrong public key accepted")
	}
	other := filepath.Join(t.TempDir(), "other")
	badLeaf, badCA, e := SignRefreshRequest(other, n.Network, n.Device, "client", info["key_sha256"].(string), csr, true)
	if e != nil {
		t.Fatal(e)
	}
	if _, e = InstallRefreshedCertificate(n.Home, badLeaf, badCA, false); e == nil {
		t.Fatal("CA key changed without bootstrap")
	}
}

func TestGrantRenewalDoesNotCloseActiveContext(t *testing.T) {
	root := filepath.Join(t.TempDir(), "lab")
	if _, e := Init(root); e != nil {
		t.Fatal(e)
	}
	n, e := Load(filepath.Join(root, "S1"))
	if e != nil {
		t.Fatal(e)
	}
	store := control.NewStore(n.Network, "owner", "")
	g, e := store.SubmitRequest(n.Network, "C1", "S1", "ip_tunnel", 1, "r")
	if e != nil {
		t.Fatal(e)
	}
	g, e = store.Approve(g.ID, "S1", "a")
	if e != nil {
		t.Fatal(e)
	}
	g, snap, e := store.CheckGrantWithEpoch(n.Network, "C1", "S1", "ip_tunnel", time.Now())
	if e != nil {
		t.Fatal(e)
	}
	s := &Service{node: n, store: store, ctx: context.Background()}
	ctx, stop, e := s.bindGrantContext(t.Context(), g, snap, "C1", "ip_tunnel", nil, true)
	if e != nil {
		t.Fatal(e)
	}
	defer stop()
	if _, e = store.RenewApproved(g.ID, "S1", 60, "renew"); e != nil {
		t.Fatal(e)
	}
	select {
	case <-ctx.Done():
		t.Fatal("renewed context cancelled at original expiry")
	case <-time.After(1200 * time.Millisecond):
	}
	if _, e = store.Revoke(g.ID, "S1", "manual", "revoke"); e != nil {
		t.Fatal(e)
	}
	select {
	case <-ctx.Done():
	case <-time.After(time.Second):
		t.Fatal("renewal bypassed revocation")
	}
}
