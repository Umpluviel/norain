package main

import (
	"bytes"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"

	"norain.local/norain/internal/identity"
)

func TestNoBrowserEntry(t *testing.T) {
	a := &admin{endpoint: endpoint{Addr: "127.0.0.1:43000", Token: "test"}}
	for _, path := range []string{"/", "/api"} {
		req := httptest.NewRequest(http.MethodGet, "http://"+a.Addr+path, nil)
		res := httptest.NewRecorder()
		a.ServeHTTP(res, req)
		if res.Code < 400 || bytes.Contains(res.Body.Bytes(), []byte("<html")) {
			t.Fatal("unexpected web UI")
		}
	}
}

func TestEnrollment(t *testing.T) {
	a, b := profile(t.TempDir()), profile(t.TempDir())
	call := func(d profile, ok bool, args ...string) {
		t.Helper()
		e := run(t.Context(), append([]string{"-dir", string(d), "network"}, args...))
		if (e == nil) != ok {
			t.Fatalf("%v: expected success=%v, got %v", args, ok, e)
		}
	}
	call(a, true, "create", "-name", "A", "-addr", "127.0.0.1:40880")
	call(b, true, "request", "-name", "B")
	ka, _ := a.keys()
	kb, _ := b.keys()
	request := b.path("B.request")
	call(a, false, "invite", "-file", request, "-id", ka.Device.ID())
	call(a, true, "invite", "-file", request, "-id", kb.Device.ID())
	call(a, false, "invite", "-file", request, "-id", kb.Device.ID())
	invitation := a.path("network.nri")
	for _, path := range []string{request, invitation} {
		raw, e := os.ReadFile(path)
		if e != nil || bytes.Contains(raw, []byte("Seed")) || bytes.Contains(raw, []byte("WirePrivate")) {
			t.Fatal("unexpected secret fields or unreadable invitation")
		}
	}
	call(b, false, "join", "-file", invitation, "-id", kb.Device.ID())
	call(b, true, "join", "-file", invitation, "-id", ka.Device.ID())
	call(b, false, "join", "-file", invitation, "-id", ka.Device.ID())
	call(b, false, "remove", "-name", "A")
	r, e := b.read()
	if e != nil {
		t.Fatal(e)
	}
	r.Version++
	r.Members[1].Name = "forged"
	fake := filepath.Join(t.TempDir(), "forged.nri")
	if e = identity.Write(fake, r); e != nil {
		t.Fatal(e)
	}
	call(b, false, "join", "-file", fake, "-id", ka.Device.ID())
	call(a, true, "remove", "-name", "B")
	call(b, false, "join", "-file", invitation, "-id", ka.Device.ID())
	call(a, false, "create", "-name", "A")
	call(b, true, "list")
}

func TestBadRequest(t *testing.T) {
	k, e := identity.Generate("B", "")
	if e != nil {
		t.Fatal(e)
	}
	req := k.Request()
	req.Device.Address = "192.168.1.1:8080"
	if req.Validate() == nil {
		t.Fatal("accepted tampered request")
	}
	if _, e = identity.Generate("B", "10.66.0.2:443"); e == nil {
		t.Fatal("control route would loop")
	}
}
