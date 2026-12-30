package main

import (
	"bytes"
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"testing"

	"norain.local/norain/internal/identity"
)

// Exercise the same authenticated loopback endpoint used by the desktop.
func authorityRequest(t *testing.T, d profile, args ...string) (string, string) {
	t.Helper()
	return desktopAuthorityCall(t, d, map[string]any{"Action": "authority", "AuthorityArgs": args})
}

func desktopAuthorityCall(t *testing.T, d profile, payload map[string]any) (string, string) {
	t.Helper()
	a := &admin{endpoint: endpoint{Addr: "127.0.0.1:43000", Token: "test"}, d: d}
	body, err := json.Marshal(payload)
	if err != nil {
		t.Fatal(err)
	}
	req := httptest.NewRequest(http.MethodPost, "http://"+a.Addr+"/api", bytes.NewReader(body))
	req.Header.Set("Authorization", "Bearer "+a.Token)
	res := httptest.NewRecorder()
	a.ServeHTTP(res, req)
	var reply struct{ Message, Error string }
	if res.Code != http.StatusOK || json.Unmarshal(res.Body.Bytes(), &reply) != nil {
		t.Fatal(res.Code, res.Body.String())
	}
	return reply.Message, reply.Error
}

func TestSharedCreationFromCommandAndDesktop(t *testing.T) {
	cli, desktop, legacy := profile(t.TempDir()), profile(t.TempDir()), profile(t.TempDir())
	command := func(d profile, args ...string) error {
		return run(t.Context(), append([]string{"-dir", string(d), "network"}, args...))
	}
	if err := command(cli, "request", "-name", "CLI", "-shared"); err == nil {
		t.Fatal("shared flag accepted outside create")
	}
	if err := command(cli, "create", "-name", "CLI", "-shared"); err != nil {
		t.Fatal(err)
	}
	if _, err := desktopAuthorityCall(t, desktop, map[string]any{"Action": "create-shared", "Name": "Desktop"}); err != "" {
		t.Fatal(err)
	}
	if err := command(legacy, "create", "-name", "Owner"); err != nil {
		t.Fatal(err)
	}
	if err := command(legacy, "create", "-name", "Owner", "-shared"); err == nil {
		t.Fatal("existing network became shared")
	}
	for _, d := range []profile{cli, desktop, legacy} {
		msg, err := authorityRequest(t, d, "list", "-json")
		var value struct {
			Shared  *bool
			State   string
			Members []struct {
				Active bool
				Scopes []string
			}
		}
		if err != "" || json.Unmarshal([]byte(msg), &value) != nil || value.Shared == nil || *value.Shared != (d != legacy) {
			t.Fatalf("mode mismatch %q %q", msg, err)
		}
		if d == legacy && value.State != "owner" {
			t.Fatal("default management changed")
		}
		if d != legacy && (value.State != "member" || len(value.Members) != 1 || !value.Members[0].Active || len(value.Members[0].Scopes) != 4) {
			t.Fatal("shared founder status", msg)
		}
	}
}

func TestAuthorityReadLegacyOwner(t *testing.T) {
	d, k, r := testOwner(t)
	msg, failure := authorityRequest(t, d, "list", "-json")
	if failure != "" {
		t.Fatal(failure)
	}
	var got struct {
		OwnerID  string `json:"owner_id"`
		DeviceID string `json:"device_id"`
		State    string
		Version  uint64
		Members  []struct{ Name, ID, IP string }
		Audit    []any
	}
	if err := json.Unmarshal([]byte(msg), &got); err != nil {
		t.Fatal(err)
	}
	if got.State != "owner" || got.OwnerID != r.Owner() || got.DeviceID != k.Device.ID() || got.Version != 1 ||
		len(got.Members) != 1 || got.Members[0].Name != "Example" || got.Members[0].ID != got.OwnerID || got.Members[0].IP != "10.66.0.1" ||
		got.Audit == nil || strings.Contains(msg, "Seed") || strings.Contains(msg, "WirePrivate") {
		t.Fatalf("unexpected authority report: %s", msg)
	}
	if err := run(t.Context(), []string{"-dir", string(d), "network", "authority", "list", "-json"}); err != nil {
		t.Fatal(err)
	}
}

func TestSharedInvitationPreviewAndDissolution(t *testing.T) {
	a, b, c := profile(t.TempDir()), profile(t.TempDir()), profile(t.TempDir())
	cmd := func(d profile, ok bool, args ...string) {
		t.Helper()
		err := run(t.Context(), append([]string{"-dir", string(d), "network"}, args...))
		if (err == nil) != ok {
			t.Fatalf("network %v success=%t: %v", args, ok, err)
		}
	}
	cmd(a, true, "create", "-name", "A", "-shared")
	cmd(b, true, "request", "-name", "B")
	cmd(c, true, "request", "-name", "C")
	key := func(d profile) string {
		k, e := d.keys()
		if e != nil {
			t.Fatal(e)
		}
		return k.Device.ID()
	}
	root, member, guest := key(a), key(b), key(c)
	cmd(a, true, "invite", "-file", b.path("B.request"), "-id", member)
	cmd(b, true, "join", "-file", a.path("network.nri"), "-id", root, "-preview")
	if _, e := os.Stat(b.path("network.nri")); !os.IsNotExist(e) {
		t.Fatal("preview committed the invitation")
	}
	pre := map[string]any{"Action": "join-preview", "Folder": a.path("network.nri"), "ID": guest}
	if _, err := desktopAuthorityCall(t, b, pre); err == "" {
		t.Fatal("accepted wrong network fingerprint")
	}
	pre["ID"] = root
	text, err := desktopAuthorityCall(t, b, pre)
	var reply struct {
		Shared bool
		SHA256 string
	}
	if err != "" || json.Unmarshal([]byte(text), &reply) != nil || !reply.Shared || len(reply.SHA256) != 64 {
		t.Fatal(text, err)
	}
	pre["Action"] = "join"
	pre["SHA256"] = strings.Repeat("a", 64)
	if _, err := desktopAuthorityCall(t, b, pre); err == "" {
		t.Fatal("accepted changed invitation")
	}
	pre["SHA256"] = reply.SHA256
	if _, err := desktopAuthorityCall(t, b, pre); err != "" {
		t.Fatal(err)
	}
	cmd(b, false, "authority", "transfer", "-id", root, "-version", "2", "-apply")
	cmd(b, false, "authority", "delegate", "-id", root, "-scopes", "invite", "-version", "2", "-apply")
	cmd(b, true, "authority", "remove", "-id", root, "-version", "2", "-apply")
	cmd(b, true, "authority", "invite", "-id", guest, "-file", c.path("C.request"), "-version", "3")
	msg, failure := desktopAuthorityCall(t, b, map[string]any{"Action": "invite", "ID": guest, "Folder": c.path("C.request")})
	if failure != "" || !strings.Contains(msg, root) || strings.Contains(msg, member) {
		t.Fatalf("invitation advertised wrong fingerprint %q %q", msg, failure)
	}
	cmd(c, true, "join", "-file", b.path("network.nri"), "-id", root)
	cmd(c, false, "authority", "dissolve", "-id", member, "-version", "4", "-apply")
	cmd(c, true, "authority", "dissolve", "-id", guest, "-version", "4", "-apply")
	cmd(b, true, "authority", "import", "-file", c.path("network.nri"), "-id", root, "-version", "4", "-apply")
	msg, e := authorityRequest(t, b, "list", "-json")
	if e != "" || !strings.Contains(msg, `"shared":true`) || !strings.Contains(msg, `"state":"dissolved"`) {
		t.Fatal(msg, e)
	}
}

func TestAuthorityConfirmedTransfer(t *testing.T) {
	d, k, _ := testOwner(t)
	target, err := identity.Generate("NewOwner", "")
	if err != nil {
		t.Fatal(err)
	}
	path := d.path("NewOwner.request")
	if err := identity.Write(path, target.Request()); err != nil {
		t.Fatal(err)
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	args := []string{"invite", "-file", path, "-id", target.Device.ID(), "-version", "1", "-apply", "-sha256"}
	if _, problem := authorityRequest(t, d, append(args, strings.Repeat("0", 64))...); problem == "" {
		t.Fatal("accepted changed file")
	}
	if _, problem := authorityRequest(t, d, append(args, fmt.Sprintf("%x", sha256.Sum256(raw)))...); problem != "" {
		t.Fatal(problem)
	}
	args = []string{"transfer", "-id", target.Device.ID(), "-version", "2"}
	before, err := os.ReadFile(d.path("network.nri"))
	if err != nil {
		t.Fatal(err)
	}
	if msg, problem := authorityRequest(t, d, args...); problem != "" || !strings.Contains(msg, target.Device.ID()) || !strings.Contains(msg, "虚拟 IP") {
		t.Fatalf("incomplete transfer preview: %q %q", msg, problem)
	}
	ln, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	ep := endpoint{Addr: ln.Addr().String(), Token: strings.Repeat("X", 40), CoreVersion: "3.3.0"}
	if err := identity.Write(d.path("control.key"), ep); err != nil {
		t.Fatal(err)
	}
	if _, problem := authorityRequest(t, d, append(args, "-apply")...); problem == "" {
		t.Fatal("live incompatible core accepted transfer")
	}
	if after, err := os.ReadFile(d.path("network.nri")); err != nil || !bytes.Equal(before, after) {
		t.Fatal("preview or refusal changed roster")
	}
	if err := os.Remove(d.path("control.key")); err != nil {
		t.Fatal(err)
	}
	if _, problem := authorityRequest(t, d, append(args, "-apply")...); problem != "" {
		t.Fatal(problem)
	}
	if _, problem := authorityRequest(t, d, append(args, "-apply")...); problem == "" {
		t.Fatal("replayed transfer")
	}
	r, err := d.read()
	if err != nil || r.Owner() != target.Device.ID() || r.Version != 3 {
		t.Fatal("unexpected new owner", err)
	}
	old, ok := r.Find(k.Device.ID())
	if !ok || old.IP.String() != "10.66.0.2" {
		t.Fatal("former owner not demoted correctly")
	}
}

func TestAuthorityConcurrentTransfersChooseOneSuccessor(t *testing.T) {
	d, owner, r := testOwner(t)
	var ids []string
	for _, name := range []string{"B", "C"} {
		k, err := identity.Generate(name, "")
		if err != nil {
			t.Fatal(err)
		}
		r, err = r.Invite(owner, k.Request())
		if err != nil {
			t.Fatal(err)
		}
		ids = append(ids, k.Device.ID())
	}
	if err := d.save(r); err != nil {
		t.Fatal(err)
	}
	type result struct {
		id  string
		err error
	}
	results := make(chan result, 2)
	start := make(chan struct{})
	for _, id := range ids {
		go func() {
			<-start
			err := run(t.Context(), []string{"-dir", string(d), "network", "authority", "transfer", "-id", id, "-version", "3", "-apply"})
			results <- result{id, err}
		}()
	}
	close(start)
	one, two := <-results, <-results
	if (one.err == nil) == (two.err == nil) {
		t.Fatalf("expected exactly one commit, got %v and %v", one.err, two.err)
	}
	if one.err != nil {
		one = two
	}
	after, err := d.read()
	if err != nil || after.Owner() != one.id || after.Version != 4 || len(after.Audit()) != 1 {
		t.Fatalf("ownership conflict: %v v%d", err, after.Version)
	}
}
