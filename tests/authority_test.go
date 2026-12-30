package tests

import (
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"testing"
)

// Exercise the installed command surface with isolated profiles. No owner
// process runs during delegation, so changes must work via signed rosters.
func TestAuthorityCLI(t *testing.T) {
	root := t.TempDir()
	exe := filepath.Join(root, "norain.exe")
	if out, err := exec.CommandContext(t.Context(), "go", "build", "-o", exe, "../cmd/norain").CombinedOutput(); err != nil {
		t.Fatalf("build: %v %s", err, out)
	}
	invoke := func(ok bool, node string, args ...string) []byte {
		t.Helper()
		cmd := exec.CommandContext(t.Context(), exe, append([]string{"-dir", filepath.Join(root, node), "network"}, args...)...)
		out, err := cmd.CombinedOutput()
		if (err == nil) != ok {
			t.Fatalf("%s %v: %v %s", node, args, err, out)
		}
		return out
	}
	run := func(node string, args ...string) []byte {
		t.Helper()
		return invoke(true, node, args...)
	}
	run("A", "create", "-name", "A")
	type state struct {
		OwnerID  string `json:"owner_id"`
		DeviceID string `json:"device_id"`
		Version  uint64 `json:"version"`
		State    string `json:"state"`
		Members  []struct {
			ID, Issuer, Expires string
			Scopes              []string
			Active, Redelegate  bool
		}
		Audit []struct{ Action, Actor, Target string }
	}
	status := func(node string) state {
		t.Helper()
		var data state
		if err := json.Unmarshal(run(node, "authority", "list", "-json"), &data); err != nil {
			t.Fatal(err)
		}
		return data
	}
	report := status("A")
	if report.OwnerID == "" || report.OwnerID != report.DeviceID || report.Version != 1 || report.State != "owner" {
		t.Fatalf("initial network: %+v", report)
	}
	request := func(node string) string {
		t.Helper()
		id := regexp.MustCompile("id=([a-f0-9]{64})").FindSubmatch(run(node, "request", "-name", node))
		if len(id) != 2 {
			t.Fatal("missing device ID")
		}
		return string(id[1])
	}
	a, b, c := report.OwnerID, request("B"), request("C")
	file := func(node string) string { return filepath.Join(root, node, "network.nri") }
	req := func(node string) string { return filepath.Join(root, node, node+".request") }
	run("A", "invite", "-file", req("B"), "-id", b)
	run("B", "join", "-file", file("A"), "-id", a)
	initial, err := os.ReadFile(file("A"))
	if err != nil {
		t.Fatal(err)
	}
	run("A", "authority", "delegate", "-id", b, "-scopes", "invite", "-ttl", "24h")
	invoke(false, "A", "authority", "delegate", "-id", b, "-scopes", "invite", "-version", "1", "-apply")
	invoke(false, "A", "authority", "transfer", "-id", b[:16], "-version", "2", "-apply")
	invoke(false, "A", "authority", "transfer", "-id", b, "-apply")
	if after, err := os.ReadFile(file("A")); err != nil || string(initial) != string(after) {
		t.Fatal("preview or rejected operation changed roster")
	}
	run("A", "authority", "delegate", "-id", b, "-scopes", "invite", "-ttl", "24h", "-version", "2", "-apply")
	run("B", "authority", "import", "-file", file("A"), "-id", a, "-version", "2", "-apply")
	info := status("B")
	if len(info.Members) != 2 || info.Members[1].Issuer != a || !info.Members[1].Active || info.Members[1].Expires == "" || len(info.Audit) != 1 || info.Audit[0].Action != "delegate" {
		t.Fatalf("grant not visible: %+v", info)
	}
	run("B", "authority", "invite", "-file", req("C"), "-id", c, "-version", "3", "-apply")
	run("C", "join", "-file", file("B"), "-id", a)
	invoke(false, "B", "authority", "remove", "-id", c, "-version", "4", "-apply")
	run("A", "authority", "import", "-file", file("B"), "-id", a, "-version", "3", "-apply")
	run("A", "authority", "revoke", "-id", b, "-version", "4", "-apply")
	run("B", "authority", "import", "-file", file("A"), "-id", a, "-version", "4", "-apply")
	d := request("D")
	invoke(false, "B", "invite", "-id", d, "-file", req("D"))
	run("A", "authority", "transfer", "-id", c, "-version", "5", "-apply")
	if got := status("A"); got.OwnerID != c || got.State != "member" {
		t.Fatal("former owner still active")
	}
	invoke(false, "A", "remove", "-name", "B")
	invoke(false, "C", "authority", "import", "-file", file("A"), "-id", a, "-version", "4", "-apply")
	run("C", "authority", "import", "-file", file("A"), "-id", c, "-version", "4", "-apply")
	run("C", "authority", "remove", "-id", b, "-version", "6", "-apply")
	invoke(false, "C", "authority", "dissolve", "-id", a, "-version", "7", "-apply")
	run("C", "authority", "dissolve", "-id", c, "-version", "7", "-apply")
	run("A", "authority", "import", "-file", file("C"), "-id", c, "-version", "6", "-apply")
	if got := status("A"); got.State != "dissolved" || got.Version != 8 || len(got.Members) != 0 || len(got.Audit) != 6 {
		t.Fatalf("bad dissolved state %+v", got)
	}
	invoke(false, "C", "invite", "-id", d, "-file", req("D"))
}
