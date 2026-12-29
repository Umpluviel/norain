package app

import (
	"bytes"
	"encoding/json"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"norain.local/norain/internal/identity"
	"norain.local/norain/internal/network"
	"norain.local/norain/internal/network/tunnel"
	"norain.local/norain/internal/proxy"
)

func TestSavedPolicyRejectsReusedMemberName(t *testing.T) {
	a, _ := preferenceFixture(t, "")
	owner, _ := identity.Generate("Owner", "")
	old, _ := identity.Generate("A", "")
	replacement, _ := identity.Generate("A", "")
	a.r, _ = identity.Create(owner)
	a.r, _ = a.r.Invite(owner, old.Request())
	a.me = a.r.Members[0]
	q := Request{Mode: "custom", Peer: "auto", Interface: "fixture", Rules: "DOMAIN,secret.example,A\nMATCH,DIRECT"}
	parse := func() proxy.Policy {
		p, _, err := proxyPolicy(q, fastest, func(string) bool { return true })
		if err != nil {
			t.Fatal(err)
		}
		return p
	}
	p := parse()
	a.ruleBindings = a.bindRules(p, fastest, nil)
	if p.Decide(netip.Addr{}, "secret.example") != old.Device.ID() {
		t.Fatal("wrong initial exit")
	}
	if err := a.savePreference(q); err != nil {
		t.Fatal(err)
	}
	a.r, _ = a.r.Remove(owner, "A")
	a.r, _ = a.r.Invite(owner, replacement.Request())
	saved, _, err := readPreference(a.dir)
	if err != nil || saved.Rules != q.Rules || saved.RuleBindings["A"] != old.Device.ID() {
		t.Fatal("binding not preserved", err)
	}
	p = parse()
	a.bindRules(p, fastest, &saved)
	if p.Decide(netip.Addr{}, "secret.example") != "@unavailable" || p.Decide(netip.Addr{}, "other.example") != proxy.Direct {
		t.Fatal("new member inherited old rule, or unrelated direct rule changed")
	}
}

func preferenceFixture(t *testing.T, content string) (*Runtime, string) {
	t.Helper()
	a := &Runtime{ctx: t.Context(), dir: t.TempDir(), node: &network.Node{Tunnel: &tunnel.Tunnel{}}}
	path := filepath.Join(a.dir, proxySettingsFile)
	if content != "" {
		if err := os.WriteFile(path, []byte(content), 0600); err != nil {
			t.Fatal(err)
		}
	}
	return a, path
}

func TestProxyPreferencePreservesFieldsAndRules(t *testing.T) {
	const future = `{"ids":[9007199254740993,18446744073709551615],"optional":null}`
	const old = `{"enabled":true,"mode":"enhanced","Interface":"offline","Peer":"exit","Family":"4","Capture":null,"Rules":"","PauseSystemProxy":true,"New":` + future + `}`
	a, path := preferenceFixture(t, old)
	if err := ValidateProxyPreference(a.dir); err != nil {
		t.Fatal(err)
	}
	if b, err := os.ReadFile(path); err != nil || string(b) != old {
		t.Fatal("preflight modified the file", err)
	}
	assertFuture := func() proxyPreference {
		t.Helper()
		p, fields, err := readPreference(a.dir)
		if err != nil {
			t.Fatal(err)
		}
		var compact bytes.Buffer
		if err := json.Compact(&compact, fields["New"]); err != nil || compact.String() != future {
			t.Fatalf("unknown data changed: %s (%v)", fields["New"], err)
		}
		return p
	}
	a.engine, a.mode, a.exitID = &proxy.Engine{}, "enhanced", fastest
	const ordered = "DOMAIN,example.org,PROXY\r\nDOMAIN-SUFFIX,example.org,DIRECT"
	if _, err := a.Do(t.Context(), Request{Action: "rules", Rules: ordered}); err != nil {
		t.Fatal(err)
	}
	p := assertFuture()
	if !p.Enabled || p.Rules != ordered || p.Family != "4" || !p.PauseSystemProxy || p.Peer != "exit" {
		t.Fatalf("lost preference after editing: %+v", p)
	}
	policy, _, err := proxyPolicy(p.request(), fastest, func(string) bool { return true })
	if err != nil || policy.Decide(netip.Addr{}, "example.org") != fastest || policy.Decide(netip.Addr{}, "other.example.org") != proxy.Direct {
		t.Fatal("saved rules lost priority", err)
	}
	a.engine = nil
	if _, err := a.Do(t.Context(), Request{Action: "stop"}); err != nil {
		t.Fatal(err)
	}
	if p = assertFuture(); p.Enabled || p.Rules != ordered || !a.preferenceOverridden {
		t.Fatal("stop did not persist user's choice", p)
	}
	if err := a.savePreference(Request{Mode: "global", Interface: "new", Family: "6"}); err != nil {
		t.Fatal(err)
	}
	if p = assertFuture(); !p.Enabled || p.Mode != "global" || p.Family != "6" || p.Interface != "new" || p.PauseSystemProxy {
		t.Fatal("explicit change not saved", p)
	}
}

func TestProxyPreferenceRejectsUnsafeEdits(t *testing.T) {
	for name, content := range map[string]string{
		"truncated":         `{"Enabled":true,`,
		"nonobject":         `null`,
		"missing_enabled":   `{"Unknown":1}`,
		"null_enabled":      `{"Enabled":null}`,
		"duplicate":         `{"Enabled":true,"Enabled":false}`,
		"ambiguous":         `{"enabled":true,"Enabled":false}`,
		"missing_interface": `{"Enabled":true,"Mode":"global"}`,
		"future_mode":       `{"Enabled":true,"Mode":"future","Interface":"eth0"}`,
		"invalid_capture":   `{"Enabled":true,"Mode":"global","Interface":"eth0","Capture":["private-value"]}`,
		"invalid_family":    `{"Enabled":true,"Mode":"global","Interface":"eth0","Family":"5"}`,
		"conflict":          `{"Enabled":true,"Mode":"global","Interface":"eth0","Family":"4","Capture":["192.0.2.0/24"]}`,
		"bad_rules":         `{"Enabled":true,"Mode":"enhanced","Interface":"eth0","Rules":"MATCH,DIRECT"}`,
	} {
		t.Run(name, func(t *testing.T) {
			a, path := preferenceFixture(t, content)
			for _, err := range []error{ValidateProxyPreference(a.dir), a.savePreference(Request{Mode: "global", Interface: "offline"}), a.clearPreference()} {
				if err == nil || strings.Contains(err.Error(), "private-value") {
					t.Fatalf("expected a safe diagnostic, got %v", err)
				}
			}
			a.restorePreference()
			if a.preferenceError == "" {
				t.Fatal("missing restore error")
			}
			a.engine, a.mode, a.exitID, a.rules = &proxy.Engine{}, "enhanced", fastest, "unchanged"
			if _, err := a.Do(t.Context(), Request{Action: "rules", Rules: "DOMAIN,example.org,DIRECT"}); err == nil || a.rules != "unchanged" {
				t.Fatal("failed write changed live rules", err)
			}
			if b, err := os.ReadFile(path); err != nil || string(b) != content {
				t.Fatal("corrupt or unsupported preference was overwritten", err)
			}
		})
	}
}

func TestProxyPreferenceStopSupersedesStartup(t *testing.T) {
	a, path := preferenceFixture(t, "")
	if err := ValidateProxyPreference(a.dir); err != nil {
		t.Fatal(err)
	}
	if _, err := a.Do(t.Context(), Request{Action: "stop"}); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(path); !os.IsNotExist(err) {
		t.Fatal("stop created missing file", err)
	}
	// Simulate stale data left on disk. Recovery must not even read it after stop.
	if err := os.WriteFile(path, []byte("broken"), 0600); err != nil {
		t.Fatal(err)
	}
	a.restorePreference()
	if a.preferenceError != "" {
		t.Fatal("recovery retried stale settings", a.preferenceError)
	}
}

func TestProxyPreferenceModeCompatibility(t *testing.T) {
	for mode, rules := range map[string]string{
		"global": "", "auto": "", "enhanced": "DOMAIN,example.org,PROXY",
		"include": "DOMAIN,example.org,PROXY", "exclude": "DOMAIN,example.org,DIRECT",
		"custom": "DOMAIN,example.org,offline-exit\nMATCH,REJECT",
	} {
		t.Run(mode, func(t *testing.T) {
			a, _ := preferenceFixture(t, "")
			q := Request{Mode: mode, Interface: "unavailable-interface", Rules: rules, Capture: []string{"192.0.2.0/24", "2001:db8::/32"}}
			if err := a.savePreference(q); err != nil {
				t.Fatal(err)
			}
			if err := ValidateProxyPreference(a.dir); err != nil {
				t.Fatal(err)
			}
		})
	}
}
