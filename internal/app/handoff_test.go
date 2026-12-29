package app

import (
	"errors"
	"net/netip"
	"os"
	"reflect"
	"slices"
	"strings"
	"testing"

	"norain.local/norain/internal/identity"
)

func legacyFixture(t *testing.T) (Snapshot, identity.Roster, identity.Keys) {
	t.Helper()
	owner, err := identity.Generate("owner", "")
	if err != nil {
		t.Fatal(err)
	}
	r, err := identity.Create(owner)
	if err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"exit", "other"} {
		key, err := identity.Generate(name, "")
		if err != nil {
			t.Fatal(err)
		}
		r, err = r.Invite(owner, key.Request())
		if err != nil {
			t.Fatal(err)
		}
	}
	s := Snapshot{Owner: "owner", Device: "owner", IP: r.Members[0].IP.String(), Version: r.Version,
		System: true, Mode: "global", Family: "both", Rules: "MATCH," + r.Members[1].ID(),
		SelectedExit: "exit", TunName: "tun-test", PhysicalInterface: "use-underlay", ExitInterface: "provider-only", SystemProxyPaused: true}
	return s, r, owner
}

func TestLegacyProxyRequestFamilies(t *testing.T) {
	s, r, _ := legacyFixture(t)
	for _, family := range []string{"", "custom", "4", "6", "both"} {
		s.Family = family
		f := family
		if f == "" || f == "custom" {
			f = "both"
		}
		_, prefixes, _ := chooseCapture(f, nil)
		slices.Reverse(prefixes)
		q, err := LegacyProxyRequest(s, r, prefixes)
		if err != nil {
			t.Fatal(family, err)
		}
		if q.Action != "use" || q.Mode != "global" || q.Rules != "" || q.Peer != r.Members[1].ID() || q.Interface != s.PhysicalInterface || !q.PauseSystemProxy {
			t.Fatalf("lost policy or confused provider with consumer: %+v", q)
		}
		got, err := proxyCapture(q)
		if err != nil {
			t.Fatal(err)
		}
		if family == "" || family == "custom" {
			if q.Family != "" || !slices.Equal(got, prefixes) {
				t.Fatal("silently introduced DNS takeover", family)
			}
		} else if q.Family != family || len(got) != 0 {
			t.Fatal("lost family", family)
		}
		if err := ValidateHandoff(q, r); err != nil {
			t.Fatal(err)
		}
	}
}

func TestLegacyProxyRequestModes(t *testing.T) {
	s, r, _ := legacyFixture(t)
	_, prefixes, _ := chooseCapture("both", nil)
	for _, auto := range []bool{false, true} {
		s.AutomaticExit = auto
		selected := r.Members[1].ID()
		if auto {
			selected = fastest
		}
		for mode, rules := range map[string]string{
			"global":   "MATCH," + selected,
			"enhanced": "DOMAIN,example.org,PROXY\nDOMAIN-SUFFIX,example.org,DIRECT",
			"auto":     "DOMAIN,example.org,PROXY",
			"include":  "DOMAIN,example.org,PROXY\nMATCH,DIRECT",
			"exclude":  "DOMAIN,example.org,DIRECT\nMATCH," + selected,
			"custom":   "IP-CIDR,192.0.2.0/24,REJECT\nMATCH,PROXY",
		} {
			s.Mode, s.Rules = mode, rules
			q, err := LegacyProxyRequest(s, r, prefixes)
			if err != nil {
				t.Fatal(mode, auto, err)
			}
			if (q.Peer == "auto") != auto {
				t.Fatal("changed exit mode", mode)
			}
			_, expanded, err := proxyPolicy(q, selected, func(string) bool { return true })
			if err != nil || expanded != rules {
				t.Fatalf("mode=%s got %q expected %q: %v", mode, expanded, rules, err)
			}
		}
	}
}

func TestLegacyProxyRequestPinsNamedRules(t *testing.T) {
	s, r, owner := legacyFixture(t)
	s.Mode = "custom"
	s.Rules = "# other must keep its ID\nDOMAIN,example.org, other \nDOMAIN-SUFFIX,example.net," + r.Members[2].IP.String() + "\nMATCH,REJECT"
	_, prefixes, _ := chooseCapture("both", nil)
	q, err := LegacyProxyRequest(s, r, prefixes)
	if err != nil {
		t.Fatal(err)
	}
	id := r.Members[2].ID()
	if q.Rules != "# other must keep its ID\nDOMAIN,example.org, "+id+" \nDOMAIN-SUFFIX,example.net,"+id+"\nMATCH,REJECT" {
		t.Fatal("rule text or binding changed", q.Rules)
	}
	r, err = r.Remove(owner, "other")
	if err != nil {
		t.Fatal(err)
	}
	replacement, _ := identity.Generate("other", "")
	r, err = r.Invite(owner, replacement.Request())
	if err != nil {
		t.Fatal(err)
	}
	if ValidateHandoff(q, r) == nil {
		t.Fatal("rule authorized a different member")
	}
	if _, err := LegacyProxyRequest(s, r, prefixes); err == nil {
		t.Fatal("accepted newer roster")
	}
}

func TestLegacyProxyRequestRoundTrip(t *testing.T) {
	s, r, _ := legacyFixture(t)
	s.Family = ""
	_, prefixes, _ := chooseCapture("both", nil)
	for mode, raw := range map[string]string{
		"enhanced": "\n # online edit\r\nDOMAIN,example.org,PROXY\r\n  ",
		"custom":   "DOMAIN,example.org,other\nMATCH,REJECT",
		"include":  "DOMAIN,example.org,other\nMATCH,DIRECT",
	} {
		s.Mode, s.Rules = mode, raw
		q, err := LegacyProxyRequest(s, r, prefixes)
		if err != nil {
			t.Fatal(err)
		}
		_, text, err := proxyPolicy(q, q.Peer, func(string) bool { return true })
		if err != nil {
			t.Fatal(err)
		}
		current := s
		current.Family, current.Rules = "custom", text
		got, err := LegacyProxyRequest(current, r, prefixes)
		if err != nil || !reflect.DeepEqual(got, q) {
			t.Fatal("different policy after upgrade", mode, err)
		}
	}
}

func TestHandoffRejectsAmbiguousState(t *testing.T) {
	s, r, _ := legacyFixture(t)
	_, prefixes, _ := chooseCapture("both", nil)
	for _, change := range []func(*Snapshot){
		func(s *Snapshot) { s.System = false },
		func(s *Snapshot) { s.Device = "unknown" },
		func(s *Snapshot) { s.Family = "auto" },
		func(s *Snapshot) { s.Family = "6" },
		func(s *Snapshot) { s.Mode = "future" },
		func(s *Snapshot) { s.AutomaticExit = true },
		func(s *Snapshot) { s.SelectedExit = "owner" },
		func(s *Snapshot) { s.PhysicalInterface = s.TunName },
		func(s *Snapshot) { s.Mode = "include"; s.Rules = "DOMAIN,example.org,PROXY\nMATCH,REJECT" },
		func(s *Snapshot) { s.Mode = "exclude"; s.Rules = "MATCH,DIRECT\n" + s.Rules },
		func(s *Snapshot) { s.Mode = "custom"; s.Rules = "MATCH,owner" },
	} {
		bad := s
		change(&bad)
		if _, err := LegacyProxyRequest(bad, r, prefixes); err == nil {
			t.Fatal("unsafe legacy state was accepted", bad.Mode)
		}
	}
	q, err := LegacyProxyRequest(s, r, prefixes)
	if err != nil {
		t.Fatal(err)
	}
	for _, change := range []func(*Request){
		func(q *Request) { q.Action = "stop" },
		func(q *Request) { q.Peer = "exit" },
		func(q *Request) { q.Peer = "" },
		func(q *Request) { q.Mode = "custom"; q.Rules = "MATCH,other" },
		func(q *Request) { q.Family = "auto" },
		func(q *Request) { q.Family = "" },
		func(q *Request) { q.Capture = []string{"192.0.2.0/24"} },
		func(q *Request) { q.Family = ""; q.Capture = []string{"0.0.0.0/0"} },
		func(q *Request) { q.Family = ""; q.Capture = []string{"192.0.2.0/24", "192.0.2.0/24"} },
		func(q *Request) { q.Family = ""; q.Capture = []string{"192.0.2.1/24"} },
		func(q *Request) { q.Rules = "MATCH,DIRECT" },
		func(q *Request) { q.Allow = []string{"*"} },
	} {
		bad := q
		change(&bad)
		if ValidateHandoff(bad, r) == nil {
			t.Fatal("unsafe handoff was accepted", bad)
		}
	}
	s.Family = "custom"
	for _, bad := range [][]netip.Prefix{nil, {{}}, {identity.Subnet}} {
		if _, err := LegacyProxyRequest(s, r, bad); err == nil {
			t.Fatal("unsafe capture was accepted", bad)
		}
	}
	r.Signature[0] ^= 1
	if ValidateHandoff(q, r) == nil {
		t.Fatal("accepted corrupt roster signature")
	}
}

func TestCheckHandoffPreference(t *testing.T) {
	s, r, _ := legacyFixture(t)
	s.Mode, s.Rules, s.Family = "custom", "MATCH,other", "custom"
	q, err := LegacyProxyRequest(s, r, []netip.Prefix{netip.MustParsePrefix("192.0.2.0/24")})
	if err != nil {
		t.Fatal(err)
	}
	a, path := preferenceFixture(t, "")
	if err := CheckHandoffPreference(a.dir, q, r); err != nil {
		t.Fatal(err)
	}
	id := r.Members[2].ID()
	a.ruleBindings = map[string]string{id: id}
	if err := a.createHandoffPreference(q); err != nil {
		t.Fatal(err)
	}
	if err := CheckHandoffPreference(a.dir, q, r); err != nil {
		t.Fatal("rejected exact migration", err)
	}
	b, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	original := string(b)
	for _, changed := range []string{
		strings.Replace(original, "true", "false", 1),
		strings.Replace(original, "192.0.2.0/24", "192.0.3.0/24", 1),
		strings.Replace(original, id, r.Members[1].ID(), 1),
		strings.Replace(original, "{", "{\"Extra\":true,", 1),
	} {
		if err := os.WriteFile(path, []byte(changed), 0600); err != nil {
			t.Fatal(err)
		}
		if CheckHandoffPreference(a.dir, q, r) == nil {
			t.Fatal("accepted changed preference")
		}
		got, err := os.ReadFile(path)
		if err != nil || string(got) != changed {
			t.Fatal("modified user file")
		}
	}
}

func TestRestoreUpgradePreservesUserIntent(t *testing.T) {
	s, r, _ := legacyFixture(t)
	_, prefixes, _ := chooseCapture("both", nil)
	q, err := LegacyProxyRequest(s, r, prefixes)
	if err != nil {
		t.Fatal(err)
	}
	q.Action = "restore-upgrade"
	for _, content := range []string{"", "broken", "{\"Enabled\":false}"} {
		a, path := preferenceFixture(t, content)
		a.r, a.me = r, r.Members[0]
		if content == "" {
			if _, err := a.Do(t.Context(), Request{Action: "stop"}); err != nil {
				t.Fatal(err)
			}
		}
		if _, err := a.Do(t.Context(), q); !errors.Is(err, errHandoffSuperseded) {
			t.Fatal("overrode a user's choice", err)
		}
		b, err := os.ReadFile(path)
		if content == "" && !os.IsNotExist(err) || string(b) != content {
			t.Fatal("changed settings")
		}
	}
	a, path := preferenceFixture(t, "")
	a.me, a.r = r.Members[0], r
	bad := q
	bad.Peer = a.me.ID()
	if _, err := a.Do(t.Context(), bad); !errors.Is(err, errHandoff) {
		t.Fatal("accepted self as exit", err)
	}
	if _, err = os.Stat(path); !os.IsNotExist(err) {
		t.Fatal("saved failed policy")
	}
	q.Action = "use"
	if err := a.createHandoffPreference(q); err != nil {
		t.Fatal(err)
	}
	q.Interface = "changed"
	if err := a.createHandoffPreference(q); !errors.Is(err, errHandoffSuperseded) {
		t.Fatal("replaced existing settings", err)
	}
	p, _, err := readPreference(a.dir)
	if err != nil || !p.Enabled || p.Peer != r.Members[1].ID() || p.Interface != s.PhysicalInterface || p.Family != "both" || !p.PauseSystemProxy {
		t.Fatal("failed to preserve settings", err)
	}
	files, err := os.ReadDir(a.dir)
	if err != nil || len(files) != 1 || strings.Contains(files[0].Name(), "handoff") {
		t.Fatal("staging files left behind")
	}
}
