package proxy

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"norain.local/norain/internal/identity"
	"norain.local/norain/internal/network/tunnel"
)

// Freeze the 3.0.0 / 3.0.1 on-disk shape independently of the current Config
// struct, including an empty whole-network grant list on a one-device network.
func TestProviderUpgradeLegacyShape(t *testing.T) {
	const legacy = `{
  "WholeNetwork": true, "Version": 1, "Port": 1080,
  "Interface": "", "Name": "A", "Members": {},
  "Public": {"Host": "", "Bind": "", "Cert": "", "Key": "", "Port": 0, "HTTPS": 0},
  "Tickets": {}
}`
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "provider.key"), []byte(legacy), 0600); err != nil {
		t.Fatal(err)
	}
	if err := ValidateProvider(dir, identity.Roster{Version: 1}); err != nil {
		t.Fatal(err)
	}
}

func TestValidateProviderUpgrade(t *testing.T) {
	owner, err := identity.Generate("owner", "")
	if err != nil {
		t.Fatal(err)
	}
	peer, err := identity.Generate("peer", "")
	if err != nil {
		t.Fatal(err)
	}
	old, err := identity.Create(owner)
	if err != nil {
		t.Fatal(err)
	}
	active, err := old.Invite(owner, peer.Request())
	if err != nil {
		t.Fatal(err)
	}
	newer, err := active.Remove(owner, "peer")
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	path := filepath.Join(dir, "provider.key")
	if err := ValidateProvider(dir, old); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(path); !os.IsNotExist(err) {
		t.Fatal("preflight created a key")
	}
	config := Config{Version: active.Version, Port: 1080, Name: "出口 <A>",
		Members: map[string]Grant{peer.Device.ID(): {"user", "private-credential"}},
		Tickets: map[string]Ticket{},
	}
	if err := identity.Write(path, config); err != nil {
		t.Fatal(err)
	}
	checkFile := func() []byte {
		t.Helper()
		data, err := os.ReadFile(path)
		if err != nil {
			t.Fatal(err)
		}
		return data
	}
	before := checkFile()
	for _, r := range []identity.Roster{active, newer} {
		if err := ValidateProvider(dir, r); err != nil {
			t.Fatal(err)
		}
	}
	if err := ValidateProvider(dir, old); err == nil {
		t.Fatal("accepted roster rollback")
	}
	// The runtime must also reject the rollback before pruning, listening,
	// or requesting firewall changes, even if the installer is skipped.
	if _, err := NewProvider(t.Context(), &tunnel.Tunnel{IP: old.Members[0].IP}, old, dir); err == nil {
		t.Fatal("runtime accepted roster rollback")
	}
	if !bytes.Equal(before, checkFile()) {
		t.Fatal("preflight or failed startup rewrote the grants")
	}
	if err := identity.Write(path, Config{}); err != nil {
		t.Fatal(err)
	}
	if err := ValidateProvider(dir, newer); err != nil {
		t.Fatal("withdrawn provider must be accepted", err)
	}
}

func TestProviderUpgradeRejectsLossyState(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "provider.key")
	key := strings.Repeat("a", 64)
	r := identity.Roster{Version: 2}
	grant := Grant{"user", "private-credential"}
	c := Config{Version: 2, Port: 1080, Name: "A", Members: map[string]Grant{key: grant}}
	b, err := json.Marshal(c)
	if err != nil {
		t.Fatal(err)
	}
	s := string(b)
	for name, raw := range map[string]string{
		"empty":                "{}",
		"null":                 "null",
		"truncated":            s[:len(s)-1],
		"trailing data":        s + "{}",
		"duplicate field":      strings.Replace(s, `"WholeNetwork":false`, `"WholeNetwork":false,"WholeNetwork":true`, 1),
		"unknown restriction":  strings.Replace(s, `"User"`, `"Expiry":true,"User"`, 1),
		"missing flag":         strings.Replace(s, `"WholeNetwork":false,`, "", 1),
		"null flag":            strings.Replace(s, `"WholeNetwork":false`, `"WholeNetwork":null`, 1),
		"disabled with grants": strings.Replace(s, "1080", "0", 1),
		"service conflict":     strings.Replace(s, "1080", "40663", 1),
		"invalid fingerprint":  strings.Replace(s, key, "invalid", 1),
		"empty credential":     strings.Replace(s, "private-credential", "", 1),
	} {
		t.Run(name, func(t *testing.T) {
			if err := os.WriteFile(path, []byte(raw), 0600); err != nil {
				t.Fatal(err)
			}
			err := ValidateProvider(dir, r)
			if err == nil || strings.Contains(err.Error(), "private-credential") {
				t.Fatal("invalid config accepted or error disclosed credentials")
			}
			if got, err := os.ReadFile(path); err != nil || string(got) != raw {
				t.Fatal("damaged config was modified")
			}
		})
	}
}

func TestProviderUpgradeValidatesPublicWithoutConnecting(t *testing.T) {
	dir := t.TempDir()
	r := identity.Roster{Version: 1}
	c := Config{Version: 1, Name: "A", Port: 1080,
		Public:  Public{Host: "test.invalid", Bind: "192.0.2.10", Port: 443, HTTPS: 8443, Cert: "absent.crt", Key: "absent.key"},
		Tickets: map[string]Ticket{"phone": {"phone", "token", Grant{"user", "password"}}},
	}
	check := func(accept bool) {
		t.Helper()
		if err := identity.Write(filepath.Join(dir, "provider.key"), c); err != nil {
			t.Fatal(err)
		}
		if err := ValidateProvider(dir, r); (err == nil) != accept {
			t.Fatalf("accept=%v: %v", accept, err)
		}
	}
	check(true)
	c.Tickets["tablet"] = Ticket{"tablet", "token", Grant{"other", "other"}}
	check(false)
	delete(c.Tickets, "tablet")
	c.Public.Bind = "::ffff:10.66.0.1"
	check(false)
	c.Public.Bind = "192.0.2.10"
	c.Public.HTTPS = c.Public.Port
	check(false)
}
