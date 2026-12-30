package proxy

import (
	"encoding/json"
	"slices"
	"testing"
)

func TestSubscriptionCompleteClashConfig(t *testing.T) {
	type node struct {
		Name, Type, Server, Username, Password, SNI string
		Port                                        uint16
		UDP, TLS                                    bool
		Skip                                        *bool `json:"skip-cert-verify"`
	}
	type group struct {
		Name, Type string
		Proxies    []string
	}
	for _, tc := range []struct {
		name, host string
		public     bool
	}{
		{"DIRECT", "10.66.0.1", false},
		{"Norain", "192.0.2.1", true},
		{"出口 \"A\" #1", "exit.example.org", true},
	} {
		t.Run(tc.host, func(t *testing.T) {
			grant := Grant{"demo", "illustration-password"}
			// Keep accepting the downloaded document as JSON as well as YAML.
			var doc struct {
				Port    int   `json:"mixed-port"`
				LAN     *bool `json:"allow-lan"`
				Mode    string
				Proxies []node
				Groups  []group `json:"proxy-groups"`
				Rules   []string
			}
			if err := json.Unmarshal(Subscription(tc.name, tc.host, 9443, grant, tc.public), &doc); err != nil {
				t.Fatal(err)
			}
			if doc.Port != 7890 || doc.LAN == nil || *doc.LAN || doc.Mode != "rule" || len(doc.Groups) != 1 || len(doc.Proxies) != 1 {
				t.Fatal("need a loopback mixed port, rule mode, one selector and one exit")
			}
			n, g := doc.Proxies[0], doc.Groups[0]
			if n.Type != "socks5" || n.Server != tc.host || n.Port != 9443 || n.Username != grant.User || n.Password != grant.Password || n.UDP == tc.public || n.TLS != tc.public {
				t.Fatal("exit changed in exported document")
			}
			if tc.public && (n.SNI != tc.host || n.Skip == nil || *n.Skip) {
				t.Fatal("public exit must verify the TLS identity")
			}
			if g.Type != "select" || g.Name == "" || g.Name == n.Name || n.Name == "DIRECT" || !slices.Equal(g.Proxies, []string{n.Name, "DIRECT"}) {
				t.Fatal("group must select the exit by default without name collisions")
			}
			for _, direct := range []string{
				"DOMAIN-SUFFIX,local,DIRECT", "IP-CIDR,10.0.0.0/8,DIRECT,no-resolve", "IP-CIDR6,fc00::/7,DIRECT,no-resolve",
				"DOMAIN-SUFFIX,cn,DIRECT", "IP-CIDR,1.1.8.0/24,DIRECT,no-resolve",
			} {
				if !slices.Contains(doc.Rules, direct) {
					t.Fatalf("missing %s", direct)
				}
			}
			if doc.Rules[len(doc.Rules)-1] != "MATCH,"+g.Name {
				t.Fatal("default route must select the proxy group")
			}
		})
	}
}
