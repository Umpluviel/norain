//go:build windows

package netplane

import (
	"encoding/json"
	"reflect"
	"testing"
)

func TestWindowsDNSRollbackPreview(t *testing.T) {
	const dns = "10.200.0.1"
	const cidr = "10.200.0.0/24"
	static := func(servers ...string) *DNSSnapshot {
		return &DNSSnapshot{Mode: "static", Servers: servers}
	}
	const invalid = "INVALID_DNS_SNAPSHOT"
	for _, tt := range []struct {
		name, dns string
		snapshot  *DNSSnapshot
		reason    string
		restore   [][]string
	}{
		{"unchanged", "", nil, "", nil},
		{"missing", dns, nil, "MISSING_DNS_SNAPSHOT", nil},
		{"unknownMode", dns, &DNSSnapshot{Mode: "auto"}, invalid, nil},
		{"ambiguous", dns, &DNSSnapshot{Mode: "dhcp", Servers: []string{"192.0.2.1"}}, invalid, nil},
		{"empty", dns, static(), invalid, nil},
		{"partial", dns, static("192.0.2.1", "invalid"), invalid, nil},
		{"ipv6", dns, static("2001:db8::1"), invalid, nil},
		{"duplicate", dns, static("192.0.2.1", "192.0.2.1"), invalid, nil},
		{"unspecified", dns, static("0.0.0.0"), invalid, nil},
		{"multicast", dns, static("224.0.0.1"), invalid, nil},
		{"broadcast", dns, static("255.255.255.255"), invalid, nil},
		{"dhcp", dns, &DNSSnapshot{Mode: "dhcp"}, "", [][]string{
			{"netsh", "interface", "ip", "set", "dns", "name=Norain-lab", "dhcp"},
		}},
		{"static", dns, static("192.0.2.2", "192.0.2.1"), "", [][]string{
			{"netsh", "interface", "ip", "set", "dns", "name=Norain-lab", "static", "192.0.2.2"},
			{"netsh", "interface", "ip", "add", "dns", "name=Norain-lab", "192.0.2.1", "index=2"},
		}},
	} {
		t.Run(tt.name, func(t *testing.T) {
			plan := buildTransactionPlan("lab", "preview", cidr, tt.dns, tt.snapshot, ConflictReport{CIDR: cidr})
			if !plan.DryRun || plan.DNSRollbackUnavailable != tt.reason {
				t.Fatalf("wrong preview: %+v", plan)
			}
			if (tt.reason != "" && plan.DNSSnapshot != nil) || (tt.reason == "" && !reflect.DeepEqual(plan.DNSSnapshot, tt.snapshot)) {
				t.Fatalf("wrong snapshot: %+v", plan.DNSSnapshot)
			}
			if len(plan.Rollback) == 0 || plan.Rollback[0].Kind != "firewall" {
				t.Fatalf("lost non-DNS rollback: %+v", plan.Rollback)
			}
			var commands [][]string
			for _, step := range plan.Rollback {
				if step.Kind == "dns" {
					commands = append(commands, step.Command)
				}
			}
			if !reflect.DeepEqual(commands, tt.restore) {
				t.Fatalf("restore commands %v, want %v", commands, tt.restore)
			}
			data, err := json.Marshal(plan)
			if err != nil {
				t.Fatal(err)
			}
			var fields map[string]any
			if err := json.Unmarshal(data, &fields); err != nil {
				t.Fatal(err)
			}
			reason, ok := fields["dns_rollback_unavailable"]
			if ok != (tt.reason != "") || (ok && reason != tt.reason) {
				t.Fatalf("incorrect preview JSON: %s", data)
			}
		})
	}
}
