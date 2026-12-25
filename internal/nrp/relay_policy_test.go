package nrp

import (
	"testing"
	"time"
)

func TestTCPExitRelayModes(t *testing.T) {
	for _, tc := range []struct {
		name    string
		disable bool
	}{{"default", false}, {"disabled", true}} {
		t.Run(tc.name, func(t *testing.T) {
			l := newTCPServiceLab(t, ServiceOptions{DisableRelay: tc.disable, TCPExit: TCPPolicy{MaxSessions: 1}})
			status := func() float64 {
				result := l.call(t, "S1", Object{"action": "status"})
				if result["relay_enabled"] != !tc.disable {
					t.Fatalf("relay_enabled: %v", result)
				}
				return result["relay_bytes"].(float64)
			}
			direct := func(name string) {
				rep := l.call(t, "C1", Object{"action": "signal_send", "name": name, "target": "C2", "path": "direct"})
				if rep["path"] != "direct" || rep["accepted"] != true {
					t.Fatalf("direct: %v", rep)
				}
			}
			direct("before")
			if status() != 0 {
				t.Fatal("direct used relay")
			}
			via, err := Call(l.nodes["C1"], l.addrs["C1"], Object{"action": "signal_send", "name": "via", "target": "C2", "path": "relay"})
			expected := []string{"before", "after"}
			if tc.disable {
				if err == nil || err.Error() != "POLICY_DENIED" {
					t.Fatalf("relay allowed: %v, %v", via, err)
				}
			} else {
				if err != nil || via["path"] != "relay" || via["relay"] != "S1" || via["accepted"] != true {
					t.Fatalf("relay: %v, %v", via, err)
				}
				expected = []string{"before", "via", "after"}
			}
			direct("after")
			rows := l.call(t, "C2", Object{"action": "signal_list"})["signals"].([]any)
			if len(rows) != len(expected) {
				t.Fatalf("delivery mismatch: %v", rows)
			}
			for i, raw := range rows {
				row := raw.(Object)
				if row["name"] != expected[i] || row["from"] != "C1" || row["to"] != "C2" {
					t.Errorf("wrong event %d: %v", i, row)
				}
			}
			grantAction(t, l.nodes, l.addrs, "C1", "S1", "tcp_connect")
			c, up := l.open(t)
			exchangeTCP(t, c, up, "direct-exit")
			up.Close()
			expectTCPClosed(t, c)
			deadline := time.Now().Add(2 * time.Second)
			for !tc.disable && status() == 0 && time.Now().Before(deadline) {
				time.Sleep(10 * time.Millisecond)
			}
			if bytes := status(); (bytes == 0) != tc.disable {
				t.Errorf("unexpected relay bytes: %v", bytes)
			}
		})
	}
}
