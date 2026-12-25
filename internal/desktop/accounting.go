package desktop

import (
	"encoding/json"
	"fmt"
	"path/filepath"
	"strings"

	"norain.local/norain/internal/nrp"
	"norain.local/norain/internal/statefile"
)

// These are the two local observation points supplied by monitor overview.
// Missing directions and totals from another process must never be inferred.
type counts struct {
	State    string
	Sent     *uint64 `json:"bytes_sent"`
	Received *uint64 `json:"bytes_received"`
	In       *uint64 `json:"bytes_in"`
	Out      *uint64 `json:"bytes_out"`
	UDP      *counts
}
type accounting struct{ Client, Exit counts }

var modeIDs = []string{"both", "client", "exit"}
var modeLabels = []string{"两端", "客户端", "出口"}

func pair(k *counts, client bool) string {
	if k == nil || k.State != "available" {
		return "不可用"
	}
	a, b := k.In, k.Out
	if client {
		a, b = k.Sent, k.Received
	}
	if a == nil || b == nil {
		return "不可用"
	}
	return fmt.Sprintf("%d / %d B", *a, *b)
}
func summary(mode string, data any) string {
	var a accounting
	raw, e := json.Marshal(data)
	if e == nil {
		if json.Unmarshal(raw, &a) != nil {
			a = accounting{}
		}
	}
	var rows []string
	if mode != "exit" {
		rows = append(rows, "客户端  已发送 / 写入本地    TCP  "+pair(&a.Client, true)+"    UDP  "+pair(a.Client.UDP, true))
	}
	if mode != "client" {
		rows = append(rows, "出口  已转发至目标 / 写入回程    TCP  "+pair(&a.Exit, false)+"    UDP  "+pair(a.Exit.UDP, false))
	}
	return strings.Join(rows, "\n")
}
func preference(home string) string { return filepath.Join(home, "desktop-traffic.json") }
func readMode(home string) string {
	b, _, err := statefile.ReadSnapshot(preference(home), 128)
	var mode string
	if err == nil && json.Unmarshal(b, &mode) == nil && (mode == "exit" || mode == "client") {
		return mode
	}
	return "both"
}
func changeMode(home, mode string) error {
	if mode != "both" && mode != "client" && mode != "exit" {
		return fmt.Errorf("INVALID_ARGUMENT")
	}
	return nrp.Save(preference(home), mode)
}
