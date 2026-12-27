package app

import (
	"context"
	"encoding/json"
	"errors"
	"net"
	"os"
	"path/filepath"
	"time"

	"norain.local/norain/internal/nrp"
	"norain.local/norain/internal/scan"
	"norain.local/norain/internal/transfer"
)

func runPeerCmd(role string, words []string, opts map[string]string, flags map[string]bool) (Result, error) {
	home := opts["--home"]
	if home == "" {
		home = filepath.Join(".lab", role)
	}
	n, err := nrp.Load(home)
	if err != nil {
		return nil, err
	}
	switch words[1] {
	case "list":
		list, err := n.ReadStaticPeers()
		if err != nil {
			return nil, err
		}
		return Result{"device": n.Device, "peers": list, "network_io": false}, nil
	case "add":
		if len(words) != 3 {
			return nil, errors.New("INVALID_ARGUMENT")
		}
		if _, err := nrp.ParseAddress(words[2]); err != nil {
			return nil, err
		}
		if flags["--dry-run"] {
			return Result{"action": "peer_add", "peer": words[2], "applied": false, "network_io": false}, nil
		}
		list, err := n.AddStaticPeer(words[2])
		if err != nil {
			return nil, err
		}
		return Result{"action": "peer_add", "peers": list, "applied": true, "network_io": false}, nil
	case "remove":
		if len(words) != 3 {
			return nil, errors.New("INVALID_ARGUMENT")
		}
		if flags["--dry-run"] {
			return Result{"action": "peer_remove", "device": words[2], "applied": false, "network_io": false}, nil
		}
		list, err := n.RemoveStaticPeer(words[2])
		if err != nil {
			return nil, err
		}
		return Result{"action": "peer_remove", "peers": list, "applied": true, "network_io": false}, nil
	default:
		return nil, errors.New("INVALID_ARGUMENT")
	}
}

// Status polling must not resolve hostnames or follow remote runtime addresses.
func loopbackStatusNode(role, home string) (*nrp.Node, nrp.Address, error) {
	n, err := nrp.Load(home)
	if err != nil {
		return nil, nrp.Address{}, err
	}
	if !nodeMatchesRole(n, role) {
		return nil, nrp.Address{}, errors.New("IDENTITY_MISMATCH")
	}
	addr, err := nrp.Local(n)
	if err != nil {
		return nil, nrp.Address{}, err
	}
	if addr.Host == "" || addr.Host == "localhost" || net.ParseIP(addr.Host).IsUnspecified() {
		addr.Host = nrp.Host
	}
	if !net.ParseIP(addr.Host).IsLoopback() {
		return nil, nrp.Address{}, errors.New("POLICY_DENIED")
	}
	return n, addr, nil
}

func runTransferQueueCmd(role string, words []string, opts map[string]string, flags map[string]bool) (Result, error) {
	if err := checkModuleEnabled(role, "transfer", opts); err != nil {
		return nil, err
	}
	home := opts["--home"]
	if home == "" {
		home = filepath.Join(".lab", role)
	}
	verb := words[1]
	if verb == "inbox" {
		if flags["--dry-run"] {
			return Result{"network_io": false, "applied": false}, nil
		}
		receipts, e := transfer.ListReceipts(home)
		if e != nil {
			return nil, e
		}
		out := Result{"receipts": receipts, "network_io": flags["--live"]}
		if flags["--live"] {
			n, addr, e := loopbackStatusNode(role, home)
			if e != nil {
				return nil, e
			}
			r, e := nrp.Call(n, addr, nrp.Object{"action": "transfer_incoming"})
			if e != nil {
				return nil, e
			}
			out["incoming"] = r["incoming"]
		}
		return out, nil
	}
	if verb == "status" {
		if flags["--live"] {
			if flags["--dry-run"] {
				return Result{"action": "transfer_status", "source": "live", "applied": false, "network_io": false}, nil
			}
			n, addr, err := loopbackStatusNode(role, home)
			if err != nil {
				return nil, err
			}
			rep, err := nrp.Call(n, addr, nrp.Object{"action": "transfer_status"})
			if err != nil {
				return nil, err
			}
			if _, ok := rep["tasks"].([]any); !ok {
				return nil, errors.New("INCOMPATIBLE")
			}
			return Result{"home": home, "tasks": rep["tasks"], "source": "live", "network_io": true}, nil
		}
		list, err := transfer.ListTasks(home)
		if err != nil {
			return nil, err
		}
		return Result{"home": home, "tasks": list, "source": "persisted", "network_io": false}, nil
	}
	if len(words) != 3 {
		return nil, errors.New("INVALID_ARGUMENT")
	}
	if verb == "query" {
		if flags["--dry-run"] {
			return Result{"action": "transfer_query", "task_id": words[2], "applied": false, "network_io": false}, nil
		}
		rep, err := callLocalNode(role, opts, nrp.Object{"action": "transfer_query", "task_id": words[2]})
		if err != nil {
			return nil, err
		}
		rep["network_io"] = true
		return rep, nil
	}
	statusMap := map[string]string{"pause": "paused", "resume": "running", "cancel": "cancelled"}
	want, ok := statusMap[verb]
	if !ok {
		return nil, errors.New("UNSUPPORTED")
	}
	if flags["--dry-run"] {
		return Result{"action": "transfer_" + verb, "task_id": words[2], "status": want, "applied": false, "network_io": false}, nil
	}
	rep, err := callLocalNode(role, opts, nrp.Object{"action": "transfer_" + verb, "task_id": words[2]})
	if err != nil {
		return nil, err
	}
	rep["applied"] = true
	rep["network_io"] = true
	return rep, nil
}

func runMonitorMetrics(role string, opts map[string]string) (Result, error) {
	if err := checkModuleEnabled(role, "monitor", opts); err != nil {
		return nil, err
	}
	return Result{"format": "prometheus", "metrics": globalAnalyzer.PrometheusMetrics(), "network_io": false}, nil
}

func runScanDiscover(role string, opts map[string]string, flags map[string]bool) (Result, error) {
	if err := checkModuleEnabled(role, "scan", opts); err != nil {
		return nil, err
	}
	if flags["--dry-run"] {
		return Result{"action": "scan_discover", "group": scan.DiscoverGroup, "applied": false, "network_io": false}, nil
	}
	if !flags["--yes"] {
		return nil, errors.New("CONFIRM_REQUIRED")
	}
	nodes, err := scan.DiscoverLAN(context.Background(), 1500*time.Millisecond)
	if err != nil {
		return nil, err
	}
	return Result{"action": "scan_discover", "group": scan.DiscoverGroup, "discovered": nodes, "network_io": true}, nil
}

func exportRedactedDebug(outPath string, rep Result) error {
	redacted := Result{
		"schema_version": 1,
		"operation_id":   rep["operation_id"],
		"source_alias":   "node-src",
		"target_alias":   "node-dst",
		"ok":             rep["ok"],
		"stages":         rep["stages"],
		"redacted":       true,
		"exported_at":    time.Now().UTC(),
	}
	b, err := json.MarshalIndent(redacted, "", "  ")
	if err != nil {
		return err
	}
	return os.WriteFile(outPath, b, 0600)
}
