package app

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/signal"
	"path/filepath"
	"time"

	"norain.local/norain/internal/nrp"
	"norain.local/norain/internal/proto"
	"norain.local/norain/internal/scan"
	"norain.local/norain/internal/transfer"
)

func runProxyForward(role string, opts map[string]string, flags map[string]bool) (Result, error) {
	if err := checkModuleEnabled(role, "proxy", opts); err != nil {
		return nil, err
	}
	listen := opts["--listen"]
	if listen == "" {
		listen = "127.0.0.1:1080"
	}
	rProto := opts["--protocol"]
	if rProto == "" {
		rProto = "https"
	}
	endpoint := opts["--endpoint"]
	if endpoint == "" {
		return nil, errors.New("INVALID_ARGUMENT")
	}
	if flags["--dry-run"] {
		return Result{
			"action":          "proxy_forward",
			"listen":          listen,
			"remote_protocol": rProto,
			"remote_endpoint": endpoint,
			"applied":         false,
			"network_io":      false,
		}, nil
	}
	ctx, cancel := signal.NotifyContext(context.Background(), os.Interrupt)
	defer cancel()
	var bound string
	err := proto.ServeForward(ctx, proto.ForwardOptions{
		Listen:         listen,
		RemoteProtocol: rProto,
		RemoteEndpoint: endpoint,
		Username:       opts["--user"],
		Password:       opts["--pass"],
		CAFile:         opts["--ca"],
	}, func(addr string) {
		bound = addr
		fmt.Fprintf(os.Stderr, "Norain proxy forward (SOCKS5+HTTP) listening on %s -> %s://%s\n", addr, rProto, endpoint)
	})
	return Result{"state": "stopped", "listen": bound, "remote_endpoint": endpoint}, err
}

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

func runTransferQueueCmd(role string, words []string, opts map[string]string, flags map[string]bool) (Result, error) {
	if err := checkModuleEnabled(role, "transfer", opts); err != nil {
		return nil, err
	}
	home := opts["--home"]
	if home == "" {
		home = filepath.Join(".lab", role)
	}
	verb := words[1]
	if verb == "status" {
		list, err := transfer.ListTasks(home)
		if err != nil {
			return nil, err
		}
		return Result{"home": home, "tasks": list, "network_io": false}, nil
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
