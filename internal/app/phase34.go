package app

import (
	"context"
	"errors"
	"net"
	"os"
	"os/signal"
	"path/filepath"
	"slices"
	"strconv"
	"strings"

	"norain.local/norain/internal/config"
	"norain.local/norain/internal/control"
	"norain.local/norain/internal/nrp"
	"norain.local/norain/internal/remote"
	"norain.local/norain/internal/routing"
	"norain.local/norain/internal/speedtest"
	"norain.local/norain/internal/token"
	"norain.local/norain/internal/transfer"
)

func runTrustOrSecurity(role, cmd string, words []string, opts map[string]string, flags map[string]bool) (Result, error) {
	home := opts["--home"]
	if home == "" {
		home = filepath.Join(".lab", role)
	}
	n, err := nrp.Load(home)
	if err != nil {
		return nil, err
	}
	if !nodeMatchesRole(n, role) {
		return nil, errors.New("IDENTITY_MISMATCH")
	}
	if cmd == "security status" {
		return n.SecurityStatus(), nil
	}
	if cmd == "trust list" {
		ts, err := n.ReadTrust()
		if err != nil {
			return nil, err
		}
		return Result{
			"device":      n.Device,
			"network":     n.Network,
			"fingerprint": n.Fingerprint,
			"revoked":     ts.Revoked,
			"key_storage": nrp.KeyStorage(),
		}, nil
	}
	if len(words) == 3 && words[0] == "trust" && words[1] == "revoke" {
		fp := words[2]
		if flags["--dry-run"] {
			return Result{"device": n.Device, "revoke": fp, "applied": false}, nil
		}
		ts, err := n.RevokeFingerprint(fp)
		if err != nil {
			return nil, err
		}
		return Result{"device": n.Device, "revoked": ts.Revoked, "applied": true}, nil
	}
	return nil, errors.New("UNSUPPORTED")
}

func runRouteExplain(role, target string, opts map[string]string) (Result, error) {
	v, err := config.Load(opts["--config"])
	if err != nil {
		return nil, err
	}
	if strings.Contains(target, ":") {
		if _, e := routing.Normalize(target); e != nil {
			return nil, e
		}
		out, e := ExplainRouting(v, target, opts["--application"])
		if errors.Is(e, routing.ErrBlocked) {
			e = nil
		}
		return out, e
	}
	if opts["--application"] != "" {
		return nil, errors.New("INVALID_ARGUMENT")
	}
	blocked, _ := v["policy.blocked_devices"].([]string)
	defAction, _ := v["policy.default"].(string)
	rules := make([]control.Rule, 0, len(blocked))
	for _, dev := range blocked {
		rules = append(rules, control.Rule{
			ID:       "block-" + dev,
			Priority: 1,
			Device:   dev,
			Action:   "block",
		})
	}
	eng := control.NewPolicyEngine(defAction, rules)
	flow := control.Flow{Device: target, Domain: target}
	isBlockedDevice := false
	for _, dev := range blocked {
		if strings.EqualFold(dev, target) {
			isBlockedDevice = true
			break
		}
	}
	if slices.Contains(nrp.Roles, target) || !strings.Contains(target, ".") || isBlockedDevice {
		flow.Domain = ""
	}
	dec := eng.Explain(flow)
	return Result{
		"source":       role,
		"target":       target,
		"action":       dec.Action,
		"exit":         dec.Exit,
		"matched_rule": dec.MatchedRule,
		"reason":       dec.Reason,
		"isolated":     dec.Isolated,
		"candidates":   dec.Candidates,
		"network_io":   false,
	}, nil
}

func runBlockStatus(role string, opts map[string]string, dry bool) (Result, error) {
	home := opts["--home"]
	if home == "" {
		home = filepath.Join(".lab", role)
	}
	n, err := nrp.Load(home)
	if err != nil {
		return nil, err
	}
	info, err := n.Configure("show", nil, "", true)
	if err != nil {
		return nil, err
	}
	var blocked []string
	if st, ok := info["settings"].(nrp.Settings); ok {
		blocked = st.Blocked
	}
	result := Result{
		"device":          n.Device,
		"blocked_devices": blocked,
		"isolation":       nil,
		"network_io":      false,
	}
	// The isolation switch lives in the running service, not settings.json.
	// An offline snapshot or a preview cannot establish its value.
	if dry {
		return result, nil
	}
	local, err := nrp.Local(n)
	if err != nil {
		return result, nil
	}
	if local.Host == "" || local.Host == "localhost" || net.ParseIP(local.Host).IsUnspecified() {
		local.Host = nrp.Host
	}
	if !net.ParseIP(local.Host).IsLoopback() {
		return result, nil
	}
	status, err := nrp.Call(n, local, nrp.Object{"action": "status"})
	if err != nil {
		return nil, err
	}
	result["network_io"] = true
	result["isolation"] = status["isolated"]
	return result, nil
}

func runRemoteCheck(target string) (Result, error) {
	if !nrp.ValidDeviceID(target) {
		return nil, errors.New("INVALID_ARGUMENT")
	}
	// Local client availability says nothing about a tunnel to this target.
	rep := remote.Check(target, false)
	return Result{
		"target":            rep.Target,
		"check_scope":       "local_capabilities",
		"platform":          rep.Platform,
		"desktop_available": rep.DesktopAvailable,
		"rdp_client":        rep.RDPClient,
		"ssh_client":        rep.SSHClient,
		"tunnel_verified":   rep.TunnelVerified,
		"public_fallback":   rep.PublicFallback,
		"auto_open_ports":   rep.AutoOpenPorts,
		"diagnostic_note":   rep.DiagnosticNote,
		"network_io":        false,
	}, nil
}

func runSpeedtest(role, target string, opts map[string]string, flags map[string]bool) (Result, error) {
	if !nrp.ValidDeviceID(target) {
		return nil, errors.New("INVALID_ARGUMENT")
	}
	var limit float64
	if opts["--limit-mbps"] != "" {
		v, err := strconv.ParseFloat(opts["--limit-mbps"], 64)
		if err != nil || v <= 0 {
			return nil, errors.New("INVALID_ARGUMENT")
		}
		limit = v
	}
	sOpt := speedtest.RunOptions{
		OperationID: opts["--op"],
		Source:      role,
		Target:      target,
		Profile:     opts["--profile"],
		Direction:   opts["--direction"],
		Path:        opts["--path"],
		LimitMbps:   limit,
		DryRun:      flags["--dry-run"],
	}
	if !flags["--dry-run"] && sOpt.Profile == "" {
		sOpt.Profile = "quick"
	}
	rep, err := speedtest.Run(context.Background(), sOpt)
	if err != nil {
		return nil, err
	}
	return Result{
		"schema_version": rep.SchemaVersion,
		"operation_id":   rep.OperationID,
		"status":         rep.Status,
		"source":         rep.Source,
		"target":         rep.Target,
		"environment":    rep.Environment,
		"profile":        rep.Profile,
		"budget":         rep.Budget,
		"segments":       rep.Segments,
		"warnings":       rep.Warnings,
		"error":          rep.Error,
	}, nil
}

func runTransferSend(role, source, targetRel string, opts map[string]string, flags map[string]bool) (Result, error) {
	destRoot := opts["--dest-root"]
	if destRoot == "" || source == "" || targetRel == "" {
		return nil, errors.New("INVALID_ARGUMENT")
	}
	if flags["--dry-run"] {
		if _, err := transfer.SafePath(destRoot, targetRel); err != nil {
			return nil, err
		}
		hash, size, err := transfer.FileDigest(source)
		if err != nil {
			return nil, err
		}
		return Result{
			"applied":     false,
			"source":      source,
			"target":      targetRel,
			"total_bytes": size,
			"sha256":      hash,
			"network_io":  false,
		}, nil
	}
	mgr := transfer.NewManager()
	st, err := mgr.TransferFile(context.Background(), transfer.TransferOptions{
		TaskID:      opts["--op"],
		SourcePath:  source,
		DestRoot:    destRoot,
		DestRelPath: targetRel,
		PathMode:    opts["--path"],
	})
	if err != nil {
		return nil, err
	}
	return Result{
		"task_id":        st.ID,
		"status":         st.Status,
		"path":           st.Path,
		"total_bytes":    st.TotalBytes,
		"verified_bytes": st.VerifiedBytes,
		"sha256":         st.ExpectedHash,
	}, nil
}

func runTokenCmd(cmd string, opts map[string]string, flags map[string]bool) (Result, error) {
	if cmd == "token status" {
		// Keep the original fields for callers reading the default configuration.
		// This command does not query an independently running gateway.
		return Result{
			"enabled":         false,
			"listening":       false,
			"status_scope":    "default_configuration",
			"runtime_status":  "unknown",
			"runtime_checked": false,
			"network_io":      false,
		}, nil
	}
	if cmd == "token serve" {
		if !flags["--enable"] {
			return nil, errors.New("DISABLED")
		}
		quota := int64(10000)
		if opts["--quota"] != "" {
			q, err := strconv.ParseInt(opts["--quota"], 10, 64)
			if err != nil || q <= 0 {
				return nil, errors.New("INVALID_ARGUMENT")
			}
			quota = q
		}
		listen := opts["--listen"]
		if listen == "" {
			listen = "127.0.0.1:0"
		}
		if flags["--dry-run"] {
			return Result{"enabled": true, "applied": false, "listen": listen, "quota_tokens": quota, "network_io": false}, nil
		}
		gw, err := token.NewGateway(token.Config{
			Enabled:     true,
			Listen:      listen,
			QuotaTokens: quota,
		}, nil)
		if err != nil {
			return nil, err
		}
		ctx, cancel := signal.NotifyContext(context.Background(), os.Interrupt)
		defer cancel()
		err = gw.Serve(ctx, nil)
		return Result{"state": "stopped", "metrics": gw.Metrics()}, err
	}
	return nil, errors.New("UNSUPPORTED")
}

// Suppress unused strings import if not needed.
var _ = strings.TrimSpace
