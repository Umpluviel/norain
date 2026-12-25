package app

import (
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"net"
	"os"
	"os/signal"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"time"

	"norain.local/norain/internal/monitor"
	"norain.local/norain/internal/nrp"
	"norain.local/norain/internal/proto"
)

func splitCSV(s string) []string {
	if strings.TrimSpace(s) == "" {
		return nil
	}
	var out []string
	for _, part := range strings.Split(s, ",") {
		part = strings.TrimSpace(part)
		if part != "" {
			out = append(out, part)
		}
	}
	return out
}

func runProxyServe(role string, opts map[string]string, flags map[string]bool) (Result, error) {
	protocol := strings.ToLower(strings.TrimSpace(opts["--protocol"]))
	listen := opts["--listen"]
	if listen == "" {
		listen = "127.0.0.1:0"
	}
	allow := splitCSV(opts["--allow"])
	if protocol == "" || len(allow) == 0 {
		return nil, errors.New("INVALID_ARGUMENT")
	}
	sOpt := proto.Options{
		Protocol:  protocol,
		Listen:    listen,
		Allow:     allow,
		Username:  opts["--user"],
		Password:  opts["--pass"],
		EnableUDP: flags["--udp"],
		OnFlow: func(protocol, src, dst, tlsMode, action string, tx, rx uint64, dur time.Duration) {
			if checkModuleEnabled(role, "traffic_analyze", opts) == nil {
				globalAnalyzer.SetEnabled(true)
				globalAnalyzer.Record(monitor.FlowRecord{
					ID:         nrp.ID(),
					Protocol:   protocol,
					Source:     src,
					Target:     dst,
					TLS:        tlsMode,
					Action:     action,
					BytesTX:    tx,
					BytesRX:    rx,
					DurationMS: dur.Milliseconds(),
					StartedAt:  time.Now().UTC().Add(-dur),
					EndedAt:    time.Now().UTC(),
				})
			}
		},
	}
	home := opts["--home"]
	if flags["--dry-run"] {
		if protocol == proto.ProtocolHTTPS && opts["--cert"] == "" && opts["--key"] == "" && home == "" {
			return nil, errors.New("INVALID_TLS_CONFIG")
		}
		if (opts["--cert"] == "") != (opts["--key"] == "") {
			return nil, errors.New("INVALID_TLS_CONFIG")
		}
		if protocol == proto.ProtocolHTTPS {
			// Validate supplied credentials read-only. Auto-generation belongs to serve.
			if opts["--cert"] != "" {
				cfg, err := proto.LoadServerTLS(opts["--cert"], opts["--key"])
				if err != nil {
					return nil, err
				}
				sOpt.TLSConfig = cfg
			} else {
				sOpt.TLSConfig = &tls.Config{MinVersion: tls.VersionTLS13, MaxVersion: tls.VersionTLS13}
			}
		}
		srv, err := proto.NewServer(sOpt)
		if err != nil {
			return nil, err
		}
		st := srv.Stats()
		return Result{
			"applied":       false,
			"network_io":    false,
			"protocol":      st.Protocol,
			"listen":        st.Listen,
			"allow":         st.Allow,
			"auth_required": st.AuthRequired,
			"tls":           st.TLS,
			"udp_enabled":   st.UDPEnabled,
		}, nil
	}

	if protocol == proto.ProtocolHTTPS {
		certFile, keyFile := opts["--cert"], opts["--key"]
		if (certFile == "") != (keyFile == "") {
			return nil, errors.New("INVALID_TLS_CONFIG")
		}
		if certFile == "" {
			if home == "" {
				return nil, errors.New("INVALID_TLS_CONFIG")
			}
			if err := os.MkdirAll(home, 0700); err != nil {
				return nil, err
			}
			certFile = filepath.Join(home, "proxy.crt")
			keyFile = filepath.Join(home, "proxy.key")
			if _, err := os.Stat(certFile); os.IsNotExist(err) {
				certPEM, keyPEM, err := proto.GenerateTLS([]string{"127.0.0.1", "localhost"}, 48*time.Hour)
				if err != nil {
					return nil, err
				}
				if err := os.WriteFile(certFile, certPEM, 0644); err != nil {
					return nil, err
				}
				if err := os.WriteFile(keyFile, keyPEM, 0600); err != nil {
					return nil, err
				}
			}
		}
		cfg, err := proto.LoadServerTLS(certFile, keyFile)
		if err != nil {
			return nil, err
		}
		sOpt.TLSConfig = cfg
	}

	srv, err := proto.NewServer(sOpt)
	if err != nil {
		return nil, err
	}
	ctx, cancel := signal.NotifyContext(context.Background(), os.Interrupt)
	defer cancel()

	var runtimePath string
	if home != "" {
		if err := os.MkdirAll(home, 0700); err != nil {
			return nil, err
		}
		runtimePath = filepath.Join(home, "proxy-runtime.json")
	}

	stopSync := make(chan struct{})
	err = srv.Serve(ctx, func(addr string) {
		if runtimePath != "" {
			_ = nrp.Save(runtimePath, srv.Stats())
			go func() {
				ticker := time.NewTicker(500 * time.Millisecond)
				defer ticker.Stop()
				for {
					select {
					case <-stopSync:
						return
					case <-ticker.C:
						_ = nrp.Save(runtimePath, srv.Stats())
					}
				}
			}()
		}
	})
	close(stopSync)
	if runtimePath != "" {
		_ = os.Remove(runtimePath)
	}
	st := srv.Stats()
	return Result{"state": "stopped", "role": role[:1], "stats": st}, err
}

func runProxyTest(opts map[string]string, flags map[string]bool) (Result, error) {
	protocol := strings.ToLower(strings.TrimSpace(opts["--protocol"]))
	endpoint := opts["--endpoint"]
	target := opts["--target"]
	if protocol == "" || endpoint == "" {
		return nil, errors.New("INVALID_ARGUMENT")
	}
	if protocol != proto.ProtocolTCP && target == "" {
		return nil, errors.New("INVALID_ARGUMENT")
	}
	if !slices.Contains(proto.SupportedProtocols, protocol) {
		return nil, errors.New("UNSUPPORTED")
	}
	if _, err := proto.NormalizeHostPort(endpoint); err != nil {
		return nil, err
	}
	if target != "" {
		if _, err := proto.NormalizeHostPort(target); err != nil {
			return nil, err
		}
	}
	if flags["--dry-run"] {
		transport := "TCP"
		if flags["--udp"] {
			transport = "UDP"
		}
		return Result{
			"applied":    false,
			"network_io": false,
			"protocol":   protocol,
			"endpoint":   endpoint,
			"target":     target,
			"transport":  transport,
		}, nil
	}
	dOpt := proto.DialOptions{
		Protocol: protocol,
		Endpoint: endpoint,
		Target:   target,
		Username: opts["--user"],
		Password: opts["--pass"],
		CAFile:   opts["--ca"],
		Timeout:  5 * time.Second,
	}
	payload := []byte(opts["--payload"])
	res, err := proto.Probe(context.Background(), dOpt, payload, flags["--udp"])
	if err != nil {
		return nil, err
	}
	return Result{
		"ok":             res.Match,
		"protocol":       res.Protocol,
		"endpoint":       res.Endpoint,
		"target":         res.Target,
		"transport":      res.Transport,
		"tls":            res.TLS,
		"bytes_sent":     res.BytesSent,
		"bytes_received": res.BytesRecv,
		"match":          res.Match,
		"handshake_ms":   res.HandshakeMS,
		"roundtrip_ms":   res.RoundTripMS,
	}, nil
}

func runProxyMonitorStatus(role string, opts map[string]string) (Result, error) {
	home := opts["--home"]
	if home == "" {
		home = filepath.Join(".lab", role)
	}
	out := Result{
		"role":       role[:1],
		"home":       home,
		"network_io": false,
		"proxy":      Result{"state": "stopped"},
		"forward":    forwardStatus(home),
		"nrp":        Result{"state": "stopped"},
	}
	var accountingSample overviewChannel
	if st, ok := out["forward"].(Result)["stats"].(forwardRuntime); ok {
		accountingSample = st.accountingSample
	}
	out["accounting"] = accountingView(opts["--accounting"], accountingSample, overviewChannel{}, overviewChannel{})
	if b, err := os.ReadFile(filepath.Join(home, "proxy-runtime.json")); err == nil {
		var st proto.Stats
		if json.Unmarshal(b, &st) == nil && st.Listen != "" {
			out["proxy"] = Result{"state": "running", "stats": st}
		}
	}
	if b, err := os.ReadFile(filepath.Join(home, "runtime.json")); err == nil {
		var addr nrp.Address
		if json.Unmarshal(b, &addr) == nil && addr.Port > 0 {
			out["nrp"] = Result{"state": "running", "device": addr.Device, "port": addr.Port}
		}
	}
	return out, nil
}

func runProtocolImport(opts map[string]string) (Result, error) {
	format := opts["--format"]
	input := opts["--input"]
	if format == "" || input == "" {
		return nil, errors.New("INVALID_ARGUMENT")
	}
	var data []byte
	if info, err := os.Stat(input); err == nil && info.Mode().IsRegular() {
		b, err := os.ReadFile(input)
		if err != nil {
			return nil, err
		}
		data = b
	} else {
		data = []byte(input)
	}
	profile, warnings, err := proto.Import(format, data)
	if err != nil {
		return nil, err
	}
	return Result{
		"format":               strings.ToLower(format),
		"endpoint":             profile.Redacted(),
		"contains_credentials": profile.Password != "",
		"warnings":             warnings,
	}, nil
}

func runProtocolExport(opts map[string]string, flags map[string]bool) (Result, error) {
	protocol := strings.ToLower(strings.TrimSpace(opts["--protocol"]))
	format := strings.ToLower(strings.TrimSpace(opts["--format"]))
	endpoint := opts["--endpoint"]
	if protocol == "" || format == "" || endpoint == "" {
		return nil, errors.New("INVALID_ARGUMENT")
	}
	host, portStr, err := net.SplitHostPort(endpoint)
	if err != nil {
		return nil, errors.New("INVALID_ARGUMENT")
	}
	port, err := strconv.Atoi(portStr)
	if err != nil {
		return nil, errors.New("INVALID_ARGUMENT")
	}
	profile := proto.EndpointProfile{
		Name:     "norain-" + protocol,
		Protocol: protocol,
		Host:     host,
		Port:     port,
		Username: opts["--user"],
		Password: opts["--pass"],
		TLS:      protocol == proto.ProtocolHTTPS,
		UDP:      flags["--udp"],
		CAFile:   opts["--ca"],
		Target:   opts["--target"],
	}
	if format == "standalone" {
		allow := splitCSV(opts["--allow"])
		if len(allow) == 0 && profile.Target != "" {
			allow = []string{profile.Target}
		}
		return proto.ExportStandalone(opts["--out"], profile, allow, flags["--dry-run"])
	}
	content, warnings, err := proto.Export(format, profile)
	if err != nil {
		return nil, err
	}
	if opts["--out"] != "" {
		if flags["--dry-run"] {
			return Result{"format": format, "out": opts["--out"], "applied": false, "contains_credentials": profile.Password != "", "warnings": warnings}, nil
		}
		perm := os.FileMode(0644)
		if profile.Password != "" {
			perm = 0600
		}
		if err := os.WriteFile(opts["--out"], []byte(content), perm); err != nil {
			return nil, err
		}
		return Result{"format": format, "out": opts["--out"], "applied": true, "contains_credentials": profile.Password != "", "warnings": warnings}, nil
	}
	return Result{
		"format":               format,
		"protocol":             protocol,
		"content":              content,
		"contains_credentials": profile.Password != "",
		"warnings":             warnings,
	}, nil
}

type debugStage struct {
	Stage      string  `json:"stage"`
	Status     string  `json:"status"`
	Error      string  `json:"error,omitempty"`
	Hint       string  `json:"hint,omitempty"`
	DurationMS float64 `json:"duration_ms"`
}

func runDebug(role, target string, opts map[string]string, flags map[string]bool) (Result, error) {
	if !nrp.ValidDeviceID(target) {
		return nil, errors.New("INVALID_ARGUMENT")
	}
	home := opts["--home"]
	if home == "" {
		home = filepath.Join(".lab", role)
	}
	opID := nrp.ID()
	stages := []debugStage{}
	finish := func(rep Result) (Result, error) {
		if opts["--out"] != "" {
			if err := exportRedactedDebug(opts["--out"], rep); err != nil {
				return nil, err
			}
			rep["exported"] = opts["--out"]
		}
		return rep, nil
	}

	// Stage 1: local identity & runtime
	t0 := time.Now()
	node, err := nrp.Load(home)
	if err != nil {
		stages = append(stages, debugStage{"local", "fail", err.Error(), "检查节点目录与证书身份", float64(time.Since(t0).Microseconds()) / 1000.0})
		stages = append(stages, debugStage{"policy", "skip", "", "", 0})
		stages = append(stages, debugStage{"locator", "skip", "", "", 0})
		stages = append(stages, debugStage{"connect_and_identity", "skip", "", "", 0})
		return finish(Result{"operation_id": opID, "source": role, "target": target, "ok": false, "network_io": false, "stages": stages})
	}
	if !nodeMatchesRole(node, role) {
		return nil, errors.New("IDENTITY_MISMATCH")
	}
	local, localErr := nrp.Local(node)
	if localErr != nil {
		stages = append(stages, debugStage{"local", "fail", "NOT_RUNNING", "请先启动本机节点 (start)", float64(time.Since(t0).Microseconds()) / 1000.0})
	} else {
		stages = append(stages, debugStage{"local", "pass", "", "本地节点运行中", float64(time.Since(t0).Microseconds()) / 1000.0})
	}

	// Stage 2: policy check (read-only settings.json)
	t1 := time.Now()
	cfgInfo, cfgErr := node.Configure("show", nil, "", true)
	policyDenied := false
	if cfgErr != nil {
		stages = append(stages, debugStage{"policy", "fail", cfgErr.Error(), "检查本地 settings.json", float64(time.Since(t1).Microseconds()) / 1000.0})
		policyDenied = true
	} else if st, ok := cfgInfo["settings"].(nrp.Settings); ok && slices.Contains(st.Blocked, target) {
		stages = append(stages, debugStage{"policy", "fail", "POLICY_DENIED", "目标设备在本地阻断名单中", float64(time.Since(t1).Microseconds()) / 1000.0})
		policyDenied = true
	} else {
		stages = append(stages, debugStage{"policy", "pass", "", "本地策略允许连接目标", float64(time.Since(t1).Microseconds()) / 1000.0})
	}

	if flags["--dry-run"] || localErr != nil || policyDenied {
		stages = append(stages, debugStage{"locator", "skip", "", "干跑或前置阶段失败，跳过网络探测", 0})
		stages = append(stages, debugStage{"connect_and_identity", "skip", "", "干跑或前置阶段失败，跳过网络探测", 0})
		return finish(Result{"operation_id": opID, "source": node.Device, "target": target, "ok": false, "network_io": false, "dry_run": flags["--dry-run"], "stages": stages})
	}

	// Stage 3: locator & visibility
	t2 := time.Now()
	peersReply, err := nrp.Call(node, local, nrp.Object{"action": "peers"})
	if err != nil {
		stages = append(stages, debugStage{"locator", "fail", err.Error(), "无法查询本地节点目录", float64(time.Since(t2).Microseconds()) / 1000.0})
		stages = append(stages, debugStage{"connect_and_identity", "skip", "", "", 0})
		return finish(Result{"operation_id": opID, "source": node.Device, "target": target, "ok": false, "network_io": true, "stages": stages})
	}
	stages = append(stages, debugStage{"locator", "pass", "", "已读取定位器与目录状态", float64(time.Since(t2).Microseconds()) / 1000.0})

	// Stage 4: direct mTLS probe
	t3 := time.Now()
	probeReply, err := nrp.Call(node, local, nrp.Object{"action": "probe", "target": target})
	if err != nil {
		hint := "检查目标节点是否已登记、在线且证书有效"
		if err.Error() == "POLICY_DENIED" {
			hint = "目标端策略拒绝了当前设备"
		} else if err.Error() == "IDENTITY_MISMATCH" {
			hint = "证书身份不匹配，请停止连接并复核指纹"
		}
		stages = append(stages, debugStage{"connect_and_identity", "fail", err.Error(), hint, float64(time.Since(t3).Microseconds()) / 1000.0})
		return finish(Result{"operation_id": opID, "source": node.Device, "target": target, "ok": false, "network_io": true, "peers": peersReply, "stages": stages})
	}
	stages = append(stages, debugStage{"connect_and_identity", "pass", "", "TLS 1.3 双向认证直连成功", float64(time.Since(t3).Microseconds()) / 1000.0})
	return finish(Result{
		"operation_id": opID,
		"source":       node.Device,
		"target":       target,
		"ok":           true,
		"network_io":   true,
		"probe":        probeReply,
		"stages":       stages,
	})
}
