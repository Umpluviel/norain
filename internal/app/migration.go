package app

import (
	"crypto/sha256"
	"errors"
	"net"
	"os"
	"path/filepath"
	"slices"
	"strings"

	"norain.local/norain/internal/config"
	"norain.local/norain/internal/nrp"
	"norain.local/norain/internal/proto"
	"norain.local/norain/internal/routing"
	"norain.local/norain/internal/statefile"
)

type ClientMigration struct {
	config.Migration
	path   string
	digest [32]byte
}

func PreviewClientMigration(path string) (*ClientMigration, error) {
	if path == "" {
		base, e := os.UserConfigDir()
		if e != nil {
			return nil, errors.New("LEGACY_NOT_FOUND")
		}
		path = filepath.Join(base, "norain", "cfg.toml")
	}
	b, _, e := statefile.ReadSnapshot(path, 1<<20)
	if e != nil {
		return nil, errors.New("LEGACY_NOT_FOUND")
	}
	plan, e := config.MigrateClient(b)
	if e != nil {
		return nil, e
	}
	return &ClientMigration{Migration: plan, path: path, digest: sha256.Sum256(b)}, nil
}

// Publish exactly the previewed conversion without replacing any file. A
// hard link makes the completed temporary file visible with no rename race.
func (m *ClientMigration) Save(dst string) error {
	if m == nil || dst == "" || !strings.EqualFold(filepath.Ext(dst), ".toml") {
		return errors.New("INVALID_ARGUMENT")
	}
	original, _, e := statefile.ReadSnapshot(m.path, 1<<20)
	if e != nil || sha256.Sum256(original) != m.digest {
		return errors.New("PREVIEW_CHANGED")
	}
	if _, e = os.Lstat(dst); !os.IsNotExist(e) {
		return errors.New("ALREADY_EXISTS")
	}
	f, e := os.CreateTemp(filepath.Dir(dst), ".norain-import-*")
	if e != nil {
		return errors.New("PERSIST_FAILED")
	}
	defer os.Remove(f.Name())
	_, e = f.Write(m.Bytes())
	if e == nil {
		e = f.Sync()
	}
	if err := f.Close(); e != nil || err != nil {
		return errors.New("PERSIST_FAILED")
	}
	if e = os.Link(f.Name(), dst); os.IsExist(e) {
		return errors.New("ALREADY_EXISTS")
	} else if e != nil {
		return errors.New("PERSIST_FAILED")
	}
	return nil
}

func runMigration(role string, opts map[string]string, flags map[string]bool) (Result, error) {
	bad := errors.New("INVALID_ARGUMENT")
	if nrp.InferDeviceRole(role) != "client" || flags["--yes"] && flags["--dry-run"] {
		return nil, bad
	}
	for k := range opts {
		if k != "--input" && k != "--out" {
			return nil, bad
		}
	}
	for k := range flags {
		if k != "--dry-run" && k != "--yes" && k != "--json" {
			return nil, bad
		}
	}
	if !flags["--dry-run"] && !flags["--yes"] {
		return nil, errors.New("CONFIRM_REQUIRED")
	}
	m, e := PreviewClientMigration(opts["--input"])
	if e != nil {
		return nil, e
	}
	if flags["--yes"] {
		if e = m.Save(opts["--out"]); e != nil {
			return nil, e
		}
	}
	return Result{"action": "config_migrate", "source": "norain-client-schema-1", "network_io": false, "applied": flags["--yes"], "migration": m.Migration}, nil
}

func planProfile(role string, opts map[string]string) (forwardPlan, error) {
	var p forwardPlan
	bad := errors.New("INVALID_ARGUMENT")
	if nrp.InferDeviceRole(role) != "client" {
		return p, bad
	}
	for k := range opts {
		if !slices.Contains([]string{"--profile", "--pass-env", "--ca", "--listen", "--home", "--accounting", "--system-proxy"}, k) {
			return p, bad
		}
	}
	if strings.ContainsAny(opts["--pass-env"], "=\x00") {
		return p, bad
	}
	profile, rules, e := config.ReadNative(opts["--profile"])
	if e != nil {
		return p, e
	}
	bind := profile.Listen
	if opts["--listen"] != "" {
		bind = opts["--listen"]
	}
	bind, e = proto.ForwardListen(bind)
	if e != nil {
		return p, e
	}
	p.home = opts["--home"]
	p.systemProxy = opts["--system-proxy"] == "true"
	p.requireCA = profile.RequireCA
	p.options = proto.ForwardOptions{Listen: bind, RemoteProtocol: profile.Protocol, RemoteEndpoint: profile.Endpoint, FallbackEndpoint: profile.Fallback, ServerName: profile.ServerName, SteamDirect: profile.SteamDirect, ServerDirect: profile.ServerDirect, CAFile: opts["--ca"], NativeRules: rules, Stats: new(proto.ForwardStats)}
	if profile.Protocol == "hy2" {
		p.options.Transport = "quic"
	}
	return p, nil
}

// This explanation never resolves a name or dials a server. The server's
// numeric addresses are learned only when an actual forwarder starts.
func explainProfile(target, path string) (Result, error) {
	p, rules, e := config.ReadNative(path)
	if e != nil {
		return nil, e
	}
	addr, e := routing.Normalize(target)
	if e != nil {
		return nil, e
	}
	host, _, _ := net.SplitHostPort(addr)
	server, _, _ := net.SplitHostPort(p.Endpoint)
	action := rules.Action(host)
	if p.ServerDirect && host == server {
		action = "direct"
	}
	out := Result{"target": addr, "action": action, "network_io": false, "server_ip_lookup": false}
	if action == "proxy" {
		out["endpoint"] = p.Endpoint
		out["protocol"] = p.Protocol
	}
	return out, nil
}
