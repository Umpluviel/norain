package app

import (
	"context"
	"errors"
	"github.com/pelletier/go-toml/v2"
	"io"
	"net"
	"net/netip"
	"norain.local/norain/internal/proto"
	"os"
	"os/signal"
	"path/filepath"
	"strings"
)

type hy2Config struct {
	Listen   string
	Auth     string
	Cert     string
	Key      string
	Allow    []string
	Endpoint string
	SNI      string
	CA       string
	Target   string
	Network  string
	URI      string
}

func readHY2(path, mode string) (hy2Config, error) {
	var c hy2Config
	bad := errors.New("INVALID_ARGUMENT")
	f, err := os.Open(path)
	if err != nil {
		return c, bad
	}
	defer f.Close()
	b, err := io.ReadAll(io.LimitReader(f, 65537))
	if err != nil || len(b) > 65536 || toml.NewDecoder(strings.NewReader(string(b))).DisallowUnknownFields().Decode(&c) != nil {
		return c, bad
	}
	relative := func(name string) string {
		if name == "" || filepath.IsAbs(name) {
			return name
		}
		return filepath.Join(filepath.Dir(path), name)
	}
	c.Cert, c.Key, c.CA = relative(c.Cert), relative(c.Key), relative(c.CA)
	bind, err := netip.ParseAddrPort(c.Listen)
	if err != nil || bind.Port() == 0 || bind.Addr().IsUnspecified() || bind.Addr().IsMulticast() {
		return c, bad
	}
	if mode == "serve" {
		if c.Endpoint != "" || c.URI != "" || c.SNI != "" || c.CA != "" || c.Target != "" || c.Network != "" || c.Cert == "" || c.Key == "" {
			return c, bad
		}
	} else {
		if c.URI != "" {
			if c.Auth != "" || c.Endpoint != "" || c.SNI != "" {
				return c, bad
			}
			c.Endpoint, c.Auth, c.SNI, err = proto.ParseHysteria2URI(c.URI)
			if err != nil {
				return c, bad
			}
		}
		if mode != "forward" || !bind.Addr().IsLoopback() || c.Cert != "" || c.Key != "" || c.Allow != nil || (c.Network != "tcp" && c.Network != "udp") {
			return c, bad
		}
		if c.Endpoint, err = proto.NormalizeHostPort(c.Endpoint); err != nil {
			return c, bad
		}
		if c.SNI == "" {
			c.SNI, _, _ = net.SplitHostPort(c.Endpoint)
		}
		if c.Target, err = proto.NormalizeHostPort(c.Target); err != nil {
			return c, bad
		}
	}
	return c, nil
}

func runHY2(role, mode string, opts map[string]string, flags map[string]bool) (Result, error) {
	if err := checkModuleEnabled(role, "proxy", opts); err != nil {
		return nil, err
	}
	c, err := readHY2(opts["--config"], mode)
	if err != nil {
		return nil, err
	}
	ctx, cancel := signal.NotifyContext(context.Background(), os.Interrupt)
	defer cancel()
	out := Result{"protocol": "hy2", "transport": "quic", "mode": mode, "network_io": !flags["--dry-run"], "applied": !flags["--dry-run"]}
	if mode == "serve" {
		cfg, err := proto.LoadServerTLS(c.Cert, c.Key)
		if err != nil {
			return nil, err
		}
		if err := proto.ValidateHysteria2Server(c.Listen, c.Auth, c.Allow, cfg); err != nil {
			return nil, err
		}
		out["allowed_targets"] = len(c.Allow)
		if !flags["--dry-run"] {
			err = proto.ServeHysteria2Tunnel(ctx, c.Listen, c.Auth, c.Allow, cfg, nil)
		}
		return out, err
	}
	cfg, err := proto.LoadClientTLS(c.CA, c.SNI)
	if err != nil {
		return nil, err
	}
	opt := proto.HY2ForwardOptions{Listen: c.Listen, Endpoint: c.Endpoint, Target: c.Target, Network: c.Network, Auth: c.Auth, TLS: cfg}
	if err = opt.Validate(); err != nil {
		return nil, err
	}
	out["network"] = c.Network
	if !flags["--dry-run"] {
		err = opt.Serve(ctx, nil)
	}
	return out, err
}
