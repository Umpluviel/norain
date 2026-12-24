package app

import (
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/signal"
	"path/filepath"
	"strconv"
	"time"

	"norain.local/norain/internal/nas"
	"norain.local/norain/internal/proto"
)

func runNASCmd(role string, opts map[string]string, flags map[string]bool) (Result, error) {
	if err := checkModuleEnabled(role, "nas", opts); err != nil {
		return nil, err
	}
	home := opts["--home"]
	if home == "" {
		home = filepath.Join(".lab", role)
	}
	rootDir := opts["--dir"]
	if rootDir == "" {
		rootDir = filepath.Join(home, "files")
	}
	listen := opts["--listen"]
	if listen == "" {
		listen = "127.0.0.1:18088"
	}
	user, pass := opts["--user"], opts["--pass"]
	if user == "" || pass == "" {
		return nil, errors.New("INVALID_ARGUMENT")
	}
	if flags["--dry-run"] {
		return Result{
			"action":     "nas_serve",
			"root_dir":   rootDir,
			"listen":     listen,
			"read_only":  flags["--read-only"],
			"tls":        flags["--tls"],
			"protocols":  []string{"WebDAV (RFC 4918)", "HTTP Web File Manager", "HTTP Range Streaming"},
			"applied":    false,
			"network_io": false,
		}, nil
	}

	var tlsCfg *tls.Config
	if flags["--tls"] {
		certFile, keyFile := opts["--cert"], opts["--key"]
		if certFile == "" || keyFile == "" {
			if err := os.MkdirAll(home, 0700); err != nil {
				return nil, err
			}
			certFile = filepath.Join(home, "nas.crt")
			keyFile = filepath.Join(home, "nas.key")
			if _, err := os.Stat(certFile); os.IsNotExist(err) {
				cPEM, kPEM, err := proto.GenerateTLS([]string{"127.0.0.1", "localhost"}, 365*24*time.Hour)
				if err != nil {
					return nil, err
				}
				_ = os.WriteFile(certFile, cPEM, 0644)
				_ = os.WriteFile(keyFile, kPEM, 0600)
			}
		}
		var err error
		tlsCfg, err = proto.LoadServerTLS(certFile, keyFile)
		if err != nil {
			return nil, err
		}
	}

	ctx, cancel := signal.NotifyContext(context.Background(), os.Interrupt)
	defer cancel()
	var bound string
	scheme := "http"
	if tlsCfg != nil {
		scheme = "https"
	}
	var quotaBytes int64
	if opts["--quota"] != "" {
		q, err := strconv.ParseInt(opts["--quota"], 10, 64)
		if err != nil || q <= 0 {
			return nil, errors.New("INVALID_ARGUMENT")
		}
		quotaBytes = q
	}
	var users []nas.UserRule
	if opts["--users-file"] != "" {
		b, err := os.ReadFile(opts["--users-file"])
		if err != nil {
			return nil, err
		}
		if err := json.Unmarshal(b, &users); err != nil {
			return nil, errors.New("INVALID_ARGUMENT")
		}
	}
	err := nas.Serve(ctx, nas.Options{
		RootDir:    rootDir,
		Listen:     listen,
		Username:   user,
		Password:   pass,
		ReadOnly:   flags["--read-only"],
		QuotaBytes: quotaBytes,
		Users:      users,
		TLSConfig:  tlsCfg,
	}, func(addr string) {
		bound = addr
		fmt.Fprintf(os.Stderr, "Norain NAS (WebDAV + Web UI) listening on %s://%s/ (root=%s, read_only=%v)\n", scheme, addr, rootDir, flags["--read-only"])
	})
	return Result{"state": "stopped", "listen": bound, "root_dir": rootDir, "tls": flags["--tls"]}, err
}
