package app

import (
	"context"
	"errors"
	"fmt"
	"os"
	"os/signal"
	"path/filepath"
	"strings"

	"norain.local/norain/internal/nrp"
	"norain.local/norain/internal/proto"
	"norain.local/norain/internal/sshx"
)

func runSSHCmd(role string, words []string, opts map[string]string, flags map[string]bool) (Result, error) {
	if err := checkModuleEnabled(role, "remote", opts); err != nil {
		return nil, err
	}
	verb := words[1]
	home := opts["--home"]
	if home == "" {
		home = filepath.Join(".lab", role)
	}
	switch verb {
	case "keygen":
		if flags["--dry-run"] {
			return Result{"action": "ssh_keygen", "home": home, "applied": false, "network_io": false}, nil
		}
		_, fp, err := sshx.LoadOrCreateHostKey(home)
		if err != nil {
			return nil, err
		}
		return Result{"action": "ssh_keygen", "home": home, "host_key_sha256": fp, "applied": true, "network_io": false}, nil
	case "serve":
		carrier := strings.ToLower(strings.TrimSpace(opts["--carrier"]))
		if carrier == "" {
			carrier = "tcp"
		}
		listen := opts["--listen"]
		if listen == "" {
			listen = "127.0.0.1:2222"
		}
		if flags["--dry-run"] {
			return Result{
				"action":     "ssh_serve",
				"carrier":    carrier,
				"listen":     listen,
				"home":       home,
				"sftp_root":  filepath.Join(home, "files"),
				"applied":    false,
				"network_io": false,
			}, nil
		}
		sOpt := sshx.ServerOptions{
			Listen:       listen,
			Carrier:      carrier,
			CarrierPSK:   opts["--psk"],
			HomeDir:      home,
			Username:     opts["--user"],
			Password:     opts["--pass"],
			AllowForward: splitCSV(opts["--allow"]),
			EnableExec:   flags["--enable"],
		}
		if carrier == "tls" {
			cfg, err := proto.LoadServerTLS(opts["--cert"], opts["--key"])
			if err != nil {
				return nil, err
			}
			sOpt.TLSConfig = cfg
		}
		ctx, cancel := signal.NotifyContext(context.Background(), os.Interrupt)
		defer cancel()
		var bound, fp string
		err := sshx.Serve(ctx, sOpt, func(addr, hostFP string) {
			bound, fp = addr, hostFP
			fmt.Fprintf(os.Stderr, "Norain SSH-2.0/SFTP (%s) listening on %s [%s]\n", carrier, addr, hostFP)
		})
		return Result{"state": "stopped", "listen": bound, "host_key_sha256": fp, "carrier": carrier}, err
	case "exec":
		if len(words) < 4 {
			return nil, errors.New("INVALID_ARGUMENT")
		}
		endpoint := words[2]
		command := strings.Join(words[3:], " ")
		carrier := strings.ToLower(strings.TrimSpace(opts["--carrier"]))
		if carrier == "" {
			carrier = "tcp"
		}
		if flags["--dry-run"] {
			return Result{"action": "ssh_exec", "endpoint": endpoint, "carrier": carrier, "applied": false, "network_io": false}, nil
		}
		dOpt := sshx.DialOptions{
			Endpoint:      endpoint,
			Carrier:       carrier,
			CarrierPSK:    opts["--psk"],
			ProxyEndpoint: opts["--endpoint"],
			CAFile:        opts["--ca"],
			Username:      opts["--user"],
			Password:      opts["--pass"],
			HostKeyFP:     opts["--host-fp"],
		}
		if carrier == "nrp" {
			node, err := nrp.Load(home)
			if err != nil {
				return nil, err
			}
			if !nodeMatchesRole(node, role) {
				return nil, errors.New("IDENTITY_MISMATCH")
			}
			dOpt.NRPNode = node
			if opts["--endpoint"] != "" {
				relayAddr, err := nrp.ParseAddress(opts["--endpoint"])
				if err != nil {
					return nil, err
				}
				dOpt.NRPRelay = &relayAddr
			} else if peers, err := node.ReadStaticPeers(); err == nil && len(peers) > 0 {
				relayAddr := peers[0]
				dOpt.NRPRelay = &relayAddr
			}
		}
		stdout, stderr, err := sshx.Exec(context.Background(), dOpt, command)
		if err != nil {
			return nil, err
		}
		return Result{"ok": true, "carrier": carrier, "stdout": stdout, "stderr": stderr}, nil
	default:
		return nil, errors.New("UNSUPPORTED")
	}
}
