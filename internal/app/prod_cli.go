package app

import (
	"errors"
	"path/filepath"
	"strconv"
	"strings"

	"norain.local/norain/internal/netplane"
	"norain.local/norain/internal/nrp"
	"norain.local/norain/internal/proto"
	"norain.local/norain/internal/remote"
)

func runCAAndKeyRotate(role, cmd string, words []string, opts map[string]string, flags map[string]bool) (Result, error) {
	caDir := opts["--ca-dir"]
	if caDir == "" {
		return nil, errors.New("INVALID_ARGUMENT")
	}
	if cmd == "ca init" {
		if flags["--dry-run"] {
			return Result{"action": "ca init", "ca_dir": caDir, "applied": false, "network_io": false}, nil
		}
		st, err := nrp.InitCA(caDir)
		if err != nil {
			return nil, err
		}
		return Result{"action": "ca init", "ca_dir": caDir, "network": st.Network, "applied": true, "network_io": false}, nil
	}
	if len(words) == 3 && words[0] == "ca" && words[1] == "issue" {
		deviceID := words[2]
		home := opts["--home"]
		if home == "" {
			home = filepath.Join(".lab", deviceID)
		}
		roleFlag := strings.ToLower(strings.TrimSpace(opts["--role"]))
		if roleFlag != "" && roleFlag != "server" && roleFlag != "client" {
			return nil, errors.New("INVALID_ARGUMENT")
		}
		if flags["--dry-run"] {
			effectiveRole := roleFlag
			if effectiveRole == "" {
				effectiveRole = nrp.InferDeviceRole(deviceID)
			}
			return Result{"action": "ca issue", "device": deviceID, "role": effectiveRole, "home": home, "applied": false, "network_io": false}, nil
		}
		if roleFlag != "" {
			return nrp.IssueDeviceWithRole(caDir, home, deviceID, roleFlag, splitCSV(opts["--allow"]), 30)
		}
		return nrp.IssueDevice(caDir, home, deviceID, splitCSV(opts["--allow"]), 30)
	}
	if cmd == "key rotate" {
		home := opts["--home"]
		if home == "" {
			home = filepath.Join(".lab", role)
		}
		if flags["--dry-run"] {
			return Result{"action": "key rotate", "home": home, "ca_dir": caDir, "applied": false, "network_io": false}, nil
		}
		return nrp.RotateKey(caDir, home, splitCSV(opts["--allow"]), 30, true)
	}
	return nil, errors.New("UNSUPPORTED")
}

func runAdminCmd(role string, words []string, opts map[string]string, flags map[string]bool) (Result, error) {
	verb := words[1]
	if flags["--dry-run"] {
		return Result{"action": "admin_" + verb, "applied": false, "network_io": false}, nil
	}
	switch verb {
	case "status":
		return callLocalNode(role, opts, nrp.Object{"action": "admin_status"})
	case "claim":
		return callLocalNode(role, opts, nrp.Object{"action": "admin_claim", "owner_token": opts["--token"]})
	case "handover":
		if len(words) != 3 {
			return nil, errors.New("INVALID_ARGUMENT")
		}
		return callLocalNode(role, opts, nrp.Object{"action": "admin_handover", "new_r": words[2], "owner_token": opts["--token"]})
	default:
		return nil, errors.New("UNSUPPORTED")
	}
}

func runNetplaneCmd(cmd string, opts map[string]string) (Result, error) {
	switch cmd {
	case "netplane inspect":
		return Result{"netplane": netplane.Inspect(), "network_io": false}, nil
	case "netplane check":
		cidr := opts["--cidr"]
		if cidr == "" {
			cidr = "10.199.0.0/16"
		}
		rep, err := netplane.CheckCIDRConflict(cidr)
		if err != nil {
			return nil, err
		}
		return Result{"conflict_check": rep, "network_io": false}, nil
	case "netplane plan":
		cidr := opts["--cidr"]
		if cidr == "" {
			cidr = "10.199.0.0/16"
		}
		plan, err := netplane.Plan("main", opts["--op"], cidr, opts["--dns"])
		if err != nil {
			return nil, err
		}
		return Result{"plan": plan, "applied": false, "network_io": false}, nil
	default:
		return nil, errors.New("UNSUPPORTED")
	}
}

func runEnginesCmd() (Result, error) {
	return Result{"engines": proto.ProbeExternalEngines(), "network_io": false}, nil
}

func runRemoteLaunchPreview(mode, target string, opts map[string]string) (Result, error) {
	port := 3389
	if mode == "shell" {
		port = 22
	}
	if opts["--port"] != "" {
		p, err := strconv.Atoi(opts["--port"])
		if err != nil || p < 1 || p > 65535 {
			return nil, errors.New("INVALID_ARGUMENT")
		}
		port = p
	}
	var exe string
	var argv []string
	var err error
	if mode == "desktop" {
		exe, argv, err = remote.BuildDesktopCommand(port)
	} else {
		exe, argv, err = remote.BuildShellCommand(opts["--user"], port)
	}
	if err != nil {
		return nil, err
	}
	return Result{
		"mode":            mode,
		"target":          target,
		"tunnel_local":    "127.0.0.1:" + strconv.Itoa(port),
		"public_fallback": false,
		"executable":      exe,
		"argv":            argv,
		"note":            "仅通过已认证 NRP 隧道连接本机回环转发端口，绝不回退公网",
	}, nil
}
