package app

import (
	"context"
	"errors"
	"fmt"
	"os"
	"os/signal"
	"path/filepath"
	"strconv"
	"strings"

	"norain.local/norain/internal/config"
	"norain.local/norain/internal/gui"
	"norain.local/norain/internal/nrp"
	"norain.local/norain/internal/platform"
)

func runConfigMutate(words []string, opts map[string]string, flags map[string]bool) (Result, error) {
	verb := words[1] // get, set, unset
	cfgPath := opts["--config"]
	if verb == "get" {
		if len(words) != 3 {
			return nil, errors.New("INVALID_ARGUMENT")
		}
		v, err := config.Load(cfgPath)
		if err != nil {
			return nil, err
		}
		field, val, err := config.Get(v, words[2])
		if err != nil {
			return nil, err
		}
		return Result{
			"key":         field.Key,
			"value":       val,
			"type":        field.Type,
			"default":     field.Default,
			"range":       field.Range,
			"sensitive":   field.Sensitive,
			"description": field.Description,
			"network_io":  false,
		}, nil
	}

	if cfgPath == "" {
		return nil, errors.New("INVALID_ARGUMENT")
	}
	var cur config.Values
	if _, err := os.Stat(cfgPath); os.IsNotExist(err) {
		cur = config.Defaults()
	} else {
		var err error
		cur, err = config.Load(cfgPath)
		if err != nil {
			return nil, err
		}
	}

	var next config.Values
	var changed []string
	var err error
	if verb == "set" {
		if len(words) < 3 {
			return nil, errors.New("INVALID_ARGUMENT")
		}
		updates := map[string]string{}
		if len(words) == 4 && !strings.Contains(words[2], "=") {
			updates[words[2]] = words[3]
		} else {
			for _, item := range words[2:] {
				k, v, ok := strings.Cut(item, "=")
				if !ok || k == "" {
					return nil, errors.New("INVALID_ARGUMENT")
				}
				updates[k] = v
			}
		}
		next, changed, err = config.SetMany(cur, updates)
		if err != nil {
			return nil, err
		}
	} else if verb == "unset" {
		if len(words) < 3 {
			return nil, errors.New("INVALID_ARGUMENT")
		}
		next, changed, err = config.Unset(cur, words[2:]...)
		if err != nil {
			return nil, err
		}
	} else {
		return nil, errors.New("UNSUPPORTED")
	}

	if !flags["--dry-run"] {
		if err := config.SaveTOML(cfgPath, next); err != nil {
			return nil, err
		}
	}
	return Result{
		"action":     "config " + verb,
		"config":     cfgPath,
		"applied":    !flags["--dry-run"],
		"changed":    changed,
		"values":     next.Public(),
		"network_io": false,
	}, nil
}

func runInstallUninstall(role, action string, opts map[string]string, flags map[string]bool) (Result, error) {
	binName := "norain"
	if strings.HasPrefix(role, "S") {
		binName = "norain-server"
	}
	iOpt := platform.InstallOptions{
		BinaryName:     binName,
		Mode:           opts["--mode"],
		DownloadURL:    opts["--url"],
		ExpectedSHA256: opts["--sha256"],
		InstallDir:     opts["--dir"],
		DryRun:         flags["--dry-run"],
		SkipPath:       flags["--no-env"],
	}
	var res platform.InstallResult
	var err error
	if action == "uninstall" {
		res, err = platform.Uninstall(iOpt)
	} else {
		res, err = platform.Install(iOpt)
	}
	if err != nil {
		return nil, err
	}
	out := Result{
		"action":        res.Action,
		"mode":          res.Mode,
		"binary":        res.Binary,
		"install_dir":   res.InstallDir,
		"target_path":   res.TargetPath,
		"path_backend":  res.PathBackend,
		"path_changed":  res.PathChanged,
		"path_contains": res.PathContains,
		"applied":       res.Applied,
		"note":          res.Note,
		"network_io":    res.Mode == "online" && res.Applied,
	}
	if action == "install" && flags["--autostart"] {
		aRes, aErr := platform.EnableAutostart(platform.AutostartOptions{
			BinaryName: binName,
			BinaryPath: res.TargetPath,
			HomeDir:    opts["--home"],
			DryRun:     flags["--dry-run"],
		})
		if aErr != nil {
			return nil, aErr
		}
		out["autostart"] = aRes
	}
	if action == "uninstall" {
		if aRes, aErr := platform.DisableAutostart(platform.AutostartOptions{
			BinaryName: binName,
			DryRun:     flags["--dry-run"],
		}); aErr == nil {
			out["autostart"] = aRes
		}
	}
	return out, nil
}

func runAutostart(role, verb string, opts map[string]string, flags map[string]bool) (Result, error) {
	binName := "norain"
	if strings.HasPrefix(role, "S") {
		binName = "norain-server"
	}
	aOpt := platform.AutostartOptions{
		BinaryName: binName,
		HomeDir:    opts["--home"],
		DryRun:     flags["--dry-run"],
	}
	if opts["--dir"] != "" {
		name := binName
		if filepath.Ext(name) == "" && os.PathSeparator == '\\' {
			name += ".exe"
		}
		aOpt.BinaryPath = filepath.Join(opts["--dir"], name)
	}
	var res platform.AutostartResult
	var err error
	switch verb {
	case "enable":
		res, err = platform.EnableAutostart(aOpt)
	case "disable":
		res, err = platform.DisableAutostart(aOpt)
	case "status":
		res, err = platform.AutostartStatus(aOpt)
	default:
		return nil, errors.New("UNSUPPORTED")
	}
	if err != nil {
		return nil, err
	}
	return Result{
		"action":     res.Action,
		"name":       res.Name,
		"enabled":    res.Enabled,
		"command":    res.Command,
		"backend":    res.Backend,
		"applied":    res.Applied,
		"note":       res.Note,
		"network_io": false,
	}, nil
}

func callLocalNode(role string, opts map[string]string, req nrp.Object) (Result, error) {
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
	local, err := nrp.Local(n)
	if err != nil {
		return nil, err
	}
	return nrp.Call(n, local, req)
}

func normalizeGrantAction(a string) string {
	switch strings.ToLower(strings.TrimSpace(a)) {
	case "desktop":
		return "desktop_control"
	case "screen":
		return "screen_view"
	case "shell":
		return "terminal"
	default:
		return strings.ToLower(strings.TrimSpace(a))
	}
}

func runClientControl(role string, words []string, opts map[string]string, flags map[string]bool) (Result, error) {
	// client requests
	if len(words) == 2 && words[1] == "requests" {
		if flags["--dry-run"] {
			return Result{"applied": false, "action": "requests_list", "network_io": false}, nil
		}
		return callLocalNode(role, opts, nrp.Object{"action": "requests_list"})
	}
	// client approve|deny|revoke <ID>
	if len(words) == 3 && (words[1] == "approve" || words[1] == "deny" || words[1] == "revoke") {
		if flags["--dry-run"] {
			return Result{"applied": false, "action": "grant_" + words[1], "id": words[2], "network_io": false}, nil
		}
		return callLocalNode(role, opts, nrp.Object{"action": "grant_" + words[1], "id": words[2]})
	}
	// client <TARGET> request <ACTION>
	if len(words) == 4 && words[2] == "request" {
		ttl := 300
		if opts["--ttl"] != "" {
			v, err := strconv.Atoi(opts["--ttl"])
			if err != nil || v <= 0 || v > 86400 {
				return nil, errors.New("INVALID_ARGUMENT")
			}
			ttl = v
		}
		gAction := normalizeGrantAction(words[3])
		if flags["--dry-run"] {
			return Result{"applied": false, "action": "request_send", "target": words[1], "grant_action": gAction, "ttl_seconds": ttl, "network_io": false}, nil
		}
		return callLocalNode(role, opts, nrp.Object{
			"action":       "request_send",
			"target":       words[1],
			"grant_action": gAction,
			"ttl_seconds":  ttl,
		})
	}
	return nil, errors.New("UNSUPPORTED")
}

func runLiveTransfer(role string, words []string, opts map[string]string, flags map[string]bool) (Result, error) {
	// Support both:
	// 1. Local/test mode: transfer send <SOURCE> <TARGET_REL> --dest-root DIR
	// 2. Live NRP network mode: transfer send <TARGET_DEVICE> <SOURCE> <TARGET_REL> [--home DIR] [--path auto|direct|relay]
	// 3. Live NRP download mode: transfer get <TARGET_DEVICE> <SOURCE_REL> <DEST_FILE> [--home DIR] [--path auto|direct|relay]
	if words[1] == "send" && len(words) == 4 && opts["--dest-root"] != "" {
		return runTransferSend(role, words[2], words[3], opts, flags)
	}
	if len(words) != 5 {
		return nil, errors.New("INVALID_ARGUMENT")
	}
	target := words[2]
	pathMode := opts["--path"]
	if pathMode == "" {
		pathMode = "auto"
	}
	if flags["--dry-run"] {
		return Result{
			"applied":    false,
			"action":     "transfer_" + words[1],
			"target":     target,
			"path":       pathMode,
			"network_io": false,
		}, nil
	}
	if words[1] == "send" {
		req := nrp.Object{
			"action":     "transfer_send",
			"target":     target,
			"source":     words[3],
			"target_rel": words[4],
			"path":       pathMode,
		}
		if opts["--op"] != "" {
			req["op"] = opts["--op"]
			req["task_id"] = opts["--op"]
		}
		return callLocalNode(role, opts, req)
	}
	if words[1] == "get" {
		req := nrp.Object{
			"action":     "transfer_get",
			"target":     target,
			"source_rel": words[3],
			"dest":       words[4],
			"path":       pathMode,
		}
		if opts["--op"] != "" {
			req["op"] = opts["--op"]
			req["task_id"] = opts["--op"]
		}
		return callLocalNode(role, opts, req)
	}
	return nil, errors.New("UNSUPPORTED")
}

func runBlockToggle(role string, on bool, opts map[string]string, flags map[string]bool) (Result, error) {
	if flags["--dry-run"] {
		return Result{"applied": false, "isolated": on, "network_io": false}, nil
	}
	return callLocalNode(role, opts, nrp.Object{"action": "block_set", "isolated": on})
}

func runLogs(role string, opts map[string]string) (Result, error) {
	return callLocalNode(role, opts, nrp.Object{"action": "logs"})
}

func runGUI(role string, opts map[string]string, flags map[string]bool) (Result, error) {
	listen := "127.0.0.1:0"
	if opts["--port"] != "" {
		p, err := strconv.Atoi(opts["--port"])
		if err != nil || p < 0 || p > 65535 {
			return nil, errors.New("INVALID_ARGUMENT")
		}
		listen = fmt.Sprintf("127.0.0.1:%d", p)
	}
	if flags["--dry-run"] {
		return Result{"applied": false, "listen": listen, "open_browser": !flags["--no-open"], "network_io": false}, nil
	}
	ctx, cancel := signal.NotifyContext(context.Background(), os.Interrupt)
	defer cancel()
	var startedURL string
	err := gui.Serve(ctx, gui.Options{
		Listen: listen,
		Role:   role,
		Home:   opts["--home"],
		Config: opts["--config"],
		Open:   !flags["--no-open"],
		Executor: func(args []string) (map[string]any, error) {
			return Execute(role, args)
		},
	}, func(url, _ string) {
		startedURL = url
		fmt.Fprintf(os.Stderr, "Norain GUI listening on %s (Ctrl+C to stop)\n", url)
	})
	return Result{"state": "stopped", "url": startedURL}, err
}
