package main

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"os/signal"
	"path/filepath"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"time"

	"norain.local/norain/internal/app"
	"norain.local/norain/internal/nrp"
	"norain.local/norain/internal/platform"
	"norain.local/norain/internal/version"
)

const aioHelp = version.Product + ` · 二合一发行版 / All-in-One (Client + Server)
  norains client <命令...>    以客户端角色运行（等同 norain）
  norains server <命令...>    以服务端角色运行（等同 norain-server）
  norains both start [--server-home DIR] [--client-home DIR] [--host IP] [--server-port PORT] [--client-port PORT] [--dry-run] [--json]
                                单进程同时运行独立隔离的 S 与 C 节点（Ctrl+C 优雅退出）
  norains install [--mode offline|online] [--url HTTPS --sha256 HEX] [--dir DIR] [--no-env] [--autostart] [--dry-run]
  norains uninstall [--dir DIR] [--no-env] [--dry-run]
  norains version | help`

func main() {
	os.Exit(run(os.Args[1:]))
}

func run(args []string) int {
	if len(args) == 0 {
		return showAIOInfo(false, false)
	}
	action := strings.ToLower(args[0])
	switch action {
	case "help", "--help", "-h":
		return showAIOInfo(false, slices.Contains(args, "--json"))
	case "version", "--version":
		return showAIOInfo(true, slices.Contains(args, "--json"))
	case "client", "c":
		return app.Run("C1", args[1:])
	case "server", "s":
		return app.Run("S1", args[1:])
	case "install", "uninstall":
		return runAIOInstall(action, args[1:])
	case "both":
		return runBoth(args[1:])
	default:
		// Fallback to client command group for convenience
		return app.Run("C1", args)
	}
}

func showAIOInfo(showVersion, compact bool) int {
	if !showVersion && !compact {
		fmt.Println(aioHelp)
		return 0
	}
	out := map[string]any{"help": aioHelp}
	if showVersion {
		out = map[string]any{
			"version": app.Version,
			"go":      runtime.Version(),
			"os":      runtime.GOOS,
			"arch":    runtime.GOARCH,
			"role":    "S+C",
			"binary":  "norains",
		}
	}
	enc := json.NewEncoder(os.Stdout)
	if !compact {
		enc.SetIndent("", "  ")
	}
	if err := enc.Encode(out); err != nil {
		return 4
	}
	return 0
}

func invalidArgument() int {
	fmt.Fprintln(os.Stderr, `{"error":"INVALID_ARGUMENT"}`)
	return 2
}

// Reject a missing value before it can consume a flag such as --dry-run.
func parseAIOOptions(args, valueKeys, extraFlags []string) (map[string]string, map[string]bool, bool) {
	opts := map[string]string{}
	flags := map[string]bool{}
	for i := 0; i < len(args); i++ {
		key := args[i]
		if key == "-h" {
			key = "--help"
		}
		if slices.Contains(valueKeys, key) {
			if i+1 >= len(args) || opts[key] != "" || strings.HasPrefix(args[i+1], "-") || strings.TrimSpace(args[i+1]) == "" {
				return nil, nil, false
			}
			i++
			opts[key] = args[i]
			continue
		}
		if flags[key] || !(key == "--dry-run" || key == "--json" || key == "--help" || key == "--version" || slices.Contains(extraFlags, key)) {
			return nil, nil, false
		}
		flags[key] = true
	}
	return opts, flags, true
}

func runAIOInstall(action string, args []string) int {
	opts, flags, ok := parseAIOOptions(args, []string{"--mode", "--url", "--sha256", "--dir", "--home"}, []string{"--no-env", "--autostart"})
	if !ok {
		return invalidArgument()
	}
	if flags["--help"] || flags["--version"] {
		return showAIOInfo(!flags["--help"], flags["--json"])
	}
	iOpt := platform.InstallOptions{
		BinaryName:     "norains",
		Mode:           opts["--mode"],
		DownloadURL:    opts["--url"],
		ExpectedSHA256: opts["--sha256"],
		InstallDir:     opts["--dir"],
		DryRun:         flags["--dry-run"],
		SkipPath:       flags["--no-env"],
	}
	var res platform.InstallResult
	var err error
	switch action {
	case "install":
		res, err = platform.Install(iOpt)
	case "uninstall":
		res, err = platform.Uninstall(iOpt)
	default:
		return invalidArgument()
	}
	if err != nil {
		fmt.Fprintf(os.Stderr, `{"error":%q}`+"\n", err.Error())
		return 4
	}
	out := map[string]any{"install": res}
	if action == "install" && flags["--autostart"] {
		aRes, aErr := platform.EnableAutostart(platform.AutostartOptions{
			BinaryName: "norains",
			BinaryPath: res.TargetPath,
			HomeDir:    opts["--home"],
			DryRun:     flags["--dry-run"],
		})
		if aErr != nil {
			fmt.Fprintf(os.Stderr, `{"error":%q}`+"\n", aErr.Error())
			return 4
		}
		out["autostart"] = aRes
	}
	if action == "uninstall" {
		if aRes, aErr := platform.DisableAutostart(platform.AutostartOptions{
			BinaryName: "norains",
			DryRun:     flags["--dry-run"],
		}); aErr == nil {
			out["autostart"] = aRes
		}
	}
	enc := json.NewEncoder(os.Stdout)
	if !flags["--json"] {
		enc.SetIndent("", "  ")
	}
	_ = enc.Encode(out)
	return 0
}

func runBoth(args []string) int {
	if len(args) > 0 && (args[0] == "--help" || args[0] == "-h" || args[0] == "--version") {
		return run(args)
	}
	if len(args) == 0 || args[0] != "start" {
		fmt.Fprintln(os.Stderr, `{"error":"INVALID_ARGUMENT","hint":"用法: norains both start [--server-home DIR] [--client-home DIR]"}`)
		return 2
	}
	opts, flags, ok := parseAIOOptions(args[1:], []string{"--server-home", "--client-home", "--host", "--server-port", "--client-port"}, nil)
	if !ok {
		return invalidArgument()
	}
	if flags["--help"] || flags["--version"] {
		return showAIOInfo(!flags["--help"], flags["--json"])
	}
	sHome, cHome, bindHost := opts["--server-home"], opts["--client-home"], opts["--host"]
	if sHome == "" {
		sHome = filepath.Join(".lab", "S1")
	}
	if cHome == "" {
		cHome = filepath.Join(".lab", "C1")
	}
	if bindHost == "" {
		bindHost = nrp.Host
	}
	sPort, cPort := -1, -1
	for key, dst := range map[string]*int{"--server-port": &sPort, "--client-port": &cPort} {
		if raw := opts[key]; raw != "" {
			p, err := strconv.Atoi(raw)
			if err != nil || p < 0 || p > 65535 {
				return invalidArgument()
			}
			*dst = p
		}
	}
	if flags["--dry-run"] {
		enc := json.NewEncoder(os.Stdout)
		if !flags["--json"] {
			enc.SetIndent("", "  ")
		}
		preview := map[string]any{
			"applied":     false,
			"mode":        "both",
			"host":        bindHost,
			"server_home": sHome,
			"client_home": cHome,
			"network_io":  false,
		}
		if sPort >= 0 {
			preview["server_port"] = sPort
		}
		if cPort >= 0 {
			preview["client_port"] = cPort
		}
		if err := enc.Encode(preview); err != nil {
			return 4
		}
		return 0
	}
	sNode, err := nrp.Load(sHome)
	if err != nil {
		fmt.Fprintf(os.Stderr, `{"error":%q,"home":%q}`+"\n", err.Error(), sHome)
		return 4
	}
	cNode, err := nrp.Load(cHome)
	if err != nil {
		fmt.Fprintf(os.Stderr, `{"error":%q,"home":%q}`+"\n", err.Error(), cHome)
		return 4
	}
	sigCtx, stopSig := signal.NotifyContext(context.Background(), os.Interrupt)
	defer stopSig()
	ctx, cancel := context.WithCancel(sigCtx)
	defer cancel()

	type roleResult struct {
		role string
		err  error
	}
	results := make(chan roleResult, 2)
	go func() {
		err := nrp.ServeHost(ctx, sNode, bindHost, sPort, func(a nrp.Address) {
			fmt.Fprintf(os.Stderr, "[norains] Server %s listening on %s:%d\n", a.Device, a.Host, a.Port)
		})
		cancel()
		results <- roleResult{role: "server", err: err}
	}()
	go func() {
		err := nrp.ServeHost(ctx, cNode, bindHost, cPort, func(a nrp.Address) {
			fmt.Fprintf(os.Stderr, "[norains] Client %s listening on %s:%d\n", a.Device, a.Host, a.Port)
		})
		cancel()
		results <- roleResult{role: "client", err: err}
	}()

	const shutdownTimeout = 5 * time.Second
	exitCode := 0
	first := <-results
	if first.err != nil {
		fmt.Fprintf(os.Stderr, "[norains] %s exited with error: %v\n", first.role, first.err)
		exitCode = 4
	} else if sigCtx.Err() == nil {
		fmt.Fprintf(os.Stderr, "[norains] %s exited unexpectedly\n", first.role)
		exitCode = 4
	}
	cancel()

	timer := time.NewTimer(shutdownTimeout)
	defer timer.Stop()
	select {
	case second := <-results:
		if second.err != nil {
			fmt.Fprintf(os.Stderr, "[norains] %s exited with error: %v\n", second.role, second.err)
			exitCode = 4
		}
	case <-timer.C:
		fmt.Fprintf(os.Stderr, "[norains] timed out waiting for peer role to shut down after %s\n", shutdownTimeout)
		exitCode = 4
	}
	if exitCode == 0 && flags["--json"] {
		fmt.Fprintln(os.Stdout, `{"mode":"both","state":"stopped"}`)
	}
	return exitCode
}
