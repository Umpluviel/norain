// Command norain-desktop opens the native client without starting a web server.
//
//go:generate go run icon_generate.go
//go:generate x86_64-w64-mingw32-windres -i icon.rc -o resources_windows_amd64.syso -O coff
package main

import (
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"runtime"

	"norain.local/norain/internal/app"
	"norain.local/norain/internal/desktop"
	"norain.local/norain/internal/platform"
)

func run(args []string, out io.Writer) error {
	fs := flag.NewFlagSet("norain-desktop", flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	home := fs.String("home", filepath.Join(".lab", "C1"), "client identity directory")
	config := fs.String("config", "", "optional routing file")
	iface := fs.String("bind-interface", "", "prefill NRP TCP outbound adapter")
	peer := fs.String("public-peer", "", "prefill explicit public exit DEVICE@IP:PORT")
	listen := fs.String("listen", "", "prefill loopback proxy port; 0 is automatic")
	version := fs.Bool("version", false, "version")
	dry := fs.Bool("dry-run", false, "preview without launching")
	structured := fs.Bool("json", false, "structured output")
	if err := fs.Parse(args); err != nil || fs.NArg() != 0 || *home == "" {
		return fmt.Errorf("用法  norain-desktop [--home DIR] [--config FILE] [--dry-run | --version] [--json]")
	}
	if *version || *dry {
		result := map[string]any{"version": app.Version, "os": runtime.GOOS, "arch": runtime.GOARCH, "role": "desktop"}
		if *dry {
			result["applied"] = false
			result["network_io"] = false
			result["open_browser"] = false
			result["backend"] = desktop.Backend
			result["outbound_interface"] = *iface
			result["public_peer"] = *peer
			result["listen"] = *listen
		}
		if *structured {
			return json.NewEncoder(out).Encode(result)
		}
		_, err := fmt.Fprintf(out, "Norain Desktop %s  %s/%s  %s\n", app.Version, runtime.GOOS, runtime.GOARCH, desktop.Backend)
		return err
	}
	return desktop.RunWithOptions(*home, *config, desktop.LaunchOptions{OutboundInterface: *iface, PublicPeer: *peer, Listen: *listen})
}
func main() {
	if platform.ProxyGuardMain(os.Args[1:]) {
		return
	}
	if err := run(os.Args[1:], os.Stdout); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}
