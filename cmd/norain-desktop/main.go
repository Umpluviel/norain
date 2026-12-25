// Command norain-desktop opens the native client without starting a web server.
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
)

func run(args []string, out io.Writer) error {
	fs := flag.NewFlagSet("norain-desktop", flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	home := fs.String("home", filepath.Join(".lab", "C1"), "client identity directory")
	config := fs.String("config", "", "optional routing file")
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
		}
		if *structured {
			return json.NewEncoder(out).Encode(result)
		}
		_, err := fmt.Fprintf(out, "Norain Desktop %s  %s/%s  %s\n", app.Version, runtime.GOOS, runtime.GOARCH, desktop.Backend)
		return err
	}
	return desktop.Run(*home, *config)
}
func main() {
	if err := run(os.Args[1:], os.Stdout); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}
