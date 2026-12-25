package main

import (
	"bytes"
	"crypto/sha256"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"

	"norain.local/norain/internal/version"
)

// Build from the source allowlist, never from an existing cmd/setup payload.
// Keep the package import path stable across independent builds.
func buildInstallers(src, packages bundle) {
	dir, err := os.MkdirTemp("", "norain-setup-")
	must(err)
	defer os.RemoveAll(dir)
	var licenses []string
	for _, name := range src.names() {
		if strings.HasPrefix(name, "licenses/") {
			file := strings.TrimPrefix(name, "licenses/")
			if strings.ContainsAny(file, "/, \t\r\n") || !strings.HasSuffix(file, ".txt") {
				panic("invalid license name: " + file)
			}
			licenses = append(licenses, file)
		}
		if name != "go.mod" && name != "go.sum" && !strings.HasPrefix(name, "cmd/setup/") && !strings.HasPrefix(name, "internal/") && !strings.HasPrefix(name, "vendor/") && !strings.HasPrefix(name, "sdk/") {
			continue
		}
		file := filepath.Join(dir, filepath.FromSlash(name))
		must(os.MkdirAll(filepath.Dir(file), 0700))
		must(os.WriteFile(file, src[name], 0600))
	}
	if len(licenses) == 0 {
		panic("no bundled licenses")
	}
	result := bundle{}
	for _, platform := range []string{"windows", "linux"} {
		base := version.Prefix + platform + "-amd64"
		ext, installer, flags := ".tar.gz", base+".run", "-s -w"
		build := func(tag, output, options string) {
			cmd := exec.Command("go", "build", "-mod=vendor", "-trimpath", "-buildvcs=false", "-tags="+tag, "-ldflags", options, "-o", output, "./cmd/setup")
			cmd.Dir = dir
			cmd.Env = append(os.Environ(), "GOOS="+platform, "GOARCH=amd64", "CGO_ENABLED=0", "GOPROXY=off", "GOTOOLCHAIN=local", "GOWORK=off")
			cmd.Stderr = os.Stderr
			must(cmd.Run())
		}
		if platform == "windows" {
			ext, installer, flags = ".zip", base+"-setup.exe", flags+" -H=windowsgui"
			build("norain_settings", "cmd/setup/settings.bin", flags)
		}
		archive := packages[base+ext]
		if len(archive) == 0 {
			panic("missing payload for " + platform)
		}
		must(os.WriteFile(filepath.Join(dir, "cmd", "setup", "payload.bin"), archive, 0600))
		pin := fmt.Sprintf("%x", sha256.Sum256(archive))
		build("norain_setup", installer, flags+" -X main.payloadSHA256="+pin+" -X main.licenseList="+strings.Join(licenses, ","))
		image := read(filepath.Join(dir, installer))
		if !bytes.Contains(image, archive) || !bytes.Contains(image, []byte(pin)) {
			panic("unverified embedded payload: " + installer)
		}
		result[installer] = image
		must(os.WriteFile(filepath.Join("dist", installer), image, 0755))
	}
	must(os.WriteFile("dist/installer-checksums.txt", result.checksums(), 0644))
}
