package main

import (
	"crypto/sha256"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
)

func main() {
	var sums strings.Builder
	fmt.Println(runtime.Version())
	for _, platform := range []string{"windows", "linux"} {
		dir := filepath.Join("dist", platform+"-amd64")
		if err := os.MkdirAll(dir, 0755); err != nil {
			panic(err)
		}
		for _, name := range []string{"norain", "norain-server", "norains"} {
			path := filepath.Join(dir, name)
			if platform == "windows" {
				path += ".exe"
			}
			cmd := exec.Command("go", "build", "-mod=vendor", "-trimpath", "-buildvcs=false", "-o", path, "./cmd/"+name)
			cmd.Env = append(os.Environ(), "GOOS="+platform, "GOARCH=amd64", "CGO_ENABLED=0", "GOPROXY=off", "GOTOOLCHAIN=local", "GOWORK=off")
			cmd.Stdout = os.Stdout
			cmd.Stderr = os.Stderr
			if err := cmd.Run(); err != nil {
				panic(err)
			}
			data, err := os.ReadFile(path)
			if err != nil {
				panic(err)
			}
			fmt.Fprintf(&sums, "%x  %s\n", sha256.Sum256(data), filepath.ToSlash(path))
			fmt.Println(path)
		}
	}
	if err := os.WriteFile("dist/SHA256SUMS", []byte(sums.String()), 0644); err != nil {
		panic(err)
	}
}
