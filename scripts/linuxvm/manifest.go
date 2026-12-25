package main

import "path"

// One manifest supplies the image builder, PID 1 and serial log verifier.
type manifest struct {
	SetupOnly bool     `json:"setup_only,omitempty"`
	CrossID   string   `json:"cross_id,omitempty"`
	Binaries  []binary `json:"binaries"`
	Configs   []string `json:"configs"`
	Packages  []string `json:"packages"` // module-relative paths, "." for root
}

func setupManifest() manifest {
	return manifest{SetupOnly: true, Packages: []string{"cmd/setup", "internal/platform", "cmd/package"}}
}

func (m manifest) imageName() string {
	if m.SetupOnly {
		return "setup.cpio.gz"
	}
	return "test.cpio.gz"
}

type binary struct {
	Name   string `json:"name"`
	Role   string `json:"role"`
	SHA256 string `json:"sha256"`
}

func (b binary) roles() []string {
	if b.Role == "desktop" {
		return nil
	}
	if b.Role == "S+C" {
		return []string{"C", "S"}
	}
	return []string{b.Role}
}

func suiteFile(pkg string) string { return path.Join(pkg, "suite.test") }
