package main

import (
	"archive/tar"
	"archive/zip"
	"bytes"
	"compress/gzip"
	"crypto/sha256"
	"flag"
	"fmt"
	"io/fs"
	"maps"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"norain.local/norain/internal/version"
)

type bundle map[string][]byte

func must(err error) {
	if err != nil {
		panic(err)
	}
}
func read(path string) []byte { data, err := os.ReadFile(path); must(err); return data }
func (b bundle) add(paths ...string) {
	for _, path := range paths {
		must(filepath.WalkDir(path, func(name string, d fs.DirEntry, err error) error {
			if err != nil {
				return err
			}
			if d.IsDir() {
				if d.Name() == "__pycache__" {
					return fs.SkipDir
				}
				return nil
			}
			switch strings.ToLower(filepath.Ext(name)) {
			case ".py", ".pyw", ".pyc", ".pyo", ".whl":
				return fmt.Errorf("unexpected non-Go tooling in release: %s", name)
			}
			if !d.Type().IsRegular() || strings.HasSuffix(name, ".key") {
				return fmt.Errorf("unexpected input %s", name)
			}
			entry := filepath.ToSlash(name)
			// Setup embeds local archives and binaries only for tagged installer builds.
			if strings.HasPrefix(entry, "cmd/setup/") {
				switch strings.ToLower(filepath.Ext(entry)) {
				case ".go", ".md":
				default:
					return nil
				}
			}
			b[entry] = read(name)
			return nil
		}))
	}
}
func (b bundle) names() []string {
	names := make([]string, 0, len(b))
	for k := range b {
		names = append(names, k)
	}
	slices.Sort(names)
	return names
}
func (b bundle) checksums() []byte {
	var out bytes.Buffer
	for _, name := range b.names() {
		fmt.Fprintf(&out, "%x  %s\n", sha256.Sum256(b[name]), name)
	}
	return out.Bytes()
}
func (b bundle) pack(linux bool) []byte {
	var buf bytes.Buffer
	if linux {
		gz := gzip.NewWriter(&buf)
		tw := tar.NewWriter(gz)
		for _, name := range b.names() {
			mode := int64(0644)
			if strings.HasPrefix(name, "dist/linux-amd64/") {
				mode = 0755
			}
			must(tw.WriteHeader(&tar.Header{Name: name, Size: int64(len(b[name])), Mode: mode}))
			_, err := tw.Write(b[name])
			must(err)
		}
		must(tw.Close())
		must(gz.Close())
	} else {
		zw := zip.NewWriter(&buf)
		for _, name := range b.names() {
			header := zip.FileHeader{Name: name, Method: zip.Deflate}
			header.SetModTime(time.Date(2000, 1, 1, 0, 0, 0, 0, time.UTC))
			w, err := zw.CreateHeader(&header)
			must(err)
			_, err = w.Write(b[name])
			must(err)
		}
		must(zw.Close())
	}
	return buf.Bytes()
}

func (b bundle) addSprintDocs() {
	paths, err := filepath.Glob("docs/sprint/*.md")
	must(err)
	for _, name := range paths {
		info, err := os.Lstat(name)
		must(err)
		if !info.Mode().IsRegular() {
			panic("unexpected sprint document: " + name)
		}
		b.add(name)
	}
}

func sourceBundle(common bundle) bundle {
	src := maps.Clone(common)
	src.add("cmd", "internal", "sdk", "vendor", "go.mod", "demo", "examples", "scripts/linuxvm", "scripts/tunvm",
		"scripts/verify.ps1", "scripts/sprint-core.ps1", "scripts/sprint-core.md", "README.md", ".github/workflows/go.yml")
	for _, path := range []string{"scripts/hy2interop/peer.go.txt", "scripts/hy2interop/peer.mod.txt", "scripts/hy2interop/peer.sum.txt", "scripts/hy2interop/README.md",
		"scripts/desktopvm/main.go", "scripts/desktopvm/packages.go", "scripts/desktopvm/capture_linux.go", "scripts/desktopvm/README.md"} {
		if info, err := os.Lstat(path); err == nil {
			if !info.Mode().IsRegular() {
				panic("unexpected verification input: " + path)
			}
			src.add(path)
		} else if !os.IsNotExist(err) {
			panic(err)
		}
	}
	return src
}

// Create a fresh tree from the same inputs as the release, before generating dist.
func (b bundle) snapshot() string {
	base := filepath.FromSlash(".norain/sprint-rc2")
	must(os.MkdirAll(base, 0700))
	run, err := os.MkdirTemp(base, "run-")
	must(err)
	for name, data := range b {
		target := filepath.Join(run, "src", filepath.FromSlash(name))
		must(os.MkdirAll(filepath.Dir(target), 0700))
		must(os.WriteFile(target, data, 0600))
	}
	must(os.WriteFile(filepath.Join(run, "inputs.sha256"), b.checksums(), 0600))
	return run
}

func main() {
	snapshot := flag.Bool("snapshot", false, "copy release inputs to a new .norain/sprint-rc2 run")
	check := flag.String("check-inputs", "", "verify release inputs against a snapshot manifest")
	flag.Parse()
	if flag.NArg() != 0 || (*snapshot && *check != "") {
		flag.Usage()
		os.Exit(2)
	}
	common := bundle{}
	common.add("configs", "licenses", "docs/总目标.md", "docs/已完成.md", "docs/未完成.md", "docs/config-schema.json", "internal/app/protocols.json", "go.sum")
	common.addSprintDocs()
	common.add("docs/norain3终极开发目标.md")
	src := sourceBundle(common)
	if *check != "" {
		if !bytes.Equal(src.checksums(), read(*check)) {
			panic("release inputs changed after snapshot")
		}
		return
	}
	if *snapshot {
		fmt.Println(src.snapshot())
		return
	}
	// Keep snapshot creation independent of unfinished application changes.
	cli := exec.Command("go", "run", "-mod=vendor", "-trimpath", "./cmd/norain", "config", "schema", "--json")
	cli.Env = append(os.Environ(), "GOPROXY=off", "GOTOOLCHAIN=local", "GOWORK=off", "CGO_ENABLED=0")
	cli.Stderr = os.Stderr
	schema, err := cli.Output()
	must(err)
	if !bytes.Equal(bytes.TrimSpace(schema), bytes.TrimSpace(read("docs/config-schema.json"))) {
		panic("config schema differs from CLI")
	}
	packages := bundle{}
	common["README.md"] = src["docs/sprint/three-goals.md"]
	src.add("dist/SHA256SUMS")
	packages[version.Prefix+"source.zip"] = src.pack(false)
	all := bundle{}
	for _, platform := range []string{"windows", "linux"} {
		files := maps.Clone(common)
		ext, suffix := ".zip", ".exe"
		if platform == "linux" {
			ext, suffix = ".tar.gz", ""
		}
		for _, name := range version.Programs() {
			path := "dist/" + platform + "-amd64/" + name + suffix
			files[path] = read(path)
			all[path] = files[path]
		}
		files["SHA256SUMS"] = files.checksums()
		packages[version.Prefix+platform+"-amd64"+ext] = files.pack(platform == "linux")
	}
	expected := strings.Fields(string(read("dist/SHA256SUMS")))
	if len(expected) != 4*len(version.Programs()) {
		panic("missing binary hashes")
	}
	for i := 0; i < len(expected); i += 2 {
		name := expected[i+1]
		if _, ok := all[name]; !ok || expected[i] != fmt.Sprintf("%x", sha256.Sum256(all[name])) {
			panic("binary checksum mismatch")
		}
		delete(all, name)
	}
	for _, name := range packages.names() {
		must(os.WriteFile(filepath.Join("dist", name), packages[name], 0644))
	}
	must(os.WriteFile("dist/rc2-checksums.txt", packages.checksums(), 0644))
	buildInstallers(src, packages)
}
