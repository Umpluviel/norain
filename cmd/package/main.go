package main

import (
	"archive/tar"
	"archive/zip"
	"bytes"
	"compress/gzip"
	"crypto/sha256"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"norain.local/norain/internal/app"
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
			b[filepath.ToSlash(name)] = read(name)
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

func main() {
	var schema bytes.Buffer
	if app.Render(&schema, "C1", []string{"config", "schema", "--json"}) != 0 {
		panic("schema failed")
	}
	if !bytes.Equal(bytes.TrimSpace(schema.Bytes()), bytes.TrimSpace(read("docs/config-schema.json"))) {
		panic("config schema differs from CLI")
	}
	packages := bundle{}
	common := []string{"configs", "licenses", "docs/使用说明书.md", "docs/优化路线图.md", "docs/第一阶段.md", "docs/第二阶段.md", "docs/五阶段计划.md", "docs/NRP.md", "docs/config-schema.json", "internal/app/protocols.json", "go.sum"}
	src := bundle{}
	src.add(common...)
	src.add("cmd", "internal", "sdk", "vendor", "go.mod", "demo", "examples", "scripts/linuxvm",
		"scripts/verify.ps1", "README.md", "docs/本机调试指南.md", "docs/调试与测速功能设计.md", "docs/整改复核与修复清单.md",
		"docs/验收报告.md", ".github/workflows/go.yml", "dist/SHA256SUMS")
	packages["norain-phase2-source.zip"] = src.pack(false)
	all := bundle{}
	for _, platform := range []string{"windows", "linux"} {
		files := bundle{}
		files.add(common...)
		ext, suffix := ".zip", ".exe"
		if platform == "linux" {
			ext, suffix = ".tar.gz", ""
		}
		for _, name := range []string{"norain", "norain-server", "norains"} {
			path := "dist/" + platform + "-amd64/" + name + suffix
			files[path] = read(path)
			all[path] = files[path]
		}
		files["SHA256SUMS"] = files.checksums()
		packages["norain-phase2-"+platform+"-amd64"+ext] = files.pack(platform == "linux")
	}
	expected := strings.Fields(string(read("dist/SHA256SUMS")))
	if len(expected) != 12 {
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
	must(os.WriteFile("dist/phase2-checksums.txt", packages.checksums(), 0644))
}
