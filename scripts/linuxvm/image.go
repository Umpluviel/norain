//go:build !norain_guest

package main

import (
	"archive/tar"
	"compress/gzip"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path"
	"path/filepath"
)

func fileHash(name string) (string, error) {
	f, err := os.Open(name)
	if err != nil {
		return "", err
	}
	defer f.Close()
	h := sha256.New()
	if _, err := io.Copy(h, f); err != nil {
		return "", err
	}
	return fmt.Sprintf("%x", h.Sum(nil)), nil
}

// Keep only the declared files and use their exact bytes from the release.
func releaseFiles(archive string, plan *manifest) (map[string][]byte, error) {
	files := make(map[string][]byte)
	for _, b := range plan.Binaries {
		files["dist/linux-amd64/"+b.Name] = nil
	}
	for _, cfg := range plan.Configs {
		files["configs/"+cfg+".toml"] = nil
	}
	files["configs/server.toml"] = nil
	files["docs/config-schema.json"] = nil
	f, err := os.Open(archive)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	gz, err := gzip.NewReader(f)
	if err != nil {
		return nil, err
	}
	defer gz.Close()
	tr := tar.NewReader(gz)
	for {
		h, err := tr.Next()
		if err == io.EOF {
			break
		}
		if err != nil {
			return nil, err
		}
		prev, ok := files[h.Name]
		if !ok {
			continue
		}
		if prev != nil || h.Typeflag != tar.TypeReg || h.Size <= 0 || h.Size > 128<<20 {
			return nil, fmt.Errorf("invalid or duplicate release file %s", h.Name)
		}
		files[h.Name], err = io.ReadAll(tr)
		if err != nil {
			return nil, err
		}
	}
	if _, err := io.Copy(io.Discard, gz); err != nil {
		return nil, err
	}
	for name, data := range files {
		if data == nil {
			return nil, fmt.Errorf("missing release file %s", name)
		}
	}
	for i, b := range plan.Binaries {
		name := "dist/linux-amd64/" + b.Name
		hash, err := fileHash(name)
		if err != nil {
			return nil, err
		}
		if hash != fmt.Sprintf("%x", sha256.Sum256(files[name])) {
			return nil, fmt.Errorf("release checksum mismatch %s", name)
		}
		plan.Binaries[i].SHA256 = hash
	}
	return files, nil
}

// Linux initramfs newc records align the header plus NUL-terminated name
// and the content separately to four bytes. Stop writing on the first error.
type cpio struct {
	out    io.Writer
	serial int
	dirs   map[string]bool
	err    error
}

func (c *cpio) entry(name string, mode, major, minor int, data []byte) {
	if c.err != nil {
		return
	}
	c.serial++
	header := fmt.Sprintf("070701%08x%08x%08x%08x%08x%08x%08x%08x%08x%08x%08x%08x%08x%s\x00",
		c.serial, mode, 0, 0, 1, 0, len(data), 0, 0, major, minor, len(name)+1, 0, name)
	padding := []byte{0, 0, 0}
	for _, piece := range [][]byte{[]byte(header), padding[:-len(header)&3], data, padding[:-len(data)&3]} {
		if _, c.err = c.out.Write(piece); c.err != nil {
			return
		}
	}
}

func (c *cpio) directory(dir string) {
	if dir == "." || c.dirs[dir] {
		return
	}
	c.directory(path.Dir(dir))
	c.entry(dir, 040755, 0, 0, nil)
	c.dirs[dir] = true
}

func (c *cpio) executable(name, src string) {
	if c.err != nil {
		return
	}
	data, err := os.ReadFile(src)
	if err != nil {
		c.err = err
		return
	}
	c.entry(name, 0100755, 0, 0, data)
}

func writeImage(out io.Writer, build string, plan manifest, files map[string][]byte) error {
	raw, err := json.Marshal(plan)
	if err != nil {
		return err
	}
	gz, err := gzip.NewWriterLevel(out, gzip.BestSpeed)
	if err != nil {
		return err
	}
	c := cpio{out: gz, dirs: make(map[string]bool)}
	for _, dir := range []string{"dev", "proc", "tmp", "configs"} {
		c.directory(dir)
	}
	c.entry("dev/console", 020600, 5, 1, nil)
	c.entry("dev/null", 020666, 1, 3, nil)
	c.entry("dev/urandom", 020666, 1, 9, nil)
	c.entry("manifest.json", 0100644, 0, 0, raw)
	c.executable("init", filepath.Join(build, "init"))
	for _, pkg := range plan.Packages {
		c.directory(pkg)
		name := suiteFile(pkg)
		c.executable(name, filepath.Join(build, filepath.FromSlash(name)))
	}
	for _, b := range plan.Binaries {
		c.entry(b.Name, 0100755, 0, 0, files["dist/linux-amd64/"+b.Name])
	}
	configs := plan.Configs
	if len(configs) > 0 {
		configs = append(configs, "server")
		c.directory("docs")
		c.entry("docs/config-schema.json", 0100644, 0, 0, files["docs/config-schema.json"])
	}
	for _, cfg := range configs {
		name := "configs/" + cfg + ".toml"
		c.entry(name, 0100644, 0, 0, files[name])
	}
	c.entry("TRAILER!!!", 0, 0, 0, nil)
	return errors.Join(c.err, gz.Close())
}
