//go:build !tunguardguest

package main

import (
	"archive/tar"
	"bytes"
	"io"
	"os/exec"
	"path"
	"path/filepath"
)

// Debian 12.15 amd64 package hashes pinned from the signed Bookworm
// main/binary-amd64/Packages.xz (sha256 9e0b5aabb2465b3d2e7a7fe27f9913846277833f7a2826e7767acccff5b588c5).
// Accept only the named ELF files. Do not run maintainer scripts or extract
// any package paths on the host. The guest uses the original ip binary.
func (c *cpio) iproute(seven, debs string) {
	c.add("lib64", 040755, 0, 0, nil)
	packages := []struct{ pkg, digest, source, dest string }{
		{"iproute2", "1204b29e916e836267096d0b9d778106752f821ebde0d281539008b4386d9070", "ip", "bin/ip"},
		{"libbpf1", "5e7505ef77ebc84ad0203411e4afdeb8a98f40fb7f78f013aa4dd8710e49f8ed", "libbpf.so.1.1.2", "lib/libbpf.so.1"},
		{"libmnl0", "4581f42e3373cb72f9ea4e88163b17873afca614a6c6f54637e95aa75983ea7c", "libmnl.so.0.2.0", "lib/libmnl.so.0"},
		{"libcap2", "8d684c673e7483802a5c447834b0df6fce006eb3a7109e1be412f5ad425bb24f", "libcap.so.2.66", "lib/libcap.so.2"},
		{"libelf1", "619add379c606b3ac6c1a175853b918e6939598a83d8ebadf3bdfd50d10b3c8c", "libelf-0.188.so", "lib/libelf.so.1"},
		{"zlib1g", "d7dd1d1411fedf27f5e27650a6eff20ef294077b568f4c8c5e51466dc7c08ce4", "libz.so.1.2.13", "lib/libz.so.1"},
		{"libbsd0", "bb31cc8b40f962a85b2cec970f7f79cc704a1ae4bad24257a822055404b2c60b", "libbsd.so.0.11.7", "lib/libbsd.so.0"},
		{"libmd0", "03539fd30c509e27101d13a56e52eda9062bdf1aefe337c07ab56def25a13eab", "libmd.so.0.0.5", "lib/libmd.so.0"},
		{"libc6", "ba4f88f73dbc3ae9055f3c20f4523bfdbaf1ad13ff95e258924f77d20b4fbedf", "libc.so.6", "lib/libc.so.6"},
		{"libc6", "ba4f88f73dbc3ae9055f3c20f4523bfdbaf1ad13ff95e258924f77d20b4fbedf", "ld-linux-x86-64.so.2", "lib64/ld-linux-x86-64.so.2"},
	}
	for _, p := range packages {
		deb := checked(read(filepath.Join(debs, p.pkg+".deb")), p.digest)
		// The last ar member in these exact packages is data.tar.xz.
		off := bytes.Index(deb, []byte("data.tar.xz "))
		if off < 0 {
			panic("missing data.tar.xz in " + p.pkg)
		}
		cmd := exec.Command(seven, "x", "-txz", "-si", "-so")
		cmd.Stdin = bytes.NewReader(deb[off+60:])
		raw, e := cmd.Output()
		must(e)
		tr := tar.NewReader(bytes.NewReader(raw))
		for {
			h, e := tr.Next()
			must(e)
			if h.Typeflag != tar.TypeReg || path.Base(h.Name) != p.source {
				continue
			}
			data, e := io.ReadAll(tr)
			must(e)
			c.add(p.dest, 0100755, 0, 0, data)
			break
		}
	}
}
