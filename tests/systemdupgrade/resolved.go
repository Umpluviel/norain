//go:build !systemdguest

package main

import (
	"archive/tar"
	"compress/gzip"
	"io"
	"os"
	"os/exec"
	"path/filepath"
)

var resolvedPackages = []struct{ name, file, hash string }{
	{"iproute2", "pool/main/i/iproute2/iproute2_6.1.0-3_amd64.deb", "1204b29e916e836267096d0b9d778106752f821ebde0d281539008b4386d9070"},
	{"libbpf1", "pool/main/libb/libbpf/libbpf1_1.1.2-0+deb12u1_amd64.deb", "5e7505ef77ebc84ad0203411e4afdeb8a98f40fb7f78f013aa4dd8710e49f8ed"},
	{"libmnl0", "pool/main/libm/libmnl/libmnl0_1.0.4-3_amd64.deb", "4581f42e3373cb72f9ea4e88163b17873afca614a6c6f54637e95aa75983ea7c"},
	{"libelf1", "pool/main/e/elfutils/libelf1_0.188-2.1_amd64.deb", "619add379c606b3ac6c1a175853b918e6939598a83d8ebadf3bdfd50d10b3c8c"},
	{"zlib1g", "pool/main/z/zlib/zlib1g_1.2.13.dfsg-1_amd64.deb", "d7dd1d1411fedf27f5e27650a6eff20ef294077b568f4c8c5e51466dc7c08ce4"},
	{"libbsd0", "pool/main/libb/libbsd/libbsd0_0.11.7-2_amd64.deb", "bb31cc8b40f962a85b2cec970f7f79cc704a1ae4bad24257a822055404b2c60b"},
	{"libmd0", "pool/main/libm/libmd/libmd0_1.0.4-2_amd64.deb", "03539fd30c509e27101d13a56e52eda9062bdf1aefe337c07ab56def25a13eab"},
	{"systemd-resolved", "pool/main/s/systemd/systemd-resolved_252.39-1~deb12u2_amd64.deb", "40c94e9ce1a1f77806eeccfaf701392acb60df51412be9e8f124f5ebf4443335"},
}

// Resolve only in the no-NIC guest. The kernel modules come from the matching
// Alpine netboot archive and are verified after SquashFS extraction as well.
func (img *image) modules(tools, work string) {
	file, e := os.Open(filepath.Join(tools, "alpine-netboot-3.25.1-x86_64.tar.gz"))
	must(e)
	defer file.Close()
	gz, e := gzip.NewReader(file)
	must(e)
	defer gz.Close()
	tr := tar.NewReader(gz)
	for {
		entry, e := tr.Next()
		must(e)
		if entry.Name != "boot/modloop-virt" {
			continue
		}
		data, e := io.ReadAll(io.LimitReader(tr, 32<<20))
		must(e)
		require(digest(data) == "dea332e048c325f0e5318a020740f0f169b6551e91beb742f6da1447cd2ac1bc", "unexpected Alpine modules")
		raw := filepath.Join(work, "modloop")
		must(os.WriteFile(raw, data, 0600))
		for _, mod := range []struct{ name, sha string }{
			{"tun.ko", "476a63dbdea81861c6d02df70cd069fabbd792d75c87381aa344f5684566a223"},
			{"veth.ko", "c692e13fd32165f52813eb4d2e32ae19a81511d0fd7e8a2f12de1c55eba55fdb"},
		} {
			out, e := exec.Command(filepath.Join(tools, "7zip", "7z.exe"), "e", "-so", raw, "modules\\7.3.9-0-virt\\kernel\\drivers\\net\\"+mod.name).Output()
			must(e)
			require(digest(out) == mod.sha, "unexpected "+mod.name)
			img.record(mod.name, 0100400, 0, 0, out)
		}
		return
	}
}
