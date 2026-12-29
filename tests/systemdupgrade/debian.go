//go:build !systemdguest

package main

import (
	"archive/tar"
	"bytes"
	"crypto/sha256"
	"debug/elf"
	"fmt"
	"io"
	"net/http"
	"os"
	"os/exec"
	"path"
	"path/filepath"
	"strconv"
	"strings"
	"time"
)

// Debian 12.15 bookworm release key 4D64FEC119C2029067D6E791F8D2585B8783D481.
// main/binary-amd64/Packages.xz SHA256 9e0b5aabb2465b3d2e7a7fe27f9913846277833f7a2826e7767acccff5b588c5.
// Keep the test rootfs out of the project and distribution. Only the required
// executables and their ELF dependencies go into the disposable initramfs.
var packages = []struct{ name, file, hash string }{
	{"dbus-daemon", "pool/main/d/dbus/dbus-daemon_1.14.10-1~deb12u1_amd64.deb", "d35e43de83f7df870196d292a60a56d320c47ce503bc586b30e47a192090302e"},
	{"libdbus-1-3", "pool/main/d/dbus/libdbus-1-3_1.14.10-1~deb12u1_amd64.deb", "18ee0ce5fab9f7b671e87da1e9fa18660e36e04a3402f24bdb8635e0ba1d35f6"},
	{"libexpat1", "pool/main/e/expat/libexpat1_2.5.0-1+deb12u2_amd64.deb", "2255e62fc22a86d2c544b8a3f516da9aee19383ad5742722ab4ce7f66a30dbc8"},
	{"systemd", "pool/main/s/systemd/systemd_252.39-1~deb12u2_amd64.deb", "286f879c537bfba92e59d580c075ad20ab49020244c79634656850a306dd462b"},
	{"libsystemd-shared", "pool/main/s/systemd/libsystemd-shared_252.39-1~deb12u2_amd64.deb", "01458465c816b9eb63b92241869ddb46f332b8f498cf7a5979b84ec293cfdfda"},
	{"libsystemd0", "pool/main/s/systemd/libsystemd0_252.39-1~deb12u2_amd64.deb", "013c07514a9e4933b2d5c098018695a6aa42d085dbc483ce2c094a954c8a1b0a"},
	{"libc6", "pool/main/g/glibc/libc6_2.36-9+deb12u14_amd64.deb", "ba4f88f73dbc3ae9055f3c20f4523bfdbaf1ad13ff95e258924f77d20b4fbedf"},
	{"libselinux1", "pool/main/libs/libselinux/libselinux1_3.4-1+b6_amd64.deb", "2b07f5287b9105f40158b56e4d70cc1652dac56a408f3507b4ab3d061eed425f"},
	{"libcap2", "pool/main/libc/libcap2/libcap2_2.66-4+deb12u3+b1_amd64.deb", "8d684c673e7483802a5c447834b0df6fce006eb3a7109e1be412f5ad425bb24f"},
	{"libpcre2-8-0", "pool/main/p/pcre2/libpcre2-8-0_10.42-1_amd64.deb", "030db54f4d76cdfe2bf0e8eb5f9efea0233ab3c7aa942d672c7b63b52dbaf935"},
	{"libzstd1", "pool/main/libz/libzstd/libzstd1_1.5.4+dfsg2-5_amd64.deb", "6315b5ac38b724a710fb96bf1042019398cb656718b1522279a5185ed39318fa"},
	{"libacl1", "pool/main/a/acl/libacl1_2.3.1-3_amd64.deb", "8be9df5795114bfe90e2be3d208ef47a5edd3fc7b3e20d387a597486d444e5e2"},
	{"libaudit1", "pool/main/a/audit/libaudit1_3.0.9-1_amd64.deb", "30954df4b5a7c505661ba8ae5e6ea94f5805e408899fb400783bb166eb5ff306"},
	{"libblkid1", "pool/main/u/util-linux/libblkid1_2.38.1-5+deb12u3_amd64.deb", "5a083377f29191cafcdf0f91ec124349b4a7895b531556633a136e43c6d53943"},
	{"libseccomp2", "pool/main/libs/libseccomp/libseccomp2_2.5.4-1+deb12u1_amd64.deb", "108fe67957ca7cf9ba51d801118a1b37d404bea7b6e365025cd00779e9eca38d"},
	{"libgcrypt20", "pool/main/libg/libgcrypt20/libgcrypt20_1.10.1-3+deb12u1_amd64.deb", "e7a56552139c693904a6f9712234c05fe918353273a7cbdb5e62f423ad71bb97"},
	{"liblz4-1", "pool/main/l/lz4/liblz4-1_1.9.4-1_amd64.deb", "64cde86cef1deaf828bd60297839b59710b5cd8dc50efd4f12643caaee9389d3"},
	{"liblzma5", "pool/main/x/xz-utils/liblzma5_5.4.1-1+deb12u1_amd64.deb", "f96d8876b53ec89d76a992bc199679b818cf518225a768954d9451fb556a4eb7"},
	{"libmount1", "pool/main/u/util-linux/libmount1_2.38.1-5+deb12u3_amd64.deb", "f46e2d6b006951825adde9757790b6609d7c66c7700f9b68f3db913eaac323c3"},
	{"libssl3", "pool/main/o/openssl/libssl3_3.0.20-1~deb12u2_amd64.deb", "89be24b41bff568ee6e7caf5680a3d808e80315ed92e407056ce0fa7a5bda025"},
	{"libgpg-error0", "pool/main/libg/libgpg-error/libgpg-error0_1.46-1_amd64.deb", "89944ee11d7370ce6ef46fc52f094c4a6512eff8943ec4c6ebefeae6360ceada"},
	{"libcap-ng0", "pool/main/libc/libcap-ng/libcap-ng0_0.8.3-1+b3_amd64.deb", "b4b54769c77e4a71c8b33aee4d600ba28a9994a1c6f60d55d4ebe7fc44882e07"},
	{"libpam0g", "pool/main/p/pam/libpam0g_1.5.2-6+deb12u2_amd64.deb", "a06f889caf9e97ccf04dedec0905573916bc6ec3366ade2c6ef8900047fd5cc1"},
	{"libapparmor1", "pool/main/a/apparmor/libapparmor1_3.0.8-3_amd64.deb", "4b79f49eafc2017374da9ec206b5495433eadd2b1ea078c3895c99e72825e9d3"},
	{"libcrypt1", "pool/main/libx/libxcrypt/libcrypt1_4.4.33-2_amd64.deb", "f5f60a5cdfd4e4eaa9438ade5078a57741a7a78d659fcb0c701204f523e8bd29"},
	{"libkmod2", "pool/main/k/kmod/libkmod2_30+20221128-1_amd64.deb", "af63bbbfc15fbd1f254b15c393b3b95b18b18cc81348fc1b4f1c9c34b4d672d7"},
	{"libip4tc2", "pool/main/i/iptables/libip4tc2_1.8.9-2_amd64.deb", "f2c48b367f9ec13f9aa577e7ccf81b371ce5d5fe22dddf9d7aa99f1e0bb7cfc4"},
	{"libgcc-s1", "pool/main/g/gcc-12/libgcc-s1_12.2.0-14+deb12u1_amd64.deb", "3016e62cb4b7cd8038822870601f5ed131befe942774d0f745622cc77d8a88f7"},
}

func digest(b []byte) string { return fmt.Sprintf("%x", sha256.Sum256(b)) }

func checked(file, hash string) []byte {
	raw := read(file)
	require(digest(raw) == hash, "unexpected sha256 for "+file)
	return raw
}

// Fetch is an explicit, separate preparation mode. The normal runner neither
// downloads anything nor enables a network interface on the guest.
func fetch(dir string) {
	must(os.MkdirAll(dir, 0700))
	client := http.Client{Timeout: 120 * time.Second, CheckRedirect: func(_ *http.Request, _ []*http.Request) error { return http.ErrUseLastResponse }}
	for _, pkg := range packages {
		file := filepath.Join(dir, pkg.name+".deb")
		if _, e := os.Lstat(file); e == nil {
			checked(file, pkg.hash)
			continue
		} else if !os.IsNotExist(e) {
			must(e)
		}
		fmt.Println("fetch", pkg.name)
		var raw []byte
		for _, mirror := range []string{"https://deb.debian.org/debian/", "https://ftp.debian.org/debian/"} {
			resp, err := client.Get(mirror + pkg.file)
			if err != nil {
				continue
			}
			data, err := io.ReadAll(io.LimitReader(resp.Body, 8<<20))
			resp.Body.Close()
			if err == nil && resp.StatusCode == 200 && digest(data) == pkg.hash {
				raw = data
				break
			}
		}
		require(raw != nil, "could not obtain verified package "+pkg.name)
		out, e := os.OpenFile(file, os.O_CREATE|os.O_WRONLY|os.O_EXCL, 0600)
		must(e)
		_, e = out.Write(raw)
		must(e)
		must(out.Close())
	}
}

func unpack(seven string, data []byte) *tar.Reader {
	require(bytes.HasPrefix(data, []byte("!<arch>\n")), "invalid Debian package")
	for data = data[8:]; len(data) >= 60; {
		size, err := strconv.Atoi(strings.TrimSpace(string(data[48:58])))
		must(err)
		require(size > 0 && size <= len(data)-60, "invalid ar size")
		if strings.TrimSpace(string(data[:16])) == "data.tar.xz" {
			cmd := exec.Command(seven, "x", "-txz", "-si", "-so")
			cmd.Stdin = bytes.NewReader(data[60 : 60+size])
			b, err := cmd.Output()
			must(err)
			return tar.NewReader(bytes.NewReader(b))
		}
		data = data[60+size+(size&1):]
	}
	panic("missing data.tar.xz")
}

func (img *image) debian(tools, dir string, resolved bool) {
	seven := filepath.Join(tools, "7zip", "7z.exe")
	checked(seven, "dc0493429fe28136fcb177a0e77c9875cbb3b0bff5f2f8eeba4df302e98cef76")
	checked(filepath.Join(tools, "7zip", "7z.dll"), "500db9eb17f3c21b729ba41dd02ecfe1823da05028c7e4ba129084cc74cc364e")
	libs := map[string][]byte{}
	for _, pkg := range packages {
		tr := unpack(seven, checked(filepath.Join(dir, pkg.name+".deb"), pkg.hash))
		for {
			h, err := tr.Next()
			if err == io.EOF {
				break
			}
			must(err)
			if !h.FileInfo().Mode().IsRegular() {
				continue
			}
			name := strings.TrimPrefix(h.Name, "./")
			if name != "bin/systemctl" && name != "lib/systemd/systemd" && name != "usr/bin/dbus-daemon" && name != "bin/ip" && name != "usr/bin/resolvectl" && name != "lib/systemd/systemd-resolved" && !strings.Contains(path.Base(name), ".so") {
				continue
			}
			data, e := io.ReadAll(tr)
			must(e)
			f, e := elf.NewFile(bytes.NewReader(data))
			if e != nil {
				continue
			}
			if soname, e := f.DynString(elf.DT_SONAME); e == nil && len(soname) == 1 {
				libs[soname[0]] = data
			} else {
				libs[path.Base(name)] = data
			}
		}
	}
	seen := map[string]bool{}
	var add func(string)
	add = func(lib string) {
		if seen[lib] {
			return
		}
		seen[lib] = true
		data := libs[lib]
		require(len(data) > 0, "missing ELF dependency "+lib)
		name := "lib/x86_64-linux-gnu/" + lib
		switch lib {
		case "systemd", "systemd-resolved":
			name = "lib/systemd/" + lib
		case "systemctl", "dbus-daemon", "resolvectl", "ip":
			name = "usr/bin/" + lib
		case "ld-linux-x86-64.so.2":
			name = "lib64/" + lib
		}
		img.record(name, 0100755, 0, 0, data)
		f, e := elf.NewFile(bytes.NewReader(data))
		must(e)
		needed, e := f.ImportedLibraries()
		must(e)
		for _, other := range needed {
			add(other)
		}
	}
	add("ld-linux-x86-64.so.2")
	add("systemd")
	add("systemctl")
	add("dbus-daemon")
	if resolved {
		add("resolvectl")
		add("systemd-resolved")
		add("ip")
	}
	fmt.Printf("Debian 12.15 systemd 252.39 verified %d Debian packages, %d ELF files\n", len(packages), len(seen))
}
