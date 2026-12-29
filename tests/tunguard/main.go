//go:build !tunguardguest

// Run on Windows from the repo root: go run ./tests/tunguard -tools old/.norain/linux-test
// An optional -candidate Linux amd64 ZIP tests the exact distribution payload.
// Add -setup, -v300 and -v301 with the Linux installer paths to test live TUN upgrades.
// Alternatively -iproute build/systemd-lab/debs runs only the veth capture test.
// Add -candidate, -setup and either -v300 or -v301 for policy rollback and upgrade.
// Nothing from the host filesystem is shared with the guest.
package main

import (
	"archive/tar"
	"archive/zip"
	"bytes"
	"compress/gzip"
	"context"
	"crypto/sha256"
	"flag"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"time"
)

func must(err error) {
	if err != nil {
		panic(err)
	}
}
func read(name string) []byte { b, e := os.ReadFile(name); must(e); return b }
func checked(data []byte, want string) []byte {
	if fmt.Sprintf("%x", sha256.Sum256(data)) != want {
		panic("fixture hash mismatch")
	}
	return data
}

type cpio struct {
	bytes.Buffer
	i int
}

func (c *cpio) add(path string, mode, major, minor int, data []byte) {
	c.i++
	fmt.Fprintf(c, "070701%08x%08x%024x%08x%08x%016x%08x%08x%08x%08x", c.i, mode, 1, 0, len(data), 0, major, minor, len(path)+1, 0)
	c.WriteString(path + "\x00")
	c.Write(make([]byte, (-c.Len())&3))
	c.Write(data)
	c.Write(make([]byte, (-c.Len())&3))
}

// Extract only the loader and ip applet from a known Alpine initramfs.
func (c *cpio) applets(data []byte) {
	z, e := gzip.NewReader(bytes.NewReader(data))
	must(e)
	raw, e := io.ReadAll(io.LimitReader(z, 96<<20))
	must(e)
	must(z.Close())
	targets := map[string]string{"usr/bin/busybox": "bin/ip", "usr/lib/ld-musl-x86_64.so.1": "lib/ld-musl-x86_64.so.1"}
	for len(targets) != 0 {
		if len(raw) < 110 || string(raw[:6]) != "070701" {
			panic("unexpected Alpine cpio")
		}
		field := func(at int) int { n, e := strconv.ParseUint(string(raw[at:at+8]), 16, 32); must(e); return int(n) }
		size, end := field(54), 110+field(94)
		key := strings.TrimPrefix(string(raw[110:end-1]), "./")
		start := (end + 3) &^ 3
		if path, ok := targets[key]; ok {
			c.add(path, 0100755, 0, 0, raw[start:start+size])
			delete(targets, key)
		}
		raw = raw[(start+size+3)&^3:]
	}
}

// Pinned modules from the matching Alpine kernel's SquashFS archive.
// No module is loaded or installed on the host.
func (c *cpio) alpine(tools, work, debs string) {
	seven := filepath.Join(tools, "7zip", "7z.exe")
	checked(read(seven), "dc0493429fe28136fcb177a0e77c9875cbb3b0bff5f2f8eeba4df302e98cef76")
	checked(read(filepath.Join(tools, "7zip", "7z.dll")), "500db9eb17f3c21b729ba41dd02ecfe1823da05028c7e4ba129084cc74cc364e")
	file, e := os.Open(filepath.Join(tools, "alpine-netboot-3.25.1-x86_64.tar.gz"))
	must(e)
	defer file.Close()
	z, e := gzip.NewReader(file)
	must(e)
	defer z.Close()
	tr := tar.NewReader(z)
	for found := 0; found < 2; {
		h, e := tr.Next()
		must(e)
		if h.Name != "boot/initramfs-virt" && h.Name != "boot/modloop-virt" {
			continue
		}
		b, e := io.ReadAll(io.LimitReader(tr, 32<<20))
		must(e)
		if h.Name == "boot/initramfs-virt" {
			if debs == "" {
				c.applets(checked(b, "229a8c43670fb2bebcfa8d8970cd91db64475b96ac00e7b949f6b681ff61c878"))
			} else {
				c.iproute(seven, debs)
			}
		} else {
			checked(b, "dea332e048c325f0e5318a020740f0f169b6551e91beb742f6da1447cd2ac1bc")
			modloop := filepath.Join(work, "modloop")
			must(os.WriteFile(modloop, b, 0600))
			module := func(name, digest string) {
				out, e := exec.Command(seven, "e", "-so", modloop, "modules\\7.3.9-0-virt\\kernel\\drivers\\net\\"+name).Output()
				must(e)
				c.add(name, 0100400, 0, 0, checked(out, digest))
			}
			module("tun.ko", "476a63dbdea81861c6d02df70cd069fabbd792d75c87381aa344f5684566a223")
			if debs != "" {
				module("veth.ko", "c692e13fd32165f52813eb4d2e32ae19a81511d0fd7e8a2f12de1c55eba55fdb")
			}
		}
		found++
	}
}
func main() {
	tools := flag.String("tools", "", "folder containing qemu, boot, 7zip, Alpine netboot")
	accel := flag.String("accel", "tcg", "QEMU accelerator: tcg or whpx (already enabled on Windows)")
	pkg := flag.String("candidate", "", "Linux amd64 ZIP (defaults to a fresh build)")
	setup := flag.String("setup", "", "candidate Linux installer")
	debs := flag.String("iproute", "", "run isolated capture qualification with verified Debian iproute2 and library packages")
	v300 := flag.String("v300", "", "original Linux 3.0.0 installer")
	v301 := flag.String("v301", "", "original Linux 3.0.1 installer")
	late := flag.String("late", "", "interrupt or kill the upgraded guest core just after policy publication (requires -iproute, -v301 and candidate installers)")
	flag.Parse()
	live := *setup != "" || *v300 != "" || *v301 != ""
	baselines := *v300 != "" && *v301 != ""
	if *debs != "" {
		baselines = (*v300 != "") != (*v301 != "")
	}
	if *tools == "" || *accel != "tcg" && *accel != "whpx" || flag.NArg() != 0 || live && (*setup == "" || *pkg == "" || !baselines) ||
		*late != "" && (*debs == "" || *v301 == "" || *late != "kill" && *late != "interrupt") {
		flag.Usage()
		os.Exit(2)
	}
	dir, e := filepath.Abs(*tools)
	must(e)
	work, e := os.MkdirTemp("", "norain-tunguard-")
	must(e)
	defer os.RemoveAll(work)
	kernel := filepath.Join(dir, "boot", "vmlinuz-virt")
	checked(read(kernel), "e0d2b6564c86a6979191387635e362b980ae948046dc0e4c85112064245adea2")
	build := func(name, src string) []byte {
		file := filepath.Join(work, name)
		cmd := exec.Command("go", "build", "-trimpath", "-buildvcs=false", "-tags=tunguardguest", "-o", file, src)
		cmd.Env = append(os.Environ(), "GOOS=linux", "GOARCH=amd64", "CGO_ENABLED=0", "GOTOOLCHAIN=local", "GOPROXY=off")
		cmd.Stderr = os.Stderr
		must(cmd.Run())
		return read(file)
	}
	var core []byte
	if *pkg == "" {
		core = build("norain3", "./cmd/norain")
	} else {
		z, e := zip.OpenReader(*pkg)
		must(e)
		defer z.Close()
		f, e := z.Open("norain3")
		must(e)
		core, e = io.ReadAll(io.LimitReader(f, 64<<20))
		must(e)
		must(f.Close())
	}
	if !bytes.HasPrefix(core, []byte("\x7fELF")) || len(core) >= 64<<20 {
		panic("invalid Linux payload")
	}
	fmt.Printf("candidate SHA256 %x\n", sha256.Sum256(core))
	var c cpio
	for _, path := range []string{"proc", "dev", "dev/net", "tmp", "bin", "lib", "etc", "sys"} {
		c.add(path, 040755, 0, 0, nil)
	}
	c.add("dev/console", 020600, 5, 1, nil)
	c.add("dev/null", 020666, 1, 3, nil)
	c.add("dev/urandom", 020666, 1, 9, nil)
	c.add("dev/net/tun", 020600, 10, 200, nil)
	c.add("norain3", 0100755, 0, 0, core)
	if *late != "" {
		c.add("late", 0100400, 0, 0, []byte(*late))
	}
	if live {
		if *v300 != "" {
			c.add("3.0.0", 0100755, 0, 0, checked(read(*v300), "ed1372596ba72275aadc69780c48e187680538950c639822a94118bdb4bb39eb"))
		}
		if *v301 != "" {
			c.add("3.0.1", 0100755, 0, 0, checked(read(*v301), "f9d59ac87b076abee7c233b94aa8abb782152d06bc0ccbd156bb48deb88f4a8c"))
		}
		payload := read(*setup)
		fmt.Printf("installer SHA256 %x\n", sha256.Sum256(payload))
		c.add("setup", 0100755, 0, 0, payload)
	}
	c.add("init", 0100755, 0, 0, build("init", "./tests/tunguard"))
	c.alpine(dir, work, *debs)
	c.add("TRAILER!!!", 0, 0, 0, nil)
	image := filepath.Join(work, "root.cpio")
	must(os.WriteFile(image, c.Bytes(), 0600))
	limit := 8 * time.Minute
	if *late != "" {
		limit = 3 * time.Minute
	}
	ctx, cancel := context.WithTimeout(context.Background(), limit)
	defer cancel()
	cpu := "max"
	if *accel == "whpx" {
		cpu = "max,svm=off"
	}
	fmt.Printf("TUN test accelerator=%s network=none\n", *accel)
	vm := exec.CommandContext(ctx, filepath.Join(dir, "qemu", "qemu-system-x86_64.exe"), "-L", filepath.Join(dir, "qemu", "share"), "-machine", "pc", "-accel", *accel, "-cpu", cpu, "-smp", "2", "-m", "640", "-nodefaults", "-no-user-config", "-display", "none", "-monitor", "none", "-serial", "stdio", "-nic", "none", "-no-reboot", "-kernel", kernel, "-initrd", image, "-append", "console=ttyS0 quiet panic=1 norain.guest=tunguard NORAIN_DISPOSABLE=1")
	vm.Dir = work
	var log bytes.Buffer
	vm.Stdout = io.MultiWriter(os.Stdout, &log)
	vm.Stderr = os.Stderr
	must(vm.Run())
	result := log.String()
	ok := strings.Contains(result, "TUN_GUARD_PASS") && !strings.Contains(result, "TUN_GUARD_FAIL")
	if *late != "" {
		ok = ok && strings.Contains(result, "INJECT late "+*late)
	}
	if *debs != "" {
		ok = ok && strings.Contains(result, "PASS cross-network capture")
		if live {
			ok = ok && strings.Contains(result, "PASS active capture rollback") && strings.Contains(result, "PASS active capture upgrade")
		}
	} else if live {
		ok = ok && strings.Count(result, "PASS live TUN upgrade") == 2
	}
	if !ok {
		panic("TUN qualification failed")
	}
}
