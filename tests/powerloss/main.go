//go:build !powerguest

// Offline Windows-hosted regression for unclean Linux power loss, run from
// the project root with go run ./tests/powerloss -candidate <file> -sha256 <hash>.
// Only the fixed, disposable virtual drive is writable. No drive or share
// is configurable.
package main

import (
	"archive/tar"
	"bufio"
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
	"strings"
	"time"
)

func must(err error) {
	if err != nil {
		panic(err)
	}
}
func abs(path string) string { p, e := filepath.Abs(path); must(e); return p }
func verified(b []byte, h string) []byte {
	if fmt.Sprintf("%x", sha256.Sum256(b)) != h {
		panic("unexpected image or tool digest")
	}
	return b
}
func load(path, h string) []byte { b, e := os.ReadFile(path); must(e); return verified(b, h) }

type image struct {
	bytes.Buffer
	seq int
}

func (i *image) add(name string, mode, major, minor int, b []byte) {
	i.seq++
	fmt.Fprintf(i, "070701%08x%08x%024x%08x%08x%016x%08x%08x%08x%08x", i.seq, mode, 1, 0, len(b), 0, major, minor, len(name)+1, 0)
	i.WriteString(name + "\x00")
	i.Write(make([]byte, (-i.Len())&3))
	i.Write(b)
	i.Write(make([]byte, (-i.Len())&3))
}

func (i *image) modules(tools string) {
	f, e := os.Open(filepath.Join(tools, "alpine-netboot-3.25.1-x86_64.tar.gz"))
	must(e)
	defer f.Close()
	gz, e := gzip.NewReader(f)
	must(e)
	defer gz.Close()
	tr := tar.NewReader(gz)
	for {
		h, e := tr.Next()
		must(e)
		if h.Name != "boot/modloop-virt" {
			continue
		}
		b, e := io.ReadAll(io.LimitReader(tr, 32<<20))
		must(e)
		must(os.WriteFile("modloop", verified(b, "dea332e048c325f0e5318a020740f0f169b6551e91beb742f6da1447cd2ac1bc"), 0600))
		break
	}
	seven := filepath.Join(tools, "7zip", "7z.exe")
	load(seven, "dc0493429fe28136fcb177a0e77c9875cbb3b0bff5f2f8eeba4df302e98cef76")
	load(filepath.Join(tools, "7zip", "7z.dll"), "500db9eb17f3c21b729ba41dd02ecfe1823da05028c7e4ba129084cc74cc364e")
	for _, path := range []string{"drivers/block/virtio_blk.ko", "fs/mbcache.ko", "fs/ext2/ext2.ko"} {
		cmd := exec.Command(seven, "e", "-so", "modloop", filepath.FromSlash("modules/7.3.9-0-virt/kernel/"+path))
		b, e := cmd.Output()
		must(e)
		if !bytes.HasPrefix(b, []byte("\x7fELF")) {
			panic("module missing")
		}
		i.add(filepath.Base(path), 0100400, 0, 0, b)
	}
}

type machine struct{ accel, mount string }

func (m machine) boot(tools, version, phase, checkpoint string, original bool) bool {
	ctx, cancel := context.WithTimeout(context.Background(), 8*time.Minute)
	defer cancel()
	cpu := "max"
	if m.accel == "whpx" {
		cpu = "max,svm=off"
	}
	vm := exec.CommandContext(ctx, filepath.Join(tools, "qemu/qemu-system-x86_64.exe"),
		"-L", filepath.Join(tools, "qemu/share"), "-machine", "pc", "-accel", m.accel, "-cpu", cpu, "-smp", "2", "-m", "768",
		"-nodefaults", "-no-user-config", "-display", "none", "-monitor", "none", "-serial", "stdio", "-nic", "none", "-no-reboot",
		"-kernel", filepath.Join(tools, "boot/vmlinuz-virt"), "-initrd", "init.cpio",
		"-drive", "if=none,file=lab.raw,id=testdisk,format=raw,cache=writethrough", "-device", "virtio-blk-pci,drive=testdisk",
		// Some TCG cold boots on Windows miss the emulated IO-APIC timer
		// self-test before init. Keep the disk/controller/cache identical.
		"-append", fmt.Sprintf("console=ttyS0 quiet noapic panic=1 norain.guest=power NORAIN_DISPOSABLE=1 PHASE=%s BASELINE=%s ORIGINAL=%t CHECKPOINT=%s MOUNT_MODE=%s", phase, version, original, checkpoint, m.mount))
	vm.Stderr = os.Stderr
	serial, e := vm.StdoutPipe()
	must(e)
	fmt.Printf("BOOT %s %s checkpoint=%s nic=none host_shares=none disk=private_raw_128MiB cache=writethrough mount=%s accel=%s\n", version, phase, checkpoint, m.mount, m.accel)
	must(vm.Start())
	// A malformed diagnostic record must not leave a VM holding lab.raw.
	defer func() {
		if vm.ProcessState == nil {
			_ = vm.Process.Kill()
			_ = vm.Wait()
		}
	}()
	lines := bufio.NewScanner(serial)
	cut, passed, failed := false, false, false
	for lines.Scan() {
		line := strings.TrimSpace(lines.Text())
		fmt.Println(line)
		if strings.Contains(line, "POWERLOSS_FAIL") || strings.Contains(line, "EXT2-fs (vda): error") {
			failed = true
		}
		if strings.HasPrefix(line, "DISK_TRACE ") {
			rawTrace(strings.TrimPrefix(line, "DISK_TRACE "))
		}
		if phase != "recover" && line == "NORAIN_POWER_CUT "+version {
			// Never target a PID by lookup. This handle was created above and refers
			// only to this test's child, with no monitor or networking enabled.
			must(vm.Process.Kill())
			cut = true
		}
		if line == "NORAIN_RECOVERED "+version {
			passed = true
		}
	}
	err := vm.Wait()
	must(ctx.Err())
	must(lines.Err())
	if cut && err != nil {
		fmt.Printf("CUT %s qemu_terminated=true guest_shutdown=false\n", version)
		consistent := rawTrace(checkpoint + "-exit")
		return !failed && consistent
	}
	must(err)
	if phase != "recover" || !passed || failed {
		panic("guest failed to complete " + phase)
	}
	return true
}

func main() {
	var vm machine
	flag.StringVar(&vm.accel, "accel", "tcg", "tcg, or whpx on a host with WHPX already enabled")
	flag.StringVar(&vm.mount, "mount", "sync", "ext2 mount options: sync or async (normal writeback)")
	tools := flag.String("tools", "old/.norain/linux-test", "verified QEMU, kernel, Alpine netboot and 7zip directory")
	candidate := flag.String("candidate", "", "candidate installer")
	hash := flag.String("sha256", "", "expected candidate installer SHA-256")
	b := flag.String("v301", "build/publish-3.0.1-kF8syp/artifacts/Norain3-Setup-linux-amd64", "3.0.1 installer")
	a := flag.String("v300", "build/publish-3.0.0-2af917/artifacts/Norain3-Setup-linux-amd64", "3.0.0 installer")
	baseline := flag.String("baseline", "all", "all, 3.0.0 or 3.0.1")
	scenario := flag.String("scenario", "switching", "stopping (55%), locked (60%), switching (76%), starting (90%), double (76% and restoring) or all")
	original := flag.Bool("original", false, "original 3.0.1 recovery scenario without guest lock tracing or reinstall")
	probe := flag.Bool("probe", false, "diagnose hard-link persistence without running installers")
	flag.Parse()
	if (vm.accel != "whpx" && vm.accel != "tcg") || (vm.mount != "async" && vm.mount != "sync") {
		panic("invalid guest accelerator or mount mode")
	}
	if *original && *candidate == "" && *hash == "" {
		*candidate = "build/upgrade-3.0.2-dev.2/build/Norain3-Setup-linux-amd64"
		*hash = "5caaa069e6602c008d0c634a0b08ea144ada8d3df24d3b16f7f454cb261e57ae"
	}
	if flag.NArg() != 0 || !*probe && (*candidate == "" || len(*hash) != 64) {
		flag.Usage()
		os.Exit(2)
	}
	*hash = strings.ToLower(*hash)
	scenarios := []string{*scenario}
	switch *scenario {
	case "stopping", "locked", "switching", "starting", "double":
	case "all":
		scenarios = []string{"stopping", "locked", "switching", "starting", "double"}
	default:
		panic("invalid scenario")
	}
	versions := []string{"3.0.1", "3.0.0"}
	if *baseline != "all" {
		if *baseline != "3.0.0" && *baseline != "3.0.1" {
			panic("invalid baseline")
		}
		versions = []string{*baseline}
	}
	if *original || *probe {
		if (*original && *probe) || *baseline != "all" || *scenario != "switching" {
			panic("do not combine -original, -probe or -baseline")
		}
		versions = []string{"3.0.1"}
	}
	var r image
	for _, d := range []string{"dev", "proc", "sys", "tmp", "disk"} {
		r.add(d, 040755, 0, 0, nil)
	}
	r.add("dev/console", 020600, 5, 1, nil)
	r.add("dev/null", 020666, 1, 3, nil)
	r.add("dev/urandom", 020666, 1, 9, nil)
	if !*probe {
		r.add("candidate", 0100755, 0, 0, load(*candidate, *hash))
		fmt.Println("Linux candidate SHA256", *hash)
		for _, v := range versions {
			path, h := *b, "f9d59ac87b076abee7c233b94aa8abb782152d06bc0ccbd156bb48deb88f4a8c"
			if v == "3.0.0" {
				path, h = *a, "ed1372596ba72275aadc69780c48e187680538950c639822a94118bdb4bb39eb"
			}
			r.add(v, 0100755, 0, 0, load(path, h))
			fmt.Println("Linux baseline", v, "SHA256", h)
		}
	}
	root := abs(*tools)
	load(filepath.Join(root, "qemu/qemu-system-x86_64.exe"), "c685be563d0e139596a8aa9ddb6be7236e205ab104b89a69a7798d1b319d11bc")
	load(filepath.Join(root, "boot/vmlinuz-virt"), "e0d2b6564c86a6979191387635e362b980ae948046dc0e4c85112064245adea2")
	home := abs(".")
	must(os.MkdirAll("build", 0700))
	work, e := os.MkdirTemp(abs("build"), "powerloss-")
	must(e)
	defer os.RemoveAll(work)
	init := filepath.Join(work, "init")
	build := exec.Command("go", "build", "-trimpath", "-buildvcs=false", "-tags", "powerguest", "-o", init, "./tests/powerloss")
	build.Env = append(os.Environ(), "GOOS=linux", "GOARCH=amd64", "CGO_ENABLED=0", "GOTOOLCHAIN=local", "GOPROXY=off")
	build.Stderr = os.Stderr
	must(build.Run())
	data, e := os.ReadFile(init)
	must(e)
	r.add("init", 0100755, 0, 0, data)
	must(os.Chdir(work))
	defer os.Chdir(home)
	r.modules(root)
	r.add("TRAILER!!!", 0, 0, 0, nil)
	must(os.WriteFile("init.cpio", r.Bytes(), 0600))
	if *probe {
		disk()
		vm.boot(root, "3.0.1", "probe", "probe", false)
		fmt.Println("PROBE_COMPLETE diagnostic_only")
		return
	}
	for _, scenario := range scenarios {
		for _, version := range versions {
			disk()
			checkpoint := scenario
			if scenario == "double" {
				checkpoint = "switching"
			}
			consistent := vm.boot(root, version, "interrupt", checkpoint, *original)
			if scenario == "double" {
				checkpoint = "restoring"
				consistent = vm.boot(root, version, "recut", checkpoint, false) && consistent
			}
			vm.boot(root, version, "recover", checkpoint, *original)
			if !consistent {
				panic("inconsistent on-disk metadata after interruption")
			}
			must(os.Remove("lab.raw"))
			fmt.Printf("PASS %s scenario=%s recovered=true reinstalled=%t\n", version, scenario, !*original)
		}
	}
	fmt.Println("NORAIN_POWERLOSS_OK")
}
