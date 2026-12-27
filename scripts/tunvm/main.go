//go:build !norain_tun_guest

// Command tunvm runs the disposable Linux TUN/NRP test from a Windows host.
package main

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"context"
	"crypto/sha256"
	"encoding/json"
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
func hash(b []byte) string    { return fmt.Sprintf("%x", sha256.Sum256(b)) }
func read(name string) []byte { b, e := os.ReadFile(name); must(e); return b }
func verify(b []byte, digest string) {
	if hash(b) != digest {
		panic("unexpected local tool or module digest")
	}
}

// The two XZ blocks are from the exact pinned Alpine 7.3.9-0-virt SquashFS.
// Only the temporary guest archive contains the module; the host never loads it.
type modules struct{ tun, inet, tcp []byte }

func module(tools string) modules {
	archive := filepath.Join(tools, "alpine-netboot-3.25.1-x86_64.tar.gz")
	f, e := os.Open(archive)
	must(e)
	defer f.Close()
	z, e := gzip.NewReader(f)
	must(e)
	defer z.Close()
	tr := tar.NewReader(z)
	for {
		h, e := tr.Next()
		must(e)
		if h.Name != "boot/modloop-virt" {
			continue
		}
		if h.Size != 22609920 {
			panic("unexpected modloop size")
		}
		raw, e := io.ReadAll(tr)
		must(e)
		verify(raw, "dea332e048c325f0e5318a020740f0f169b6551e91beb742f6da1447cd2ac1bc")
		seven := filepath.Join(tools, "7zip", "7z.exe")
		verify(read(seven), "dc0493429fe28136fcb177a0e77c9875cbb3b0bff5f2f8eeba4df302e98cef76")
		verify(read(filepath.Join(tools, "7zip", "7z.dll")), "500db9eb17f3c21b729ba41dd02ecfe1823da05028c7e4ba129084cc74cc364e")
		blockAt := func(start, size int) []byte {
			cmd := exec.Command(seven, "x", "-txz", "-si", "-so")
			cmd.Stdin = bytes.NewReader(raw[start : start+size])
			cmd.Stderr = os.Stderr
			block, e := cmd.Output()
			must(e)
			return block
		}
		data := append(blockAt(6755740, 32552), blockAt(6788292, 3800)...)
		inet := blockAt(18244691, 22508)[52895 : 52895+42183]
		tcp := blockAt(18383399, 22960)[17655 : 17655+30583]
		verify(inet, "f9132c5c95e97b0d16dd89e9881702984c336bdb1fd29694016c14463a179c6a")
		verify(tcp, "f479026f57790e1037de57eb37b0d5bf8e6789d4f886fe3a5bfc9d61a352ab91")
		verify(data, "476a63dbdea81861c6d02df70cd069fabbd792d75c87381aa344f5684566a223")
		return modules{data, inet, tcp}
	}
}

func image(path string, init []byte, module modules, cli, appTest []byte) {
	f, e := os.Create(path)
	must(e)
	gz := gzip.NewWriter(f)
	i := 0
	entry := func(name string, mode int, data []byte, major, minor int) {
		i++
		var b bytes.Buffer
		b.WriteString("070701")
		for _, field := range []int{i, mode, 0, 0, 1, 0, len(data), 0, 0, major, minor, len(name) + 1, 0} {
			fmt.Fprintf(&b, "%08x", field)
		}
		b.WriteString(name + "\x00")
		for b.Len()%4 != 0 {
			b.WriteByte(0)
		}
		b.Write(data)
		for b.Len()%4 != 0 {
			b.WriteByte(0)
		}
		_, e = gz.Write(b.Bytes())
		must(e)
	}
	for _, dir := range []string{"dev", "dev/net", "proc", "tmp", "etc"} {
		entry(dir, 040755, nil, 0, 0)
	}
	entry("dev/console", 020600, nil, 5, 1)
	entry("dev/null", 020666, nil, 1, 3)
	entry("dev/urandom", 020666, nil, 1, 9)
	entry("dev/net/tun", 020600, nil, 10, 200)
	entry("init", 0100755, init, 0, 0)
	entry("norains", 0100755, cli, 0, 0)
	entry("tun.ko", 0100400, module.tun, 0, 0)
	entry("inet_diag.ko", 0100400, module.inet, 0, 0)
	entry("tcp_diag.ko", 0100400, module.tcp, 0, 0)
	entry("app.test", 0100755, appTest, 0, 0)
	entry("TRAILER!!!", 0, nil, 0, 0)
	must(gz.Close())
	must(f.Close())
}

func main() {
	tools := flag.String("tools", "", "directory containing QEMU, kernel, 7zip, Alpine netboot")
	output := flag.String("output", "", "new evidence directory")
	flag.Parse()
	if *tools == "" || *output == "" {
		flag.Usage()
		os.Exit(2)
	}
	must(os.MkdirAll(*output, 0755))
	report := filepath.Join(*output, "tun.json")
	if _, err := os.Stat(report); !os.IsNotExist(err) {
		panic("choose a new report directory")
	}
	kernel := filepath.Join(*tools, "boot", "vmlinuz-virt")
	digest := "e0d2b6564c86a6979191387635e362b980ae948046dc0e4c85112064245adea2"
	verify(read(kernel), digest)
	mod := module(*tools)
	d, e := os.MkdirTemp(*output, "guest-")
	must(e)
	defer os.RemoveAll(d)
	bin := filepath.Join(d, "init")
	img := filepath.Join(d, "tiny.cpio.gz")
	cmd := exec.Command("go", "build", "-trimpath", "-mod=vendor", "-tags=norain_tun_guest", "-o", bin, "./scripts/tunvm")
	cmd.Env = append(os.Environ(), "GOOS=linux", "GOARCH=amd64", "CGO_ENABLED=0", "GOPROXY=off", "GOTOOLCHAIN=local", "GOWORK=off")
	cmd.Stdout = os.Stdout
	cmd.Stderr = os.Stderr
	must(cmd.Run())
	init := read(bin)
	cliPath := filepath.Join(d, "norains")
	build := exec.Command("go", "build", "-trimpath", "-mod=vendor", "-o", cliPath, "./cmd/norains")
	build.Env = cmd.Env
	build.Stdout = os.Stdout
	build.Stderr = os.Stderr
	must(build.Run())
	cli := read(cliPath)
	testPath := filepath.Join(d, "app.test")
	buildTest := exec.Command("go", "test", "-c", "-trimpath", "-mod=vendor", "-o", testPath, "./internal/app")
	buildTest.Env = cmd.Env
	buildTest.Stdout = os.Stdout
	buildTest.Stderr = os.Stderr
	must(buildTest.Run())
	appTest := read(testPath)
	image(img, init, mod, cli, appTest)
	ctx, cancel := context.WithTimeout(context.Background(), 150*time.Second)
	defer cancel()
	qemu := filepath.Join(*tools, "qemu", "qemu-system-x86_64.exe")
	vm := exec.CommandContext(ctx, qemu, "-L", filepath.Join(*tools, "qemu", "share"), "-machine", "pc", "-accel", "tcg", "-cpu", "max",
		"-smp", "2", "-m", "512", "-nodefaults", "-display", "none", "-serial", "stdio", "-nic", "none", "-no-reboot",
		"-kernel", kernel, "-initrd", img, "-append", "console=ttyS0 quiet panic=1 norain.guest=tun")
	raw, e := vm.CombinedOutput()
	log := strings.ReplaceAll(string(raw), "\r", "")
	must(os.WriteFile(filepath.Join(*output, "tun.log"), []byte(log), 0644))
	fmt.Print(log)
	must(e)
	var checks []string
	for _, line := range strings.Split(log, "\n") {
		if strings.HasPrefix(line, "CHECK ") {
			checks = append(checks, line)
		}
	}
	if !strings.Contains(log, "\nTUN_VM_PASS\n") || strings.Contains(log, "panic:") || strings.Contains(log, "TUN_VM_FAIL") {
		panic("guest failed")
	}
	for _, required := range []string{"CHECK module=loaded nic=none", "CHECK route_mode=lan ", "CHECK route_mode=split ", "CHECK route_mode=global ", "CHECK cli=run signal=9 resolver=restored", "CHECK cli=restore external_change=preserved", "CHECK resolver=guest-static", "CHECK TestProcessGuard=passed", "CHECK TestApplicationDNSRouting=passed", "CHECK TestLinuxTUNPreview=passed"} {
		if !strings.Contains("\n"+log, "\n"+required) {
			panic("missing check: " + required)
		}
	}
	if strings.Count(log, "echo=matched") != 36 || strings.Count(log, "oversize=rejected") != 6 || strings.Count(log, "CHECK route=") != 4 {
		panic("incomplete dual-stack results")
	}
	result := map[string]any{"status": "passed", "nic": "none", "kernel": digest, "module": hash(mod.tun), "inet_diag": hash(mod.inet), "tcp_diag": hash(mod.tcp), "app_test": hash(appTest), "init": hash(init), "cli": hash(cli), "checks": checks}
	data, e := json.MarshalIndent(result, "", "  ")
	must(e)
	must(os.WriteFile(report, append(data, '\n'), 0644))
}
