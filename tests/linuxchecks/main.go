//go:build !checksguest

package main

import (
	"bytes"
	"context"
	"crypto/sha256"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path"
	"path/filepath"
	"runtime"
	"strings"
	"time"
)

// newc aligns both the NUL-terminated filename and the data to four bytes.
type image struct {
	bytes.Buffer
	ino int
}

func (i *image) record(name string, mode, major, minor int, data []byte) {
	i.ino++
	fmt.Fprintf(&i.Buffer, "070701")
	for _, n := range []int{i.ino, mode, 0, 0, 1, 0, len(data), 0, 0, major, minor, len(name) + 1, 0} {
		fmt.Fprintf(&i.Buffer, "%08x", n)
	}
	i.WriteString(name + "\x00")
	for i.Len()%4 != 0 {
		i.WriteByte(0)
	}
	i.Write(data)
	for i.Len()%4 != 0 {
		i.WriteByte(0)
	}
}

func main() {
	tools := flag.String("tools", "", "QEMU directory containing qemu/ and boot/vmlinuz-virt")
	out := flag.String("out", "", "optional output directory for a new timestamped log")
	setupPath := flag.String("setup", "", "optional Linux installer to test in the disposable guest")
	pkg := flag.String("package", "", "matching platform ZIP to exercise file repair")
	flag.Parse()
	if *tools == "" || flag.NArg() != 0 || (*pkg != "" && *setupPath == "") {
		flag.Usage()
		os.Exit(2)
	}
	if err := check(*tools, *out, *setupPath, *pkg); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}

func check(tools, out, setupPath, pkg string) (err error) {
	var w io.Writer = os.Stdout
	if out != "" {
		if err := os.MkdirAll(out, 0700); err != nil {
			return err
		}
		log, openErr := os.CreateTemp(out, "linux-checks-"+time.Now().UTC().Format("20060102T150405Z")+"-*.log")
		if openErr != nil {
			return openErr
		}
		defer func() { err = errors.Join(err, log.Close()) }()
		fmt.Println("LOG", log.Name())
		w = io.MultiWriter(os.Stdout, log)
	}
	started := time.Now()
	fmt.Fprintf(w, "START %s %s target=linux/amd64 cgo=0 offline=true cpu=2 memoryMiB=768\n", started.UTC().Format(time.RFC3339), runtime.Version())
	err = run(w, tools, setupPath, pkg)
	if err != nil {
		fmt.Fprintf(w, "FAIL %s elapsed=%s %v\n", time.Now().UTC().Format(time.RFC3339), time.Since(started), err)
	} else {
		fmt.Fprintf(w, "PASS %s elapsed=%s\n", time.Now().UTC().Format(time.RFC3339), time.Since(started))
	}
	return err
}

// Query the exact package set for Linux and compile into a new empty
// directory. No previously generated test binaries are inputs.
func build(w io.Writer, work string) ([]string, error) {
	goCmd := func(args ...string) *exec.Cmd {
		c := exec.Command("go", args...)
		c.Env = append(os.Environ(), "GOOS=linux", "GOARCH=amd64", "CGO_ENABLED=0", "GOPROXY=off", "GOTOOLCHAIN=local", "GOWORK=off", "GOFLAGS=", "GOMAXPROCS=2")
		c.Stderr = w
		return c
	}
	packages := []string{"./cmd/norain", "./installer/linux/internal/upgrade", "./internal/..."}
	list := append([]string{"list", "-mod=readonly", "-f", "{{if or .TestGoFiles .XTestGoFiles}}{{.ImportPath}}{{end}}"}, packages...)
	data, err := goCmd(list...).Output()
	if err != nil {
		return nil, err
	}
	var tests []string
	names := map[string]bool{}
	for _, pkg := range strings.Fields(string(data)) {
		name := path.Base(pkg) + ".test"
		if names[name] {
			return nil, fmt.Errorf("duplicate test executable %s", name)
		}
		names[name] = true
		tests = append(tests, filepath.Join(work, name))
		fmt.Fprintln(w, "PACKAGE", name, pkg)
	}
	if !names["upgrade.test"] || !names["norain.test"] || !names["network.test"] {
		return nil, errors.New("missing required Linux packages")
	}
	init := filepath.Join(work, "init")
	cmd := goCmd("build", "-p=2", "-mod=readonly", "-trimpath", "-buildvcs=false", "-tags", "checksguest", "-o", init, "./tests/linuxchecks")
	if err := cmd.Run(); err != nil {
		return nil, err
	}
	args := append([]string{"test", "-c", "-p=2", "-mod=readonly", "-trimpath", "-ldflags=-s -w", "-buildvcs=false", "-o", work + "/"}, packages...)
	cmd = goCmd(args...)
	cmd.Stdout = w
	if err := cmd.Run(); err != nil {
		return nil, err
	}
	return tests, nil
}

func run(w io.Writer, tools, setupPath, pkg string) error {
	tools, err := filepath.Abs(tools)
	if err != nil {
		return err
	}
	kernel := filepath.Join(tools, "boot", "vmlinuz-virt")
	raw, err := os.ReadFile(kernel)
	if err != nil {
		return err
	}
	if fmt.Sprintf("%x", sha256.Sum256(raw)) != "e0d2b6564c86a6979191387635e362b980ae948046dc0e4c85112064245adea2" {
		return fmt.Errorf("unexpected kernel")
	}
	work, err := os.MkdirTemp("", "norain-linux-checks-")
	if err != nil {
		return err
	}
	defer os.RemoveAll(work)
	tests, err := build(w, work)
	if err != nil {
		return err
	}
	init := filepath.Join(work, "init")
	var img image
	for _, dir := range []string{"dev", "proc", "sys", "bin", "etc", "tmp"} {
		img.record(dir, 040755, 0, 0, nil)
	}
	img.record("dev/console", 020600, 5, 1, nil)
	img.record("dev/null", 020666, 1, 3, nil)
	img.record("dev/urandom", 020666, 1, 9, nil)
	img.record("etc/hosts", 0100644, 0, 0, []byte("127.0.0.1 localhost\n::1 localhost\n"))
	for _, src := range append(tests, init) {
		data, err := os.ReadFile(src)
		if err != nil {
			return err
		}
		name := "bin/" + filepath.Base(src)
		if src == init {
			name = "init"
		}
		fmt.Fprintf(w, "SHA256 %x %s\n", sha256.Sum256(data), name)
		img.record(name, 0100755, 0, 0, data)
	}
	if setupPath != "" {
		data, err := os.ReadFile(setupPath)
		if err != nil {
			return err
		}
		fmt.Fprintf(w, "SHA256 %x setup\n", sha256.Sum256(data))
		img.record("setup", 0100755, 0, 0, data)
	}
	if pkg != "" {
		data, e := os.ReadFile(pkg)
		if e != nil {
			return e
		}
		fmt.Fprintf(w, "SHA256 %x package.zip\n", sha256.Sum256(data))
		img.record("package.zip", 0100444, 0, 0, data)
	}
	img.record("TRAILER!!!", 0, 0, 0, nil)
	ramdisk := filepath.Join(work, "initrd.cpio")
	if err := os.WriteFile(ramdisk, img.Bytes(), 0600); err != nil {
		return err
	}
	qemu := filepath.Join(tools, "qemu", "qemu-system-x86_64")
	if runtime.GOOS == "windows" {
		qemu += ".exe"
	}
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Minute)
	defer cancel()
	vm := exec.CommandContext(ctx, qemu, "-L", filepath.Join(tools, "qemu", "share"), "-machine", "pc", "-accel", "tcg", "-cpu", "max", "-smp", "2", "-m", "768", "-nodefaults", "-display", "none", "-serial", "stdio", "-nic", "none", "-no-reboot", "-kernel", kernel, "-initrd", ramdisk, "-append", "console=ttyS0 quiet panic=1 norain.guest=resourceguard NORAIN_CHECKS=1")
	vm.Dir = work
	var log bytes.Buffer
	vm.Stdout = io.MultiWriter(w, &log)
	vm.Stderr = w
	if err := vm.Run(); err != nil {
		return errors.Join(err, ctx.Err())
	}
	output := log.String()
	for _, test := range tests {
		marker := "RESULT " + filepath.Base(test) + " passed=true "
		if strings.Count(output, marker) != 1 {
			return fmt.Errorf("missing successful result for %s", filepath.Base(test))
		}
	}
	if strings.Contains(output, "NORAIN_CHECKS_FAIL") || !strings.Contains(output, fmt.Sprint("NORAIN_CHECKS_OK packages ", len(tests))) {
		return fmt.Errorf("Linux test run incomplete or failed")
	}
	return nil
}
