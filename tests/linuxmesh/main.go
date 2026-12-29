//go:build !meshguest

// Run from the repository root. All flags except -version are required.
// go run ./tests/linuxmesh -tools <qemu+boot dir> -v300 <zip> -v301 <zip> -candidate <zip>
// This test boots a disposable Linux appliance without disks, shares or network cards.
package main

import (
	"archive/zip"
	"bytes"
	"context"
	"crypto/sha256"
	"flag"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"time"
)

func main() {
	tools := flag.String("tools", "", "directory containing qemu/ and boot/vmlinuz-virt")
	a := flag.String("v300", "", "3.0.0 Linux amd64 release ZIP")
	b := flag.String("v301", "", "3.0.1 Linux amd64 release ZIP")
	latest := flag.String("candidate", "", "candidate Linux amd64 release ZIP")
	v := flag.String("version", "3.0.2-dev.2", "expected candidate version")
	flag.Parse()
	if *tools == "" || *a == "" || *b == "" || *latest == "" || *v == "" || flag.NArg() != 0 {
		flag.Usage()
		os.Exit(2)
	}
	if err := run(*tools, *a, *b, *latest, *v); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}

type initramfs struct {
	bytes.Buffer
	inode int
}

func (r *initramfs) add(path string, mode, major, minor int, b []byte) {
	r.inode++
	// Linux newc header, including name and contents padded to four-byte boundaries.
	fmt.Fprintf(r, "070701%08x%08x%024x%08x%08x%016x%08x%08x%08x%08x", r.inode, mode, 1, 0, len(b), 0, major, minor, len(path)+1, 0)
	r.WriteString(path + "\x00")
	r.Write(make([]byte, (-r.Len())&3))
	r.Write(b)
	r.Write(make([]byte, (-r.Len())&3))
}

func (r *initramfs) core(label, file, expected string) error {
	raw, err := os.ReadFile(file)
	if err != nil {
		return err
	}
	digest := fmt.Sprintf("%x", sha256.Sum256(raw))
	if expected != "" && digest != expected {
		return fmt.Errorf("unexpected %s ZIP SHA256", label)
	}
	z, err := zip.NewReader(bytes.NewReader(raw), int64(len(raw)))
	if err != nil {
		return err
	}
	f, err := z.Open("norain3")
	if err != nil {
		return err
	}
	defer f.Close()
	core, err := io.ReadAll(io.LimitReader(f, 64<<20))
	if err != nil {
		return err
	}
	if len(core) >= 64<<20 || !bytes.HasPrefix(core, []byte("\x7fELF")) {
		return fmt.Errorf("bad core in %s", label)
	}
	fmt.Printf("%s zip=%s core=%x\n", label, digest, sha256.Sum256(core))
	r.add(label, 0100755, 0, 0, core)
	return nil
}

func run(tools, a, b, latest, v string) error {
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
		return fmt.Errorf("unexpected guest kernel")
	}
	tmp, err := os.MkdirTemp("", "norain-linux-mesh-")
	if err != nil {
		return err
	}
	defer os.RemoveAll(tmp)
	initPath := filepath.Join(tmp, "init")
	cmd := exec.Command("go", "build", "-trimpath", "-buildvcs=false", "-tags", "meshguest", "-o", initPath, "./tests/linuxmesh")
	cmd.Env = append(os.Environ(), "GOOS=linux", "GOARCH=amd64", "CGO_ENABLED=0", "GOTOOLCHAIN=local", "GOPROXY=off")
	cmd.Stderr = os.Stderr
	if err = cmd.Run(); err != nil {
		return err
	}
	initBin, err := os.ReadFile(initPath)
	if err != nil {
		return err
	}
	var r initramfs
	for _, d := range []string{"dev", "tmp", "proc", "etc"} {
		r.add(d, 040755, 0, 0, nil)
	}
	r.add("dev/console", 020600, 5, 1, nil)
	r.add("dev/null", 020666, 1, 3, nil)
	r.add("dev/urandom", 020666, 1, 9, nil)
	r.add("init", 0100755, 0, 0, initBin)
	r.add("expected", 0100444, 0, 0, []byte(v))
	if err = r.core("3.0.0", a, "732db5825c434addb0bc4bcc2435f847af2e81522821fdab74f7fdf43a0ce376"); err != nil {
		return err
	}
	if err = r.core("3.0.1", b, "163524114538872d8468a59077743a45578a35505df7b5205fb3907435c9bdd7"); err != nil {
		return err
	}
	if err = r.core("candidate", latest, ""); err != nil {
		return err
	}
	r.add("TRAILER!!!", 0, 0, 0, nil)
	image := filepath.Join(tmp, "root.cpio")
	if err = os.WriteFile(image, r.Bytes(), 0600); err != nil {
		return err
	}
	qemu := filepath.Join(tools, "qemu", "qemu-system-x86_64")
	if runtime.GOOS == "windows" {
		qemu += ".exe"
	}
	ctx, cancel := context.WithTimeout(context.Background(), 9*time.Minute)
	defer cancel()
	vm := exec.CommandContext(ctx, qemu, "-L", filepath.Join(tools, "qemu", "share"), "-machine", "pc", "-accel", "tcg", "-cpu", "max", "-smp", "2", "-m", "768", "-nodefaults", "-display", "none", "-serial", "stdio", "-nic", "none", "-no-reboot", "-kernel", kernel, "-initrd", image, "-append", "console=ttyS0 quiet panic=1 norain.guest=mesh NORAIN_DISPOSABLE=1")
	var log bytes.Buffer
	vm.Dir = tmp
	vm.Stdout = io.MultiWriter(os.Stdout, &log)
	vm.Stderr = os.Stderr
	if err := vm.Run(); err != nil {
		return err
	}
	if strings.Count(log.String(), "PASS mixed ") != 4 || !strings.Contains(log.String(), "NORAIN_MESH_OK") || strings.Contains(log.String(), "NORAIN_MESH_FAIL") {
		return fmt.Errorf("Linux mesh qualification did not complete")
	}
	return nil
}
