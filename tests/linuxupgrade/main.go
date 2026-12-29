//go:build !upgradeguest

// Run from the repository root with go run ./tests/linuxupgrade -tools <dir>
// -v300 <artifacts> -v301 <artifacts> -candidate <linux setup> -zip <linux zip>.
// QEMU receives no NIC, shares, disks or user data. The guest only exists in RAM.
package main

import (
	"archive/zip"
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"time"
)

func main() {
	tools := flag.String("tools", "", "directory containing qemu/ and boot/vmlinuz-virt")
	old0 := flag.String("v300", "", "3.0.0 artifacts directory")
	old1 := flag.String("v301", "", "3.0.1 artifacts directory")
	candidate := flag.String("candidate", "", "candidate Norain3-Setup-linux-amd64")
	archive := flag.String("zip", "", "candidate Linux amd64 zip")
	firewall := flag.String("nft", "", "optional Alpine 7.3.9-0-virt nf_tables.ko for the in-guest firewall test")
	flag.Parse()
	if *tools == "" || *old0 == "" || *old1 == "" || *candidate == "" || *archive == "" || flag.NArg() != 0 {
		flag.Usage()
		os.Exit(2)
	}
	if err := run(*tools, *old0, *old1, *candidate, *archive, *firewall); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}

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

func run(tools, old0, old1, candidate, archive, firewall string) error {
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
		return errors.New("unexpected test kernel")
	}
	work, err := os.MkdirTemp("", "norain3-linux-upgrade-")
	if err != nil {
		return err
	}
	defer os.RemoveAll(work)
	init := filepath.Join(work, "init")
	build := exec.Command("go", "build", "-trimpath", "-buildvcs=false", "-tags", "upgradeguest", "-o", init, "./tests/linuxupgrade")
	build.Env = append(os.Environ(), "GOOS=linux", "GOARCH=amd64", "CGO_ENABLED=0", "GOPROXY=off", "GOTOOLCHAIN=local")
	build.Stderr = os.Stderr
	if err := build.Run(); err != nil {
		return err
	}
	testBinary := filepath.Join(work, "upgrade.test")
	compileTest := exec.Command("go", "test", "-c", "-trimpath", "-buildvcs=false", "-o", testBinary, "./installer/linux/internal/upgrade")
	compileTest.Env, compileTest.Stderr = build.Env, os.Stderr
	if err := compileTest.Run(); err != nil {
		return err
	}
	// The installer build tag normally requires a generated payload.zip.
	// Overlay the candidate ZIP without altering the checkout or a live build.
	archive, err = filepath.Abs(archive)
	if err != nil {
		return err
	}
	payload, err := filepath.Abs("installer/linux/payload.zip")
	if err != nil {
		return err
	}
	overlay, err := json.Marshal(map[string]map[string]string{"Replace": {payload: archive}})
	if err != nil {
		return err
	}
	overlayFile := filepath.Join(work, "overlay.json")
	if err = os.WriteFile(overlayFile, overlay, 0600); err != nil {
		return err
	}
	entryTests := filepath.Join(work, "setup.test")
	entryBuild := exec.Command("go", "test", "-c", "-trimpath", "-buildvcs=false", "-tags", "installer", "-overlay", overlayFile, "-o", entryTests, "./installer/linux")
	entryBuild.Env, entryBuild.Stderr = build.Env, os.Stderr
	if err = entryBuild.Run(); err != nil {
		return err
	}
	var img image
	if firewall != "" {
		module, err := os.ReadFile(firewall)
		if err != nil {
			return err
		}
		hash := fmt.Sprintf("%x", sha256.Sum256(module))
		if hash != "6dc838c4ad243204e8a03e0ee9a68ee20b612e94d9146dff13e12f1076deb80a" {
			return errors.New("unexpected nf_tables.ko")
		}
		fmt.Println("guest nf_tables.ko", hash)
		img.record("nf_tables.ko", 0100400, 0, 0, module)
	}
	for _, d := range []string{"dev", "proc", "tmp"} {
		img.record(d, 040755, 0, 0, nil)
	}
	img.record("dev/console", 020600, 5, 1, nil)
	img.record("dev/null", 020666, 1, 3, nil)
	img.record("dev/urandom", 020666, 1, 9, nil)
	const setup = "Norain3-Setup-linux-amd64"
	for _, v := range []struct{ name, src string }{
		{"init", init}, {"upgrade.test", testBinary}, {"setup.test", entryTests},
		{"3.0.0", filepath.Join(old0, setup)}, {"3.0.1", filepath.Join(old1, setup)}, {"candidate", candidate},
	} {
		data, err := os.ReadFile(v.src)
		if err != nil {
			return err
		}
		digest := fmt.Sprintf("%x", sha256.Sum256(data))
		if strings.HasPrefix(v.name, "3.") {
			manifest, err := os.ReadFile(filepath.Join(filepath.Dir(v.src), "SHA256SUMS.txt"))
			if err != nil {
				return err
			}
			matched := 0
			for _, line := range strings.Split(string(manifest), "\n") {
				fields := strings.Fields(line)
				if len(fields) == 2 && fields[1] == setup && fields[0] == digest {
					matched++
				}
			}
			if matched != 1 {
				return fmt.Errorf("setup hash mismatch for %s", v.name)
			}
		}
		fmt.Println(v.name, digest)
		img.record(v.name, 0100755, 0, 0, data)
	}
	z, err := zip.OpenReader(archive)
	if err != nil {
		return err
	}
	expected := sha256.New()
	f, err := z.Open("norain3")
	if err != nil {
		z.Close()
		return err
	}
	_, err = io.Copy(expected, f)
	if err = errors.Join(err, f.Close(), z.Close()); err != nil {
		return err
	}
	fmt.Printf("candidate core %x\n", expected.Sum(nil))
	img.record("expected", 0100444, 0, 0, expected.Sum(nil))
	img.record("TRAILER!!!", 0, 0, 0, nil)
	ramdisk := filepath.Join(work, "initramfs.cpio")
	if err = os.WriteFile(ramdisk, img.Bytes(), 0600); err != nil {
		return err
	}
	qemu := filepath.Join(tools, "qemu", "qemu-system-x86_64")
	if runtime.GOOS == "windows" {
		qemu += ".exe"
	}
	var group sync.WaitGroup
	var results [2]error
	for i, version := range []string{"3.0.0", "3.0.1"} {
		group.Go(func() {
			results[i] = boot(qemu, tools, kernel, ramdisk, work, version, firewall != "")
		})
	}
	group.Wait()
	return errors.Join(results[:]...)
}

func boot(qemu, tools, kernel, ramdisk, work, version string, firewall bool) error {
	ctx, cancel := context.WithTimeout(context.Background(), 8*time.Minute)
	defer cancel()
	vm := exec.CommandContext(ctx, qemu, "-L", filepath.Join(tools, "qemu", "share"), "-machine", "pc", "-accel", "tcg", "-cpu", "max", "-smp", "2", "-m", "768", "-nodefaults", "-display", "none", "-serial", "stdio", "-nic", "none", "-no-reboot", "-kernel", kernel, "-initrd", ramdisk, "-append", "console=ttyS0 quiet panic=1 norain.guest=upgrade NORAIN_DISPOSABLE=1 NORAIN_SOURCE="+version)
	vm.Dir = work
	var log bytes.Buffer
	vm.Stdout = io.MultiWriter(os.Stdout, &log)
	vm.Stderr = os.Stderr
	if err := vm.Run(); err != nil {
		return errors.Join(err, ctx.Err())
	}
	required := []string{
		"PREFLIGHT " + version, "REPLAY " + version, "RECOVERED " + version + " INTERRUPTED_SWITCH",
		"RECOVERED " + version + " PORT_IN_USE", "RECOVERED " + version + " EARLY_CRASH",
		"ROLLBACK " + version, "HANDOFF " + version,
		"REPORTS " + version, "UNRELATED " + version, "PASS " + version, "NORAIN_UPGRADE_OK",
	}
	if firewall {
		required = append(required, "FIREWALL "+version+" nftables_generation=unchanged unrelated_rule=preserved")
	}
	for _, s := range required {
		if !strings.Contains(log.String(), s) || strings.Contains(log.String(), "NORAIN_UPGRADE_FAIL") {
			return fmt.Errorf("Linux guest did not complete %s", s)
		}
	}
	return nil
}
