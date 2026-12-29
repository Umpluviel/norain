//go:build !systemdguest

// Real PID 1 and user systemd managers, in a networkless, diskless QEMU guest.
// Run from the project root on Windows. An optional one-time preparation is:
//
//	go run ./tests/systemdupgrade -debs build/systemd-debs -fetch
//
// Then use -tools old/.norain/linux-test -debs build/systemd-debs -v300 <Linux
// setup> -v301 <Linux setup> -candidate <Linux setup> -zip <Linux ZIP>.
// For a separate systemd-resolved test, add -resolved to the preparation,
// then use -resolved -tools <tools> -debs <debs> -zip <Linux ZIP>.
// No Debian binary is installed on the host or included in the product.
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
	"strings"
	"time"
)

func require(ok bool, msg string) {
	if !ok {
		panic(msg)
	}
}
func must(e error) {
	if e != nil {
		panic(e)
	}
}
func read(path string) []byte { b, e := os.ReadFile(path); must(e); return b }

type image struct {
	bytes.Buffer
	ino int
}

func (i *image) record(name string, mode, major, minor int, data []byte) {
	i.ino++
	i.WriteString("070701")
	for _, n := range []int{i.ino, mode, 0, 0, 1, 0, len(data), 0, 0, major, minor, len(name) + 1, 0} {
		fmt.Fprintf(&i.Buffer, "%08x", n)
	}
	i.WriteString(name + "\x00")
	i.Write(make([]byte, (-i.Len())&3))
	i.Write(data)
	i.Write(make([]byte, (-i.Len())&3))
}

func main() {
	tools := flag.String("tools", "", "QEMU, 7zip and Alpine kernel directory")
	debs := flag.String("debs", "", "pinned Debian systemd packages")
	download := flag.Bool("fetch", false, "prepare missing pinned packages only")
	resolved := flag.Bool("resolved", false, "test DNS ownership with a real TUN and systemd-resolved")
	old0 := flag.String("v300", "", "3.0.0 Linux installer")
	old1 := flag.String("v301", "", "3.0.1 Linux installer")
	candidate := flag.String("candidate", "", "candidate Linux installer")
	archive := flag.String("zip", "", "candidate Linux ZIP")
	scope := flag.String("scope", "both", "system, user or both")
	flag.Parse()
	if *debs == "" || flag.NArg() != 0 {
		flag.Usage()
		os.Exit(2)
	}
	if *resolved {
		packages = append(packages, resolvedPackages...)
	}
	if *download {
		fetch(*debs)
		return
	}
	if *tools == "" || *archive == "" || !*resolved && (*old0 == "" || *old1 == "" || *candidate == "") || (*scope != "system" && *scope != "user" && *scope != "both") {
		flag.Usage()
		os.Exit(2)
	}
	root, e := filepath.Abs(*tools)
	must(e)
	kernel := filepath.Join(root, "boot", "vmlinuz-virt")
	checked(kernel, "e0d2b6564c86a6979191387635e362b980ae948046dc0e4c85112064245adea2")
	work, e := os.MkdirTemp("", "norain-systemd-")
	must(e)
	defer os.RemoveAll(work)
	var img image
	for _, d := range strings.Fields("dev proc sys etc etc/systemd etc/systemd/system etc/systemd/user run tmp var var/lib bin usr usr/bin usr/lib lib lib/x86_64-linux-gnu lib/systemd lib64 root") {
		img.record(d, 040755, 0, 0, nil)
	}
	img.record("dev/console", 020600, 5, 1, nil)
	img.record("dev/null", 020666, 1, 3, nil)
	img.record("dev/urandom", 020666, 1, 9, nil)
	img.debian(root, *debs, *resolved)
	initBin := filepath.Join(work, "init")
	build := exec.Command("go", "build", "-trimpath", "-buildvcs=false", "-tags", "systemdguest", "-o", initBin, "./tests/systemdupgrade")
	build.Env = append(os.Environ(), "GOOS=linux", "GOARCH=amd64", "CGO_ENABLED=0", "GOPROXY=off", "GOTOOLCHAIN=local")
	build.Stderr = os.Stderr
	must(build.Run())
	img.record("init", 0100755, 0, 0, read(initBin))
	if *resolved {
		*scope = "resolved"
		img.modules(root, work)
	} else {
		img.record("3.0.0", 0100755, 0, 0, checked(*old0, "ed1372596ba72275aadc69780c48e187680538950c639822a94118bdb4bb39eb"))
		img.record("3.0.1", 0100755, 0, 0, checked(*old1, "f9d59ac87b076abee7c233b94aa8abb782152d06bc0ccbd156bb48deb88f4a8c"))
		setup := read(*candidate)
		fmt.Printf("candidate setup %s\n", digest(setup))
		img.record("candidate", 0100755, 0, 0, setup)
	}
	z, e := zip.OpenReader(*archive)
	must(e)
	f, e := z.Open("norain3")
	must(e)
	expected := sha256.New()
	bin, e := io.ReadAll(io.LimitReader(f, 64<<20))
	must(e)
	require(len(bin) < 64<<20 && bytes.HasPrefix(bin, []byte("\x7fELF")), "bad Linux core")
	expected.Write(bin)
	if *resolved {
		img.record("norain3", 0100755, 0, 0, bin)
	}
	must(f.Close())
	must(z.Close())
	fmt.Printf("candidate core %x\n", expected.Sum(nil))
	img.record("expected", 0100444, 0, 0, expected.Sum(nil))
	img.record("TRAILER!!!", 0, 0, 0, nil)
	ramdisk := filepath.Join(work, "image.cpio")
	must(os.WriteFile(ramdisk, img.Bytes(), 0600))
	qemu := filepath.Join(root, "qemu", "qemu-system-x86_64.exe")
	ctx, cancel := context.WithTimeout(context.Background(), 12*time.Minute)
	defer cancel()
	cmd := exec.CommandContext(ctx, qemu, "-L", filepath.Join(root, "qemu", "share"), "-machine", "pc", "-accel", "tcg", "-cpu", "max", "-smp", "2", "-m", "896", "-nodefaults", "-display", "none", "-serial", "stdio", "-nic", "none", "-no-reboot", "-kernel", kernel, "-initrd", ramdisk, "-append", "console=ttyS0 quiet panic=1 norain.guest=systemd systemd.unit=norain-test.service systemd.show_status=0 systemd.log_target=console systemd.log_level=warning norain.scope="+*scope)
	cmd.Dir = work
	var log bytes.Buffer
	cmd.Stdout = io.MultiWriter(os.Stdout, &log)
	cmd.Stderr = os.Stderr
	must(cmd.Run())
	require(ctx.Err() == nil && strings.Contains(log.String(), "SYSTEMD_TEST_OK") && !strings.Contains(log.String(), "SYSTEMD_TEST_FAIL"), "systemd appliance did not finish")
	if *resolved {
		require(strings.Contains(log.String(), "RESOLVED_TEST_OK"), "DNS test incomplete")
		return
	}
	for _, s := range []string{"system", "user"} {
		if *scope != "both" && *scope != s {
			continue
		}
		for _, v := range []string{"3.0.0", "3.0.1"} {
			for _, stage := range []string{"PREFLIGHT", "BASELINE", "ROLLBACK", "HANDOFF", "REPORT", "ISOLATION"} {
				require(strings.Contains(log.String(), stage+" "+s+" "+v+" "), "missing "+stage+" "+s+" "+v)
			}
		}
	}
}
