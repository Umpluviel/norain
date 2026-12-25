// Command desktopvm verifies the Linux desktop in a disposable, offline X11 guest.
package main

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"flag"
	"fmt"
	"image/png"
	"io"
	"os"
	"os/exec"
	"path"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"time"
)

func must(err error) {
	if err != nil {
		panic(err)
	}
}
func require(b bool, s string) {
	if !b {
		panic(s)
	}
}
func hash(b []byte) string    { return fmt.Sprintf("%x", sha256.Sum256(b)) }
func read(name string) []byte { b, e := os.ReadFile(name); must(e); return b }
func verify(name, want string) []byte {
	b := read(name)
	require(hash(b) == want, "digest mismatch for "+filepath.Base(name))
	return b
}
func save(name string, b []byte) {
	f, e := os.OpenFile(name, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0600)
	must(e)
	_, e = f.Write(b)
	must(e)
	must(f.Close())
}

// Only extract the Debian payload in memory. Never run maintainer scripts.
func unpack(seven string, deb []byte, visit func(*tar.Header, []byte)) {
	require(bytes.HasPrefix(deb, []byte("!<arch>\n")), "bad Debian archive")
	for rest := deb[8:]; len(rest) >= 60; {
		n, e := strconv.Atoi(strings.TrimSpace(string(rest[48:58])))
		must(e)
		data := rest[60 : 60+n]
		name := strings.TrimSpace(string(rest[:16]))
		rest = rest[60+n+n%2:]
		if name != "data.tar.xz" {
			continue
		}
		cmd := exec.Command(seven, "x", "-txz", "-si", "-so")
		cmd.Stdin = bytes.NewReader(data)
		raw, e := cmd.Output()
		must(e)
		tr := tar.NewReader(bytes.NewReader(raw))
		for {
			h, e := tr.Next()
			if e == io.EOF {
				return
			}
			must(e)
			h.Name = path.Clean(h.Name)
			if h.Name == "." {
				continue
			}
			require(!strings.HasPrefix(h.Name, "/") && !strings.HasPrefix(h.Name, "../"), "unsafe archive path")
			b, e := io.ReadAll(tr)
			must(e)
			visit(h, b)
		}
	}
	panic("data.tar.xz missing")
}

type entry struct {
	mode, major, minor int
	data               []byte
}
type image map[string]entry

func (im image) put(name string, mode int, data []byte) {
	if parent := path.Dir(name); parent != "." {
		if _, exists := im[parent]; !exists {
			im.put(parent, 040755, nil)
		}
	}
	im[name] = entry{mode: mode, data: data}
}
func (im image) include(h *tar.Header, b []byte) {
	for _, prefix := range []string{"usr/share/doc", "usr/share/man", "usr/share/lintian", "usr/share/locale/", "usr/share/zoneinfo/"} {
		if strings.HasPrefix(h.Name, prefix) {
			return
		}
	}
	switch h.Typeflag {
	case tar.TypeReg:
		im.put(h.Name, 0100000|int(h.Mode&0777), b)
	case tar.TypeDir:
		im.put(h.Name, 040755, nil)
	case tar.TypeSymlink:
		im.put(h.Name, 0120777, []byte(h.Linkname))
	case tar.TypeLink:
		im[h.Name] = im[path.Clean(h.Linkname)]
	}
}
func (im image) base() {
	for _, d := range strings.Fields("dev/shm proc sys run var/tmp var/log var/lib/xkb tmp root etc var/cache/fontconfig") {
		im.put(d, 040755, nil)
	}
	for n, p := range map[string][2]int{"console": {5, 1}, "null": {1, 3}, "zero": {1, 5}, "random": {1, 8}, "urandom": {1, 9}, "tty": {5, 0}} {
		im["dev/"+n] = entry{020666, p[0], p[1], nil}
	}
	im.put("tmp", 041777, nil)
	im.put("bin/sh", 0120777, []byte("busybox"))
	im.put("etc/passwd", 0100644, []byte("root:x:0:0:root:/root:/bin/sh\n"))
	im.put("etc/group", 0100644, []byte("root:x:0:\n"))
	im.put("etc/hosts", 0100644, []byte("127.0.0.1 localhost\n"))
	im.put("etc/fonts/fonts.conf", 0100644, []byte("<fontconfig><dir>/usr/share/fonts</dir><cachedir>/var/cache/fontconfig</cachedir></fontconfig>"))
	im.put("init", 0100755, []byte(initScript))
	im.put("probe.tcl", 0100644, []byte(probeScript))
}
func (im image) write(name string) {
	f, e := os.Create(name)
	must(e)
	gz, e := gzip.NewWriterLevel(f, gzip.BestSpeed)
	must(e)
	var names []string
	for n := range im {
		names = append(names, n)
	}
	slices.Sort(names)
	for i, n := range append(names, "TRAILER!!!") {
		v := im[n]
		var b bytes.Buffer
		b.WriteString("070701")
		for _, k := range []int{i + 1, v.mode, 0, 0, 1, 0, len(v.data), 0, 0, v.major, v.minor, len(n) + 1, 0} {
			fmt.Fprintf(&b, "%08x", k)
		}
		b.WriteString(n + "\x00")
		for b.Len()%4 != 0 {
			b.WriteByte(0)
		}
		_, e = gz.Write(b.Bytes())
		must(e)
		_, e = gz.Write(v.data)
		must(e)
		_, e = gz.Write(make([]byte, (-len(v.data))&3))
		must(e)
	}
	must(gz.Close())
	must(f.Close())
}
func build(tmp, name string, test bool, pkg string) []byte {
	out := filepath.Join(tmp, name)
	args := []string{"build", "-trimpath", "-mod=vendor", "-o", out, pkg}
	if test {
		args = append([]string{"test", "-c"}, args[1:]...)
	}
	env := append(os.Environ(), "GOOS=linux", "GOARCH=amd64", "CGO_ENABLED=0", "GOPROXY=off", "GOTOOLCHAIN=local", "GOWORK=off", "GOFLAGS=")
	if name == "capture" {
		args = []string{"build", "-trimpath", "-tags=norain_desktop_guest", "-o", out, pkg}
		env = append(env, "GO111MODULE=off", "GOPATH="+tmp)
	}
	cmd := exec.Command("go", args...)
	cmd.Env = env
	cmd.Stderr = os.Stderr
	must(cmd.Run())
	return read(out)
}
func main() {
	tools := flag.String("tools", "", "local linux-test directory")
	deps := flag.String("packages", "", "local Debian package directory")
	out := flag.String("output", "", "new evidence directory")
	desktop := flag.String("desktop", "", "optional Linux amd64 desktop executable")
	screen := flag.String("screenshot", "", "optional new PNG file outside evidence directory")
	list := flag.Bool("list", false, "list expected offline Linux packages")
	flag.Parse()
	var names []string
	for n := range packages {
		names = append(names, n)
	}
	slices.Sort(names)
	if *list {
		for _, n := range names {
			fmt.Println(n+".deb", packages[n].SHA256, packages[n].Filename)
		}
		return
	}
	if *tools == "" || *deps == "" || *out == "" {
		flag.Usage()
		os.Exit(2)
	}
	must(os.MkdirAll(*out, 0755))
	for _, file := range []string{"desktop.log", "desktop.json"} {
		_, err := os.Stat(filepath.Join(*out, file))
		require(os.IsNotExist(err), "choose fresh output directory")
	}
	tmp, e := os.MkdirTemp(*out, "guest-")
	must(e)
	tmp, e = filepath.Abs(tmp)
	must(e)
	defer os.RemoveAll(tmp)
	kernel := filepath.Join(*tools, "boot", "vmlinuz-virt")
	kd := "e0d2b6564c86a6979191387635e362b980ae948046dc0e4c85112064245adea2"
	verify(kernel, kd)
	seven := filepath.Join(*tools, "7zip", "7z.exe")
	verify(seven, "dc0493429fe28136fcb177a0e77c9875cbb3b0bff5f2f8eeba4df302e98cef76")
	verify(filepath.Join(*tools, "7zip", "7z.dll"), "500db9eb17f3c21b729ba41dd02ecfe1823da05028c7e4ba129084cc74cc364e")
	im := make(image)
	var digests []string
	for _, n := range names {
		d := packages[n]
		b := verify(filepath.Join(*deps, n+".deb"), d.SHA256)
		digests = append(digests, n+" "+d.SHA256)
		if n == "xgb" {
			unpack(seven, b, func(h *tar.Header, b []byte) {
				const prefix = "usr/share/gocode/src/github.com/BurntSushi/xgb/"
				if !strings.HasPrefix(h.Name, prefix) || !strings.HasSuffix(h.Name, ".go") || strings.HasSuffix(h.Name, "_test.go") || h.Typeflag != tar.TypeReg {
					return
				}
				rel := strings.TrimPrefix(h.Name, prefix)
				if path.Dir(rel) != "." && path.Dir(rel) != "xproto" {
					return
				}
				dst := filepath.Join(tmp, "src/github.com/BurntSushi/xgb", rel)
				must(os.MkdirAll(filepath.Dir(dst), 0700))
				save(dst, b)
			})
		} else {
			unpack(seven, b, im.include)
		}
	}
	im.base()
	im.put("capture", 0100755, build(tmp, "capture", false, "./scripts/desktopvm/capture_linux.go"))
	im.put("desktop.test", 0100755, build(tmp, "desktop.test", true, "./internal/desktop"))
	im.put("norain-server", 0100755, build(tmp, "norain-server", false, "./cmd/norain-server"))
	var executable []byte
	if *desktop != "" {
		executable = read(*desktop)
	} else {
		executable = build(tmp, "norain-desktop", false, "./cmd/norain-desktop")
	}
	im.put("norain-desktop", 0100755, executable)
	imagePath := filepath.Join(tmp, "guest.cpio.gz")
	im.write(imagePath)
	ctx, cancel := context.WithTimeout(context.Background(), 180*time.Second)
	defer cancel()
	vm := exec.CommandContext(ctx, filepath.Join(*tools, "qemu", "qemu-system-x86_64.exe"), "-L", filepath.Join(*tools, "qemu", "share"), "-machine", "pc", "-accel", "tcg", "-cpu", "max", "-smp", "2", "-m", "1024", "-nodefaults", "-display", "none", "-serial", "stdio", "-nic", "none", "-no-reboot", "-kernel", kernel, "-initrd", imagePath, "-append", "console=ttyS0 quiet panic=1 norain.guest=desktop")
	raw, vmErr := vm.CombinedOutput()
	var log strings.Builder
	var checks []string
	var pngBytes []byte
	for _, line := range strings.Split(strings.ReplaceAll(string(raw), "\r", ""), "\n") {
		if encoded, ok := strings.CutPrefix(line, "SCREEN "); ok {
			pngBytes, e = base64.StdEncoding.DecodeString(encoded)
			must(e)
			continue
		}
		if strings.HasPrefix(line, "CHECK ") || strings.HasPrefix(line, "tk stage=") || strings.Contains(line, "actual=NRP ") {
			checks = append(checks, line)
		}
		fmt.Fprintln(&log, line)
	}
	save(filepath.Join(*out, "desktop.log"), []byte(log.String()))
	fmt.Print(log.String())
	must(vmErr)
	for _, mark := range []string{"--- PASS: TestDesktopLoopback", "--- PASS: TestDesktopOwnership", "--- PASS: TestDesktopFrames", "--- PASS: TestDesktopAccounting", "--- PASS: TestDesktopHeadless", "actual=NRP TCP upload=6 download=5 rejected-before-grant=true configuration-preview-matched=true", "actual=NRP QUIC upload=6 download=5 rejected-before-grant=true configuration-preview-matched=true", "--- PASS: TestDesktopTkControls", "CHECK Tk=8.6", "Chinese=1", "CHECK standalone mapped=1", "CHECK WM_DELETE_WINDOW sent", "CHECK standalone exited=0", "\nDESKTOP_VM_PASS\n"} {
		require(strings.Contains(log.String(), mark), "missing "+mark)
	}
	for i := 0; i <= 6; i++ {
		require(strings.Contains(log.String(), fmt.Sprintf("tk stage=%d ", i)), "missing event")
	}
	pic, e := png.Decode(bytes.NewReader(pngBytes))
	must(e)
	require(pic.Bounds().Dx() >= 600 && pic.Bounds().Dy() >= 400, "bad screenshot")
	if *screen != "" {
		save(*screen, pngBytes)
	}
	result := map[string]any{"status": "passed", "nic": "none", "kernel": kd, "desktop": hash(executable), "test": hash(im["desktop.test"].data), "image": hash(read(imagePath)), "screenshot": hash(pngBytes), "checks": checks, "package_set": hash([]byte(strings.Join(digests, "\n"))), "package_count": len(names), "external_desktop": *desktop != ""}
	data, e := json.MarshalIndent(result, "", "  ")
	must(e)
	save(filepath.Join(*out, "desktop.json"), append(data, '\n'))
}
