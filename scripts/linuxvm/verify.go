//go:build !norain_guest

// Command linuxvm builds and verifies a diskless Linux test guest offline.
package main

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"time"

	"norain.local/norain/internal/version"
)

const (
	kernelHash = "e0d2b6564c86a6979191387635e362b980ae948046dc0e4c85112064245adea2"
	archive    = "dist/" + version.Prefix + "linux-amd64.tar.gz"
	// Include the offline installer without embedding a release inside tests.
	testTags = "-tags=norain_setup,norain_fixture"
)

func linuxGo(args ...string) (string, error) {
	cmd := exec.Command("go", args...)
	cmd.Env = append(os.Environ(), "GOOS=linux", "GOARCH=amd64", "CGO_ENABLED=0",
		"GOPROXY=off", "GOWORK=off", "GOTOOLCHAIN=local", "GOFLAGS=")
	var stderr strings.Builder
	cmd.Stderr = &stderr
	out, err := cmd.Output()
	if err != nil {
		return "", fmt.Errorf("go %s: %w\n%s%s", strings.Join(args, " "), err, out, stderr.String())
	}
	return string(out), nil
}

func discover() (manifest, error) {
	var plan manifest
	out, err := linuxGo("list", "-mod=vendor", testTags, "-f", "{{if or .TestGoFiles .XTestGoFiles}}{{.Dir}}{{end}}", "./...")
	if err != nil {
		return plan, err
	}
	root, err := os.Getwd()
	if err != nil {
		return plan, err
	}
	for _, dir := range strings.Split(out, "\n") {
		if dir = strings.TrimSpace(dir); dir == "" {
			continue
		}
		rel, err := filepath.Rel(root, dir)
		if err != nil || !filepath.IsLocal(rel) {
			return plan, fmt.Errorf("invalid Go package directory %q", dir)
		}
		plan.Packages = append(plan.Packages, filepath.ToSlash(rel))
	}
	if len(plan.Packages) == 0 {
		return plan, errors.New("no Linux test packages found")
	}
	slices.Sort(plan.Packages)
	plan.Configs = []string{"minimal", "features", "advanced", "routing"}
	plan.Binaries = []binary{{Name: "norain", Role: "C"}, {Name: "norain-server", Role: "S"}, {Name: "norains", Role: "S+C"}, {Name: "norain-desktop", Role: "desktop"}}
	return plan, nil
}

func prepare(work string, plan *manifest) error {
	var files map[string][]byte
	if !plan.SetupOnly {
		var err error
		files, err = releaseFiles(archive, plan)
		if err != nil {
			return err
		}
	}
	if err := os.MkdirAll(work, 0700); err != nil {
		return err
	}
	build, err := os.MkdirTemp(work, "vm-build-")
	if err != nil {
		return err
	}
	defer os.RemoveAll(build)
	if _, err := linuxGo("build", "-mod=vendor", "-trimpath", "-buildvcs=false", "-tags=norain_guest",
		"-o", filepath.Join(build, "init"), "./scripts/linuxvm"); err != nil {
		return err
	}
	var compileErrors []error
	for _, pkg := range plan.Packages {
		output := filepath.Join(build, filepath.FromSlash(suiteFile(pkg)))
		if err := os.MkdirAll(filepath.Dir(output), 0700); err != nil {
			return err
		}
		if _, err := linuxGo("test", "-mod=vendor", testTags, "-trimpath", "-buildvcs=false", "-c", "-o", output, "./"+pkg); err != nil {
			compileErrors = append(compileErrors, err)
		}
	}
	if err := errors.Join(compileErrors...); err != nil {
		return err
	}
	tmp := filepath.Join(build, "test.cpio.gz")
	f, err := os.Create(tmp)
	if err != nil {
		return err
	}
	if err := errors.Join(writeImage(f, build, *plan, files), f.Close()); err != nil {
		return err
	}
	return os.Rename(tmp, filepath.Join(work, plan.imageName()))
}

// Validate the entire event sequence, including one Go PASS between the
// matching start and successful process exit for each individual package.
func verifyLog(plan manifest, log string) (tests []string, checks int, err error) {
	var want, got []string
	for _, b := range plan.Binaries {
		if b.Role == "desktop" {
			want = append(want, "NORAIN_VM_DESKTOP dry-run applied=false")
		}
		want = append(want, "NORAIN_VM_BINARY "+b.Name+" "+b.SHA256)
		for _, role := range b.roles() {
			for _, cfg := range plan.Configs {
				want = append(want, "NORAIN_VM_CHECK "+b.Name+" "+role+" "+cfg)
			}
		}
	}
	if plan.SetupOnly {
		want = append(want, "NORAIN_VM_SETUP_ONLY")
	} else {
		want = append(want, "NORAIN_VM_LAB_OK")
	}
	for _, pkg := range plan.Packages {
		want = append(want, "NORAIN_VM_SUITE "+pkg, "PASS", "NORAIN_VM_SUITE_OK "+pkg)
	}
	want = append(want, "NORAIN_VM_PASS")
	var problems []error
	for _, line := range strings.Split(log, "\n") {
		line = strings.TrimSpace(line)
		switch {
		case strings.HasPrefix(line, "NORAIN_VM_FAIL"), strings.HasPrefix(line, "--- FAIL:"), line == "FAIL":
			problems = append(problems, errors.New(line))
		case strings.HasPrefix(line, "NORAIN_VM_"), line == "PASS":
			got = append(got, line)
			if strings.HasPrefix(line, "NORAIN_VM_CHECK ") {
				checks++
			}
		case strings.HasPrefix(line, "--- PASS: "):
			tests = append(tests, strings.Fields(line)[2])
		}
	}
	for i := 0; i < max(len(got), len(want)); i++ {
		have, need := "<end>", "<end>"
		if i < len(got) {
			have = got[i]
		}
		if i < len(want) {
			need = want[i]
		}
		if have != need {
			problems = append(problems, fmt.Errorf("guest record %d: got %q, expected %q", i+1, have, need))
			break
		}
	}
	return tests, checks, errors.Join(problems...)
}

func guestArgs(work, kernel, image string, full bool) []string {
	memory := "1024"
	if full {
		// The full initramfs and transfer scratch files share one tmpfs.
		memory = "1536"
	}
	return []string{"-L", filepath.Join(work, "qemu", "share"), "-machine", "pc", "-accel", "tcg",
		"-cpu", "max", "-smp", "2", "-m", memory, "-nodefaults", "-display", "none",
		"-serial", "stdio", "-nic", "none", "-no-reboot", "-kernel", kernel, "-initrd", image,
		"-append", "console=ttyS0 quiet panic=1 norain.guest=phase2 NORAIN_DISPOSABLE=1"}
}

func verify(work, tools, evidence string, prepareOnly, setupOnly bool) error {
	var err error
	var plan manifest
	var releaseHash string
	reportName := "linux-guest"
	if setupOnly {
		plan = setupManifest()
		reportName = "linux-setup"
	} else {
		plan, err = discover()
		if err != nil {
			return err
		}
		releaseHash, err = fileHash(archive)
		if err != nil {
			return err
		}
	}
	kernel := filepath.Join(tools, "boot", "vmlinuz-virt")
	qemu := filepath.Join(tools, "qemu", "qemu-system-x86_64")
	if runtime.GOOS == "windows" {
		qemu += ".exe"
	}
	var version string
	if !prepareOnly {
		hash, err := fileHash(kernel)
		if err != nil {
			return err
		}
		if hash != kernelHash {
			return errors.New("unexpected test kernel SHA-256")
		}
		out, err := exec.Command(qemu, "--version").Output()
		if err != nil {
			return err
		}
		version, _, _ = strings.Cut(strings.TrimSpace(string(out)), "\n")
	}
	if err := prepare(work, &plan); err != nil {
		return err
	}
	image := filepath.Join(work, plan.imageName())
	fmt.Printf("Prepared %s with %d binaries and %d Linux test packages\n", image, len(plan.Binaries), len(plan.Packages))
	if prepareOnly {
		return nil
	}
	if err := os.MkdirAll(evidence, 0755); err != nil {
		return err
	}
	args := guestArgs(tools, kernel, image, !setupOnly)
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Minute)
	defer cancel()
	cmd := exec.CommandContext(ctx, qemu, args...)
	log, runErr := cmd.CombinedOutput()
	tests, checks, logErr := verifyLog(plan, string(log))
	err = errors.Join(ctx.Err(), runErr, logErr)
	var binaries, packages []string
	for _, b := range plan.Binaries {
		binaries = append(binaries, b.Name)
	}
	for _, pkg := range plan.Packages {
		packages = append(packages, "./"+pkg)
	}
	report := map[string]any{
		"status": "passed", "qemu": version, "command": cmd.Args, "kernel_sha256": kernelHash,
		"manifest": plan, "tests": tests, "checks": checks, "test_tags": testTags,
		"binaries": binaries, "packages": packages,
	}
	if !setupOnly {
		report["release_sha256"] = releaseHash
	}
	if err != nil {
		report["status"] = "failed"
		report["error"] = err.Error()
	}
	raw, marshalErr := json.MarshalIndent(report, "", "  ")
	if marshalErr != nil {
		return errors.Join(err, marshalErr)
	}
	err = errors.Join(err, os.WriteFile(filepath.Join(evidence, reportName+".txt"), log, 0600),
		os.WriteFile(filepath.Join(evidence, reportName+".json"), raw, 0600))
	if err == nil {
		fmt.Printf("Linux guest verified: %d tests, %d configuration checks\n", len(tests), checks)
	}
	return err
}

func main() {
	work := flag.String("work", filepath.FromSlash(".norain/linux-test"), "directory for temporary images")
	tools := flag.String("tools", "", "directory containing boot/ and qemu/ (defaults to -work)")
	cross := flag.Bool("cross", false, "run the Windows and Linux client transfer check over virtio serial")
	setupOnly := flag.Bool("setup-only", false, "test offline installation without release archives or live nodes")
	evidence := flag.String("evidence", filepath.FromSlash("evidence/rc2"), "directory for guest logs and report")
	prepareOnly := flag.Bool("prepare", false, "build the image without QEMU or guest evidence")
	flag.Parse()
	if flag.NArg() != 0 || (*cross && (*prepareOnly || *setupOnly)) {
		flag.Usage()
		os.Exit(2)
	}
	if *tools == "" {
		*tools = *work
	}
	var err error
	if *cross {
		err = verifyCross(*work, *tools, *evidence)
	} else {
		err = verify(*work, *tools, *evidence, *prepareOnly, *setupOnly)
	}
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}
