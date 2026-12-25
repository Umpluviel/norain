package main

import (
	"archive/tar"
	"archive/zip"
	"bytes"
	"compress/gzip"
	"context"
	"crypto/sha256"
	"debug/elf"
	"debug/pe"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"time"

	"norain.local/norain/internal/version"
)

func must(err error) {
	if err != nil {
		// Unwind temporary labs and child processes before exiting.
		panic(err)
	}
}

func runGo(dir string, extraEnv []string, args ...string) []byte {
	cmd := exec.Command("go", args...)
	cmd.Dir = dir
	cmd.Env = append(os.Environ(),
		"GOPROXY=off",
		"GOTOOLCHAIN=local",
		"GOWORK=off",
		"CGO_ENABLED=0",
		"NORAIN_C17_TEST_ROLE=",
	)
	cmd.Env = append(cmd.Env, extraEnv...)
	out, err := cmd.CombinedOutput()
	if err != nil {
		must(fmt.Errorf("go %s: %w\n%s", strings.Join(args, " "), err, out))
	}
	return out
}

// The default ./... pattern skips cmd/setup because all files have build tags.
func runTests(dir string, env []string) ([]byte, map[string]string) {
	var log bytes.Buffer
	status := map[string]string{"installer": "not applicable", "windows_settings": "not applicable"}
	run := func(name string, targets ...string) {
		args := append([]string{"test", "-count=1", "-mod=vendor", "-trimpath", "-v"}, targets...)
		fmt.Fprintf(&log, "=== %s: go %s ===\n", name, strings.Join(args, " "))
		log.Write(runGo(dir, env, args...))
		status[name] = "passed"
	}
	run("default", "./...")
	if runtime.GOOS == "windows" || runtime.GOOS == "linux" {
		run("installer", "-tags=norain_setup,norain_fixture", "./cmd/setup")
	}
	if runtime.GOOS == "windows" {
		run("windows_settings", "-tags=norain_settings", "./cmd/setup")
		// This one case uses net.Pipe and loopback with disposable identities.
		run("segment_accounting", "-tags=norain_crosshost", "-run=^TestC17SegmentAccounting$", "./internal/app")
	}
	return log.Bytes(), status
}

func fileSHA256(path string) string {
	b, err := os.ReadFile(path)
	must(err)
	return fmt.Sprintf("%x", sha256.Sum256(b))
}

func unzip(src, dst string) error {
	r, err := zip.OpenReader(src)
	if err != nil {
		return err
	}
	defer r.Close()
	for _, f := range r.File {
		target := filepath.Join(dst, filepath.FromSlash(f.Name))
		if !strings.HasPrefix(target, filepath.Clean(dst)+string(os.PathSeparator)) {
			return fmt.Errorf("unsafe zip path: %s", f.Name)
		}
		if f.FileInfo().IsDir() {
			if err := os.MkdirAll(target, 0755); err != nil {
				return err
			}
			continue
		}
		if err := os.MkdirAll(filepath.Dir(target), 0755); err != nil {
			return err
		}
		rc, err := f.Open()
		if err != nil {
			return err
		}
		out, err := os.OpenFile(target, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, f.Mode())
		if err != nil {
			rc.Close()
			return err
		}
		_, err = io.Copy(out, rc)
		rc.Close()
		out.Close()
		if err != nil {
			return err
		}
	}
	return nil
}

func auditArchive(path string, isLinux bool) map[string]any {
	files := map[string][]byte{}
	if isLinux {
		f, err := os.Open(path)
		must(err)
		defer f.Close()
		gz, err := gzip.NewReader(f)
		must(err)
		defer gz.Close()
		tr := tar.NewReader(gz)
		for {
			h, err := tr.Next()
			if err == io.EOF {
				break
			}
			must(err)
			if strings.Contains(h.Name, "..") || strings.HasPrefix(h.Name, "/") {
				must(fmt.Errorf("unsafe tar entry: %s", h.Name))
			}
			b, err := io.ReadAll(tr)
			must(err)
			if strings.HasPrefix(h.Name, "dist/linux-amd64/") {
				if h.Mode != 0755 || !bytes.HasPrefix(b, []byte("\x7fELF")) {
					must(fmt.Errorf("invalid linux binary %s", h.Name))
				}
			}
			if _, duplicate := files[h.Name]; duplicate || h.Typeflag != tar.TypeReg {
				must(fmt.Errorf("invalid archive entry: %s", h.Name))
			}
			files[h.Name] = b
		}
	} else {
		r, err := zip.OpenReader(path)
		must(err)
		defer r.Close()
		for _, f := range r.File {
			if strings.Contains(f.Name, "..") || strings.HasPrefix(f.Name, "/") {
				must(fmt.Errorf("unsafe zip entry: %s", f.Name))
			}
			rc, err := f.Open()
			must(err)
			b, err := io.ReadAll(rc)
			rc.Close()
			must(err)
			if _, duplicate := files[f.Name]; duplicate || !f.Mode().IsRegular() {
				must(fmt.Errorf("invalid archive entry: %s", f.Name))
			}
			files[f.Name] = b
		}
	}
	checks := strings.Split(strings.TrimSpace(string(files["SHA256SUMS"])), "\n")
	if len(checks) != len(files)-1 {
		must(fmt.Errorf("archive %s file count mismatch", path))
	}
	platform, suffix := "windows", ".exe"
	if isLinux {
		platform, suffix = "linux", ""
	}
	for name := range files {
		if strings.HasPrefix(name, "dist/") && !strings.HasPrefix(name, "dist/"+platform+"-amd64/") {
			panic("foreign platform file: " + name)
		}
	}
	count := 0
	for name := range files {
		if strings.HasPrefix(name, "dist/") {
			count++
		}
	}
	if count != len(version.Programs()) {
		panic("wrong platform binary count")
	}
	for _, name := range version.Programs() {
		bin := "dist/" + platform + "-amd64/" + name + suffix
		if isLinux {
			f, err := elf.NewFile(bytes.NewReader(files[bin]))
			must(err)
			if f.Machine != elf.EM_X86_64 {
				panic("not linux amd64: " + bin)
			}
		} else {
			f, err := pe.NewFile(bytes.NewReader(files[bin]))
			must(err)
			h, ok := f.OptionalHeader.(*pe.OptionalHeader64)
			if !ok || f.Machine != pe.IMAGE_FILE_MACHINE_AMD64 || (h.Subsystem == pe.IMAGE_SUBSYSTEM_WINDOWS_GUI) != (name == "norain-desktop") {
				panic("unexpected Windows target: " + bin)
			}
		}
		if fmt.Sprintf("%x", sha256.Sum256(files[bin])) != fileSHA256(bin) {
			must(fmt.Errorf("packaged binary differs: %s", bin))
		}
	}
	delete(files, "SHA256SUMS")
	for _, line := range checks {
		parts := strings.SplitN(line, "  ", 2)
		if len(parts) != 2 {
			must(fmt.Errorf("bad checksum line: %s", line))
		}
		data, ok := files[parts[1]]
		if !ok || fmt.Sprintf("%x", sha256.Sum256(data)) != parts[0] {
			must(fmt.Errorf("checksum mismatch for %s in %s", parts[1], path))
		}
		delete(files, parts[1])
	}
	return map[string]any{
		"archive":        filepath.ToSlash(path),
		"sha256":         fileSHA256(path),
		"files_verified": len(checks),
	}
}

func main() {
	defer func() {
		if err := recover(); err != nil {
			fmt.Fprintf(os.Stderr, "VERIFY FAILED: %v\n", err)
			os.Exit(1)
		}
	}()
	e2eOnly := flag.Bool("e2e-only", false, "exercise an existing Windows archive or Linux binaries in a temporary lab and print JSON")
	flag.Parse()
	if *e2eOnly {
		report := runPackagedE2E()
		must(json.NewEncoder(os.Stdout).Encode(report))
		if report["clean_shutdown"] != true {
			panic("unclean node shutdown")
		}
		return
	}
	must(os.MkdirAll("evidence/rc2", 0755))

	// 1. Run all Go unit & integration tests
	fmt.Println("[1/6] Running go test ./...")
	testOut, testStatus := runTests(".", nil)
	must(os.WriteFile("evidence/rc2/tests.txt", testOut, 0644))

	// 2. Run go vet
	fmt.Println("[2/6] Running go vet ./...")
	runGo(".", nil, "vet", "-mod=vendor", "./...")

	// 3. Build Windows & Linux amd64 binaries and package archives
	fmt.Println("[3/6] Building & packaging Windows and Linux binaries...")
	runGo(".", nil, "run", "-mod=vendor", "-trimpath", "./cmd/build")
	runGo(".", nil, "run", "-mod=vendor", "-trimpath", "./cmd/package")

	// 4. Offline reproducible rebuild from source ZIP with empty GOMODCACHE
	fmt.Println("[4/6] Verifying bit-for-bit offline rebuild from source archive...")
	tmpDir, err := os.MkdirTemp("", "norain-verify-*")
	must(err)
	defer os.RemoveAll(tmpDir)
	must(unzip("dist/"+version.Prefix+"source.zip", tmpDir))

	emptyCache, err := os.MkdirTemp(tmpDir, "empty-cache-")
	must(err)
	fmt.Println("[4/6] Running go build -mod=vendor ./... with a new empty GOMODCACHE")
	sourceBuildStart := time.Now()
	runGo(tmpDir, []string{"GOMODCACHE=" + emptyCache}, "build", "-mod=vendor", "./...")
	cacheFiles, err := os.ReadDir(emptyCache)
	must(err)
	sourceBuild := map[string]any{
		"command": "go build -mod=vendor ./...", "status": "passed",
		"source_sha256":               fileSHA256("dist/" + version.Prefix + "source.zip"),
		"empty_module_cache_at_start": true, "module_cache_entries_after_build": len(cacheFiles),
		"goproxy": "off", "elapsed_ms": time.Since(sourceBuildStart).Milliseconds(),
	}
	sourceTestOut, sourceTestStatus := runTests(tmpDir, []string{"GOMODCACHE=" + emptyCache})
	must(os.WriteFile("evidence/rc2/source-tests.txt", sourceTestOut, 0644))
	runGo(tmpDir, []string{"GOMODCACHE=" + emptyCache}, "run", "-mod=vendor", "-trimpath", "./cmd/build")
	runGo(tmpDir, []string{"GOMODCACHE=" + emptyCache}, "run", "-mod=vendor", "-trimpath", "./cmd/package")

	archivesRaw, err := os.ReadFile("dist/rc2-checksums.txt")
	must(err)
	archiveLines := strings.Split(strings.TrimSpace(string(archivesRaw)), "\n")
	if len(archiveLines) != 3 {
		must(errors.New("expected three release archives"))
	}
	installerRaw, err := os.ReadFile("dist/installer-checksums.txt")
	must(err)
	installerLines := strings.Split(strings.TrimSpace(string(installerRaw)), "\n")
	if len(installerLines) != 2 {
		panic("expected two installers")
	}
	for _, line := range append(archiveLines, installerLines...) {
		parts := strings.SplitN(line, "  ", 2)
		if len(parts) != 2 {
			must(fmt.Errorf("invalid archive checksum line: %s", line))
		}
		if fileSHA256(filepath.Join("dist", parts[1])) != parts[0] ||
			fileSHA256(filepath.Join(tmpDir, "dist", parts[1])) != parts[0] {
			must(fmt.Errorf("non-reproducible archive: %s", parts[1]))
		}
	}

	sumsRaw, err := os.ReadFile("dist/SHA256SUMS")
	must(err)
	sumLines := strings.Split(strings.TrimSpace(string(sumsRaw)), "\n")
	if len(sumLines) != 2*len(version.Programs()) {
		must(errors.New("expected eight binaries"))
	}
	binaries := []map[string]any{}
	for _, line := range sumLines {
		parts := strings.SplitN(line, "  ", 2)
		if len(parts) != 2 {
			must(fmt.Errorf("invalid binary checksum: %s", line))
		}
		sha, rel := parts[0], parts[1]
		if fileSHA256(rel) != sha || fileSHA256(filepath.Join(tmpDir, rel)) != sha {
			must(fmt.Errorf("binary hash mismatch: %s", rel))
		}
		var native any = "unverified"
		if (runtime.GOOS == "windows" && strings.HasSuffix(rel, ".exe")) ||
			(runtime.GOOS == "linux" && strings.Contains(rel, "/linux-")) {
			if strings.HasPrefix(filepath.Base(rel), "norain-desktop") {
				native = desktopSmoke(rel)
			} else {
				out, err := exec.Command(rel, "check", "--config", "configs/advanced.toml", "--json").Output()
				must(err)
				var parsed map[string]any
				must(json.Unmarshal(out, &parsed))
				if parsed["valid"] != true {
					must(fmt.Errorf("native smoke check failed for %s", rel))
				}
				native = parsed
			}
		}
		binaries = append(binaries, map[string]any{
			"file":       rel,
			"sha256":     sha,
			"reproduced": true,
			"native":     native,
		})
	}

	// 5. Audit packaged Windows & Linux archives
	fmt.Println("[5/6] Auditing packaged archives...")
	pkgAudit := map[string]any{
		"windows": auditArchive("dist/"+version.Prefix+"windows-amd64.zip", false),
		"linux":   auditArchive("dist/"+version.Prefix+"linux-amd64.tar.gz", true),
	}
	pkgJSON, _ := json.MarshalIndent(pkgAudit, "", "  ")
	must(os.WriteFile("evidence/rc2/packages.json", pkgJSON, 0644))

	// 6. Black-box multi-process E2E verification using compiled native binaries (100% pure Go)
	fmt.Println("[6/6] Running black-box multi-process E2E check (S1, S2, C1, C2)...")
	e2e := runPackagedE2E()
	e2eJSON, _ := json.MarshalIndent(e2e, "", "  ")
	must(os.WriteFile("evidence/rc2/e2e-go.json", e2eJSON, 0644))
	if e2e["clean_shutdown"] != true {
		must(fmt.Errorf("black-box E2E unclean shutdown: %v", e2e["shutdown_errors"]))
	}

	buildReport := map[string]any{
		"go":                  runtime.Version(),
		"platform":            runtime.GOOS + "/" + runtime.GOARCH,
		"tests":               "passed",
		"source_tests":        "passed",
		"test_suites":         testStatus,
		"source_test_suites":  sourceTestStatus,
		"source_build":        sourceBuild,
		"vet":                 "passed",
		"proxy":               "off",
		"verifier":            "go run ./cmd/verify",
		"version":             version.Current,
		"installers":          installerLines,
		"archives":            archiveLines,
		"archives_reproduced": true,
		"binaries":            binaries,
		"e2e_passed":          true,
	}
	buildJSON, _ := json.MarshalIndent(buildReport, "", "  ")
	must(os.WriteFile("evidence/rc2/build.json", buildJSON, 0644))
	fmt.Println("ALL PURE-GO VERIFICATION CHECKS PASSED!")
}

func desktopSmoke(exe string) map[string]any {
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	out, err := exec.CommandContext(ctx, exe, "--dry-run", "--json").Output()
	must(err)
	var parsed map[string]any
	must(json.Unmarshal(out, &parsed))
	if parsed["applied"] != false || parsed["network_io"] != false || parsed["open_browser"] != false || parsed["version"] != version.Current || parsed["role"] != "desktop" {
		panic("unexpected desktop dry-run result")
	}
	return parsed
}

func runPackagedE2E() map[string]any {
	if runtime.GOOS != "windows" {
		return runBlackBoxE2E(".")
	}
	const archive = "dist/" + version.Prefix + "windows-amd64.zip"
	auditArchive(archive, false)
	dir, err := os.MkdirTemp("", "norain-windows-*")
	must(err)
	defer func() { must(os.RemoveAll(dir)) }()
	must(unzip(archive, dir))
	versions := map[string]string{}
	for name, role := range map[string]string{"norain": "C", "norain-server": "S", "norains": "S+C", "norain-desktop": "desktop"} {
		rel := filepath.Join("dist", "windows-amd64", name+".exe")
		exe := filepath.Join(dir, rel)
		if fileSHA256(exe) != fileSHA256(rel) {
			panic("different extracted binary: " + name)
		}
		ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
		cmd := exec.CommandContext(ctx, exe, "--version", "--json")
		cmd.Dir = dir
		raw, err := cmd.Output()
		cancel()
		must(err)
		var v struct{ OS, Arch, Role, Version string }
		must(json.Unmarshal(raw, &v))
		if v.OS != "windows" || v.Arch != "amd64" || v.Role != role || v.Version != version.Current {
			panic("unexpected packaged version or role: " + name)
		}
		if role == "desktop" {
			desktopSmoke(exe)
		}
		versions[name] = v.Version
	}
	result := runBlackBoxE2E(dir)
	result["windows_archive_sha256"] = fileSHA256(archive)
	result["extracted_versions"] = versions
	return result
}

func runBlackBoxE2E(root string) map[string]any {
	suffix := ""
	platDir := "linux-amd64"
	if runtime.GOOS == "windows" {
		suffix = ".exe"
		platDir = "windows-amd64"
	}
	clientBin, err := filepath.Abs(filepath.Join(root, "dist", platDir, "norain"+suffix))
	must(err)
	serverBin, err := filepath.Abs(filepath.Join(root, "dist", platDir, "norain-server"+suffix))
	must(err)

	tmp, err := os.MkdirTemp("", "norain-e2e-*")
	must(err)
	defer os.RemoveAll(tmp)

	runJSON := func(bin string, args ...string) map[string]any {
		ctx, cancel := context.WithTimeout(context.Background(), 45*time.Second)
		defer cancel()
		out, err := exec.CommandContext(ctx, bin, append(args, "--json")...).CombinedOutput()
		if err != nil {
			must(fmt.Errorf("%s %v failed: %v\n%s", bin, args, err, string(out)))
		}
		var m map[string]any
		must(json.Unmarshal(out, &m))
		return m
	}

	lab := filepath.Join(tmp, "lab")
	runJSON(serverBin, "lab", "init", "--home", lab, "--yes")
	serverHome := filepath.Join(lab, "S1")
	apply := []string{"config", "apply", "--config", filepath.Join(root, "configs", "server.toml"), "--op", "server-policy", "--home", serverHome}
	if runJSON(serverBin, append(apply, "--dry-run")...)["applied"] != false {
		must(errors.New("config preview applied unexpectedly"))
	}
	if _, err := os.Stat(filepath.Join(serverHome, "settings.json")); !os.IsNotExist(err) {
		must(errors.New("config preview left settings behind"))
	}
	if runJSON(serverBin, apply...)["applied"] != true || runJSON(serverBin, apply...)["replayed"] != true {
		must(errors.New("config apply/replay failed"))
	}

	// Test config set (all-fields CLI) + dry-run install + dry-run gui
	cfgFile := filepath.Join(tmp, "test.toml")
	runJSON(clientBin, "config", "set", "network.listen_port=0", "features.proxy=true", "policy.default=proxy", "--config", cfgFile)
	instDry := runJSON(clientBin, "install", "--dir", filepath.Join(tmp, "bin"), "--dry-run")
	if instDry["applied"] != false {
		must(fmt.Errorf("install dry-run applied unexpectedly"))
	}
	guiDry := runJSON(clientBin, "gui", "--port", "0", "--no-open", "--dry-run")
	if guiDry["applied"] != false {
		must(fmt.Errorf("gui dry-run applied unexpectedly"))
	}

	// Start S1, S2, C1, C2 as independent OS processes
	const (
		stopCmdTimeout  = 5 * time.Second
		procWaitTimeout = 10 * time.Second
	)
	procs := map[string]*exec.Cmd{}
	ports := map[string]int{}
	shutdownErrors := []string{}
	stopNode := func(role string) error {
		p, ok := procs[role]
		if !ok || p == nil {
			return nil
		}
		delete(procs, role)
		bin := clientBin
		if strings.HasPrefix(role, "S") {
			bin = serverBin
		}
		var errs []string
		stopCtx, stopCancel := context.WithTimeout(context.Background(), stopCmdTimeout)
		stopOut, stopErr := exec.CommandContext(stopCtx, bin, "stop", "--home", filepath.Join(lab, role), "--json").CombinedOutput()
		stopCancel()
		if stopErr != nil {
			errs = append(errs, fmt.Sprintf("stop command failed: %v (%s)", stopErr, strings.TrimSpace(string(stopOut))))
		}

		waitCh := make(chan error, 1)
		go func() {
			waitCh <- p.Wait()
		}()

		timer := time.NewTimer(procWaitTimeout)
		defer timer.Stop()
		select {
		case waitErr := <-waitCh:
			if waitErr != nil {
				errs = append(errs, fmt.Sprintf("wait failed: %v", waitErr))
			}
		case <-timer.C:
			errs = append(errs, fmt.Sprintf("wait timed out after %s", procWaitTimeout))
			if p.Process != nil {
				if killErr := p.Process.Kill(); killErr != nil {
					errs = append(errs, fmt.Sprintf("kill failed: %v", killErr))
				}
			}
			reapTimer := time.NewTimer(2 * time.Second)
			select {
			case <-waitCh:
			case <-reapTimer.C:
			}
			reapTimer.Stop()
		}

		if len(errs) > 0 {
			msg := fmt.Sprintf("%s: %s", role, strings.Join(errs, "; "))
			shutdownErrors = append(shutdownErrors, msg)
			return errors.New(msg)
		}
		return nil
	}
	defer func() {
		for _, r := range []string{"C1", "C2", "S1", "S2"} {
			_ = stopNode(r)
		}
	}()

	origin := newProxyOrigin("C1", "S1", "tcp")
	defer origin.Close()
	quicOrigin := newProxyOrigin("C2", "S2", "quic")
	defer quicOrigin.Close()
	for _, role := range []string{"S1", "S2", "C1", "C2"} {
		bin := clientBin
		if strings.HasPrefix(role, "S") {
			bin = serverBin
		}
		home := filepath.Join(lab, role)
		args := []string{"start", "--home", home, "--json"}
		if role == "S1" {
			args = append(args, "--tcp-exit", origin.writePolicy(tmp))
		} else if role == "S2" {
			args = append(args, "--tcp-exit", quicOrigin.writePolicy(tmp), "--transport", "quic")
		}
		p := exec.Command(bin, args...)
		p.Stderr = os.Stderr
		must(p.Start())
		procs[role] = p
		rtPath := filepath.Join(home, "runtime.json")
		var rt struct{ Port int }
		for i := 0; i < 200; i++ {
			if b, err := os.ReadFile(rtPath); err == nil && json.Unmarshal(b, &rt) == nil && rt.Port > 0 {
				break
			}
			time.Sleep(25 * time.Millisecond)
		}
		if rt.Port == 0 {
			must(fmt.Errorf("node %s failed to start", role))
		}
		ports[role] = rt.Port
	}

	// Register C1 and C2 to BOTH S1 and S2
	runGo(".", nil, "run", "-mod=vendor", "-trimpath", "./examples/reference", filepath.Join(lab, "C1"), "S1", strconv.Itoa(ports["S1"]))
	for _, c := range []string{"C1", "C2"} {
		for _, s := range []string{"S1", "S2"} {
			reg := runJSON(clientBin, "connect", s+"@"+strconv.Itoa(ports[s]), "--home", filepath.Join(lab, c))
			if reg["registered"] != c || (s == "S1" && reg["ttl_seconds"] != float64(90)) {
				must(fmt.Errorf("registration failed: %v", reg))
			}
		}
	}
	probes := map[string]any{}
	for _, pair := range [][2]string{{"C1", "C2"}, {"C2", "C1"}, {"S1", "C1"}, {"C2", "S1"}} {
		src, dst := pair[0], pair[1]
		bin := clientBin
		if src == "S1" {
			bin = serverBin
		}
		reply := runJSON(bin, "network", "connect", dst, "--home", filepath.Join(lab, src))
		if reply["target"] != dst || reply["tls"] != "TLS1.3" || reply["state"] != "running" {
			must(fmt.Errorf("status probe %s to %s failed: %v", src, dst, reply))
		}
		probes[src+"->"+dst] = reply["tls"]
	}

	proxy := origin.verify(clientBin, serverBin, lab, runJSON)
	quicProxy := quicOrigin.verify(clientBin, serverBin, lab, runJSON)

	// Stop S1 -> verify failover to S2!
	must(stopNode("S1"))
	runJSON(serverBin, "config", "rollback", "--op", "restore", "--home", serverHome)
	current := runJSON(serverBin, "config", "current", "--home", serverHome)
	if current["settings"].(map[string]any)["network.directory_ttl"] != float64(60) {
		must(errors.New("config rollback failed"))
	}

	// Request & approve file_write grant, then transfer Chinese-named file over E2E relay via S2!
	reqRes := runJSON(clientBin, "client", "C2", "request", "file_write", "--ttl", "120", "--home", filepath.Join(lab, "C1"))
	grantID := reqRes["grant"].(map[string]any)["id"].(string)
	runJSON(clientBin, "client", "approve", grantID, "--home", filepath.Join(lab, "C2"))

	srcFile := filepath.Join(tmp, "黑盒测试.txt")
	must(os.WriteFile(srcFile, []byte("Norain pure-Go multi-process E2E payload"), 0600))
	tx := runJSON(clientBin, "transfer", "send", "C2", srcFile, "中文目录/黑盒.txt", "--path", "relay", "--home", filepath.Join(lab, "C1"))
	if tx["status"] != "completed" || tx["path"] != "relay" || tx["relay"] != "S2" {
		must(fmt.Errorf("black-box relay transfer failed: %+v", tx))
	}
	if fileSHA256(srcFile) != fileSHA256(filepath.Join(lab, "C2", "files", "中文目录", "黑盒.txt")) {
		must(errors.New("relay payload digest mismatch"))
	}
	runJSON(clientBin, "client", "revoke", grantID, "--home", filepath.Join(lab, "C2"))
	logs := runJSON(clientBin, "logs", "--home", filepath.Join(lab, "C2"))

	for _, r := range []string{"C1", "C2", "S2"} {
		_ = stopNode(r)
	}
	for role := range ports {
		if _, err := os.Stat(filepath.Join(lab, role, "runtime.json")); !os.IsNotExist(err) {
			shutdownErrors = append(shutdownErrors, role+": runtime state not removed")
		}
	}
	cleanShutdown := len(shutdownErrors) == 0
	res := map[string]any{
		"platform":                   runtime.GOOS + "/" + runtime.GOARCH,
		"multi_s_failover":           "S1->S2",
		"probes":                     probes,
		"nrp_proxy":                  proxy,
		"quic_proxy":                 quicProxy,
		"reference_status_verified":  true,
		"config_replay_and_rollback": true,
		"receiver_sha256_verified":   true,
		"grant_id":                   grantID,
		"transfer_relay":             tx,
		"audit_entries":              len(logs["entries"].([]any)),
		"clean_shutdown":             cleanShutdown,
	}
	if len(shutdownErrors) > 0 {
		res["shutdown_errors"] = shutdownErrors
	}
	return res
}
