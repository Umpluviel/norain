//go:build linux && checksguest

package main

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"net"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"golang.org/x/sys/unix"
	"norain.local/norain/internal/identity"
)

func must(err error) {
	if err != nil {
		panic(err)
	}
}
func require(ok bool, message string) {
	if !ok {
		panic(message)
	}
}

// No test receives any of the host's environment or files.
func setup() {
	must(unix.Mount("proc", "/proc", "proc", 0, ""))
	cmd, err := os.ReadFile("/proc/cmdline")
	must(err)
	require(slices.Contains(strings.Fields(string(cmd)), "norain.guest=resourceguard"), "not a resourceguard guest")
	ifaces, err := net.Interfaces()
	must(err)
	require(len(ifaces) == 1 && ifaces[0].Name == "lo", "network not isolated")
	fd, err := unix.Socket(unix.AF_INET, unix.SOCK_DGRAM|unix.SOCK_CLOEXEC, 0)
	must(err)
	defer unix.Close(fd)
	ifr, err := unix.NewIfreq("lo")
	must(err)
	must(unix.IoctlIfreq(fd, unix.SIOCGIFFLAGS, ifr))
	ifr.SetUint16(ifr.Uint16() | unix.IFF_UP)
	must(unix.IoctlIfreq(fd, unix.SIOCSIFFLAGS, ifr))
	must(unix.Mount("tmpfs", "/tmp", "tmpfs", 0, "size=320m,mode=1777"))
	must(unix.Mount("sysfs", "/sys", "sysfs", unix.MS_RDONLY, ""))
	version, err := os.ReadFile("/proc/version")
	must(err)
	fmt.Println("GUEST", strings.Fields(string(version))[2], "loopback only, fresh tmpfs, no WAN test credentials")
}

// The identity package currently has no Linux-specific Go test. Verify
// private storage, enrollment, owner checks and revocation independently.
func identityProbe() {
	owner, err := identity.Generate("Owner", "127.0.0.1:40700")
	must(err)
	member, err := identity.Generate("Member", "")
	must(err)
	path := "/tmp/device.key"
	must(identity.Write(path, owner))
	info, err := os.Stat(path)
	must(err)
	require(info.Mode().Perm()&0077 == 0, "identity file not private")
	stored, err := identity.Read[identity.Keys](path)
	must(err)
	must(stored.Validate())
	require(stored.Device.ID() == owner.Device.ID(), "identity changed on reload")
	roster, err := identity.Create(stored)
	must(err)
	roster, err = roster.Invite(stored, member.Request())
	must(err)
	must(roster.Verify(owner.Device.ID()))
	_, err = roster.Remove(member, "Member")
	require(err != nil, "member altered the roster")
	revoked, err := roster.Remove(stored, "Member")
	must(err)
	must(revoked.Verify(stored.Device.ID()))
	_, found := revoked.Find(member.Device.ID())
	require(!found && revoked.Version > roster.Version, "revocation not applied")
	must(os.Remove(path))
	fmt.Println("SUPPLEMENTAL identity private_storage=ok enrollment=ok owner_only=ok revocation=ok")
}

type counts struct {
	tests, subtests, disabled, failed, skipped, power int
}

// Require an outcome for every registered test. Only WAN tests may be
// excluded. A new skip, truncated test output or a missing suite fails the run.
func suite(bin string, all *counts) bool {
	name := filepath.Base(bin)
	dir, err := os.MkdirTemp("/tmp", "suite-")
	must(err)
	defer os.RemoveAll(dir)
	ctx, cancel := context.WithTimeout(context.Background(), 320*time.Second)
	defer cancel()
	command := func(args ...string) *exec.Cmd {
		c := exec.CommandContext(ctx, bin, args...)
		c.Dir = dir
		c.Env = []string{"HOME=" + dir, "TMPDIR=" + dir, "GOMAXPROCS=2", "NORAIN_RESOURCE_GUEST=1", "LANG=C"}
		c.WaitDelay = 2 * time.Second
		return c
	}
	listed, err := command("-test.list=^(Test|Fuzz|Example)").CombinedOutput()
	must(err)
	expected := map[string]bool{}
	var s counts
	for _, test := range strings.Fields(string(listed)) {
		if strings.HasPrefix(test, "TestWAN") {
			fmt.Println("DISABLED", name, test, "requires external WAN profiles")
			s.disabled++
		} else {
			expected[test] = true
		}
	}
	fmt.Println("BEGIN", name)
	start := time.Now()
	out, err := command("-test.v", "-test.count=1", "-test.timeout=5m", "-test.skip=^TestWAN").CombinedOutput()
	data := strings.TrimSpace(string(out))
	lines := strings.Split(data, "\n")
	for _, line := range lines {
		trimmed := strings.TrimSpace(line)
		switch {
		case strings.HasPrefix(trimmed, "--- SKIP: "):
			s.skipped++
		case strings.HasPrefix(line, "--- FAIL: "):
			s.failed++
		case strings.HasPrefix(line, "--- PASS: "):
			test := strings.Fields(line)[2]
			delete(expected, test)
			s.tests++
			if name == "upgrade.test" && strings.HasPrefix(test, "TestPowerLoss") {
				s.power++
			}
		case strings.HasPrefix(trimmed, "--- PASS: "):
			s.subtests++
		}
	}
	ok := err == nil && strings.HasSuffix(data, "PASS") && s.tests > 0 && len(expected) == 0 && s.skipped == 0 && s.failed == 0 && !strings.Contains(data, "=== RUN   TestWAN")
	if name == "upgrade.test" && s.power == 0 {
		fmt.Println("MISSING upgrade.test TestPowerLoss*")
		ok = false
	}
	for _, line := range lines {
		if !ok || strings.HasPrefix(line, "--- PASS: ") || strings.HasPrefix(strings.TrimSpace(line), "--- PASS: TestPowerLoss") {
			fmt.Println(line)
		}
	}
	for test := range expected {
		fmt.Println("NOT_PASSED", name, test)
	}
	fmt.Printf("RESULT %s passed=%t tests=%d subtests=%d disabled=%d skipped=%d failed=%d elapsed=%s err=%v\n", name, ok, s.tests, s.subtests, s.disabled, s.skipped, s.failed, time.Since(start), err)
	all.tests += s.tests
	all.subtests += s.subtests
	all.disabled += s.disabled
	all.skipped += s.skipped
	all.failed += s.failed
	all.power += s.power
	return ok
}

func call(pass bool, file string, args ...string) {
	cmd := exec.Command(file, args...)
	cmd.Env = []string{"HOME=/tmp/home", "PATH=/bin", "TMPDIR=/tmp", "USER=root"}
	b, e := cmd.CombinedOutput()
	fmt.Printf("RUN %s %v %v %s\n", file, args, e, b)
	require((e == nil) == pass, "wrong exit")
}

// Exercise the actual desktop-host EOF contract, not a simulated signal.
func silentAndForce(bin string) {
	ctx, cancel := context.WithTimeout(context.Background(), 75*time.Second)
	defer cancel()
	launch := func(dir, op string) (*exec.Cmd, func() error) {
		c := exec.CommandContext(ctx, bin, "-dir", dir, op, "-loopback", "-family", "4")
		in, e := c.StdinPipe()
		must(e)
		c.Stderr = os.Stderr
		must(c.Start())
		for until := time.Now().Add(15 * time.Second); ; {
			if _, e := os.Stat(dir + "/status.json"); e == nil {
				break
			}
			require(time.Now().Before(until), "node failed to start "+dir)
			time.Sleep(100 * time.Millisecond)
		}
		return c, in.Close
	}
	dir := "/tmp/profile"
	original, closePipe := launch(dir, "desktop-host")
	must(closePipe())
	must(original.Wait())
	fmt.Println("PASS ordinary desktop pipe close stopped the owned core")
	core, closePipe := launch(dir, "desktop-host")
	var ep struct {
		Addr, Token string
		PID         int
	}
	raw, e := os.ReadFile(dir + "/control.key")
	must(e)
	must(json.Unmarshal(raw, &ep))
	require(ep.PID == core.Process.Pid, "wrong host PID")
	req, e := http.NewRequestWithContext(ctx, "POST", "http://"+ep.Addr+"/api", bytes.NewBufferString("{\"Action\":\"desktop-detach\"}"))
	must(e)
	req.Header.Set("Authorization", "Bearer "+ep.Token)
	reply, e := http.DefaultClient.Do(req)
	must(e)
	var msg struct{ Message string }
	must(json.NewDecoder(reply.Body).Decode(&msg))
	reply.Body.Close()
	require(msg.Message == "silent", "silent mode rejected")
	must(closePipe())
	time.Sleep(300 * time.Millisecond)
	pid, e := exec.Command(bin, "desktop-resume").Output()
	must(e)
	require(strings.TrimSpace(string(pid)) == fmt.Sprint(ep.PID), "could not reattach same PID")
	fmt.Println("PASS silent core still owns the same endpoint after window exit")
	call(true, bin, "stop")
	must(core.Wait())
	call(true, bin, "-dir", "/tmp/another", "network", "create", "-name", "Extra", "-addr", "127.0.0.1:40662")
	first, _ := launch(dir, "up")
	child, _ := launch(dir+"/networks/test", "up")
	other, _ := launch("/tmp/another", "up")
	must(os.WriteFile("/tmp/another/proxy-settings.json", []byte(`{"Enabled":true,"OnAvailable":true,"Mode":"global","Interface":"lo","Peer":"auto"}`), 0600))
	must(os.Remove("/tmp/another/control.key"))
	call(true, bin, "recover", "-force", "-apply")
	must(first.Wait())
	must(child.Wait())
	must(other.Wait())
	policy, e := os.ReadFile("/tmp/another/proxy-settings.json")
	must(e)
	var settings struct{ Enabled, OnAvailable bool }
	must(json.Unmarshal(policy, &settings))
	require(!settings.Enabled && !settings.OnAvailable, "orphaned node retained automatic proxy takeover")
	for _, d := range []string{dir, dir + "/networks/test", "/tmp/another"} {
		for _, f := range []string{"status.json", "control.key"} {
			_, e = os.Stat(d + "/" + f)
			require(os.IsNotExist(e), "stale "+f)
		}
		_, e = os.Stat(d + "/device.key")
		must(e)
	}
	fmt.Println("PASS global recovery stopped three cores, including outside profile tree without control.key")
}

func maintenanceProbe() {
	must(os.MkdirAll("/tmp/home", 0700))
	bin := "/tmp/product/norain3"
	call(true, "/setup", "--yes", "--dir", "/tmp/product", "--profile", "/tmp/profile", "--startup", "--shortcut")
	call(true, bin, "version")
	call(true, bin, "network", "create", "-name", "Lab", "-addr", "127.0.0.1:40660")
	call(true, bin, "networks", "add", "test")
	call(true, bin, "-network", "test", "network", "create", "-name", "Child", "-addr", "127.0.0.1:40661")
	pref := "/tmp/profile/proxy-settings.json"
	originalPolicy := []byte(`{"Enabled":true,"OnAvailable":true,"Mode":"global","Interface":"lo","Peer":"auto","Custom":77}`)
	must(os.WriteFile(pref, originalPolicy, 0600))
	call(true, bin, "recover")
	b, err := os.ReadFile(pref)
	must(err)
	require(string(b) == string(originalPolicy), "preview changed policy")
	call(true, bin, "recover", "-apply")
	call(true, bin, "recover", "-apply")
	b, err = os.ReadFile(pref)
	must(err)
	var p struct {
		Enabled, OnAvailable bool
		Custom               int
		Mode                 string
	}
	must(json.Unmarshal(b, &p))
	require(!p.Enabled && !p.OnAvailable && p.Custom == 77 && p.Mode == "global", "repair did not preserve disabled policy")
	call(true, bin, "uninstall")
	must(os.WriteFile("/tmp/product/my-data", []byte("keep"), 0600))
	must(os.WriteFile("/tmp/profile/write.lock", []byte("busy"), 0600))
	call(false, bin, "uninstall", "-apply")
	must(os.Remove("/tmp/profile/write.lock"))
	doc := "/tmp/product/README.md"
	original, e := os.ReadFile(doc)
	must(e)
	must(os.WriteFile(doc, []byte("changed"), 0644))
	call(false, bin, "uninstall", "-apply")
	if _, e = os.Stat("/package.zip"); e == nil {
		must(os.Remove("/tmp/product/THIRD-PARTY-NOTICES.txt"))
		call(true, bin, "repair")
		call(false, bin, "repair", "-package", "/package.zip", "-sha256", "bad", "-apply")
		b, e = os.ReadFile(doc)
		must(e)
		require(string(b) == "changed", "failed validation changed installation")
		call(true, bin, "repair", "-package", "/package.zip", "-apply")
		b, e = os.ReadFile(doc)
		must(e)
		require(bytes.Equal(b, original), "altered document not restored")
		_, e = os.Stat("/tmp/product/THIRD-PARTY-NOTICES.txt")
		must(e)
	} else {
		must(os.WriteFile(doc, original, 0644))
	}
	must(os.WriteFile("/tmp/profile/desktop-tray-exit", []byte("silent"), 0600))
	call(true, bin, "reset")
	_, e = os.Stat(pref)
	must(e)
	call(true, bin, "reset", "-apply")
	for _, f := range []string{pref, "/tmp/profile/desktop-tray-exit"} {
		_, e = os.Stat(f)
		require(os.IsNotExist(e), "preference not cleared")
	}
	silentAndForce(bin)
	call(true, bin, "uninstall", "-apply")
	for _, p := range []string{bin, "/tmp/product/norain.profile", "/tmp/home/.local/bin/norain3", "/tmp/home/.config/systemd/user/norain3.service", "/tmp/home/.local/share/applications/norain3.desktop"} {
		_, e = os.Lstat(p)
		require(os.IsNotExist(e), "remaining "+p)
	}
	for _, p := range []string{"/tmp/product/my-data", "/tmp/profile/device.key", "/tmp/profile/networks/test/device.key", "/tmp/profile/network.nri"} {
		_, e = os.Stat(filepath.Clean(p))
		must(e)
	}
	// The retained personal file must prevent reusing a nonempty directory
	// without an installation marker. Reinstall into a fresh program directory.
	call(false, "/setup", "--yes", "--dir", "/tmp/product", "--profile", "/tmp/profile")
	bin = "/tmp/reinstalled/norain3"
	call(true, "/setup", "--yes", "--dir", "/tmp/reinstalled", "--profile", "/tmp/profile")
	must(os.WriteFile("/tmp/reinstalled/my-data", []byte("personal"), 0600))
	must(os.WriteFile("/tmp/profile/my-transfer.txt", []byte("user file"), 0600))
	call(true, bin, "uninstall", "-purge")
	_, e = os.Stat("/tmp/profile/device.key")
	must(e)
	call(true, bin, "uninstall", "-purge", "-apply")
	for _, d := range []string{"/tmp/profile", "/tmp/profile/networks/test"} {
		for _, f := range []string{"device.key", "network.nri", "membership.guard"} {
			_, e = os.Lstat(d + "/" + f)
			require(os.IsNotExist(e), "private profile data retained "+d+"/"+f)
		}
	}
	for _, p := range []string{"/tmp/product/my-data", "/tmp/reinstalled/my-data", "/tmp/profile/my-transfer.txt", "/tmp/another/device.key"} {
		_, e = os.Stat(p)
		must(e)
	}
	fmt.Println("PASS purge removed both identities but kept user files and independent profile")
	fmt.Println("NORAIN33_MAINTENANCE_PASS")
}

func main() {
	if os.Getpid() != 1 || os.Getenv("NORAIN_CHECKS") != "1" {
		os.Exit(2)
	}
	defer func() {
		if problem := recover(); problem != nil {
			fmt.Println("NORAIN_CHECKS_FAIL", problem)
		}
		unix.Reboot(unix.LINUX_REBOOT_CMD_POWER_OFF)
	}()
	setup()
	tests, err := filepath.Glob("/bin/*.test")
	must(err)
	require(len(tests) > 0, "empty suite")
	// Run the timing-sensitive mesh checks first, before any unrelated
	// suite opens transient listeners or creates application state.
	i := slices.Index(tests, "/bin/network.test")
	require(i >= 0, "missing network tests")
	tests[0], tests[i] = tests[i], tests[0]
	failures := 0
	var all counts
	for _, test := range tests {
		if !suite(test, &all) {
			failures++
		}
	}
	identityProbe()
	if _, e := os.Stat("/setup"); e == nil {
		maintenanceProbe()
	} else if !os.IsNotExist(e) {
		panic(e)
	}
	fmt.Printf("SUMMARY packages=%d package_failures=%d tests_passed=%d subtests_passed=%d disabled=%d skipped=%d tests_failed=%d power_loss_passed=%d\n", len(tests), failures, all.tests, all.subtests, all.disabled, all.skipped, all.failed, all.power)
	require(failures == 0, fmt.Sprintf("%d package(s) failed", failures))
	fmt.Println("NORAIN_CHECKS_OK packages", len(tests))
}
