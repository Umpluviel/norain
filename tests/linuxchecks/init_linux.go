//go:build linux && checksguest

package main

import (
	"context"
	"fmt"
	"net"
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
	fmt.Printf("SUMMARY packages=%d package_failures=%d tests_passed=%d subtests_passed=%d disabled=%d skipped=%d tests_failed=%d power_loss_passed=%d\n", len(tests), failures, all.tests, all.subtests, all.disabled, all.skipped, all.failed, all.power)
	require(failures == 0, fmt.Sprintf("%d package(s) failed", failures))
	fmt.Println("NORAIN_CHECKS_OK packages", len(tests))
}
