//go:build linux && tunguardguest

package main

import (
	"bytes"
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"net"
	"net/netip"
	"os"
	"os/exec"
	"strings"
	"time"

	"norain.local/norain/internal/resourceguard"
)

// Check both the effective kernel table and the live API. A custom family
// alone does not identify which prefixes the old program actually captured.
func checkPolicy(family string) int {
	await(func() bool {
		var s struct {
			Mode, Rules, Family, TunName, PhysicalInterface, SelectedExit, IP string
			System                                                            bool
			Exits                                                             []struct{ Device, State string }
		}
		must(json.Unmarshal([]byte(cli(consumer, "proxy", "list")), &s))
		return s.System && s.IP == "10.66.0.2" && s.TunName == "home0" &&
			s.Mode == "custom" && s.Rules == "MATCH,REJECT" && s.Family == family &&
			s.PhysicalInterface == "lan" && s.SelectedExit == "Exit" &&
			len(s.Exits) == 1 && s.Exits[0].Device == "Exit" && s.Exits[0].State == "ready"
	}, "exact capture policy, ready exit and adapter")
	var routes []struct{ Dst, Dev string }
	must(json.Unmarshal([]byte(ip("-j", "-4", "route", "show", "table", "40663")), &routes))
	require(len(routes) == 1 && routes[0].Dev == "home0" && routes[0].Dst == "198.51.100.0/24", "CIDR changed")
	require(strings.Contains(ip("route", "get", target), "dev home0 table 40663"), "capture inactive")
	require(strings.Contains(ip("route", "get", "198.51.101.42"), "dev lan "), "capture expanded")
	require(read("/etc/resolv.conf") == "nameserver 127.0.0.53\n", "custom CIDR changed resolver")
	d, e := net.InterfaceByName("home0")
	must(e)
	return d.Index
}

func checkCaptureRange(legacy bool) {
	check := resourceguard.ConfirmedCapture
	if legacy {
		check = resourceguard.LegacyCapture
	}
	captured, err := check("home0", netip.MustParseAddr("10.66.0.2"))
	must(err)
	require(len(captured) == 1 && captured[0].String() == "198.51.100.0/24", "wrong confirmed capture range")
}

func migrateCapture(tunnel *exec.Cmd, legacy string) {
	family := "custom"
	if legacy == "3.0.0" {
		// The 3.0.0 state API omitted Family. Require an explicit
		// custom range on the upgraded core and unchanged DNS throughout.
		family = ""
	}
	before := checkPolicy(family)
	_, err := os.Stat(consumer + "/proxy-settings.json")
	require(os.IsNotExist(err), "expected legacy runtime-only policy")
	fmt.Printf("%s Family=%q %s\n", legacy, family, ip("-details", "-4", "route", "show", "table", "40663"))
	fmt.Println(ip("-details", "-4", "rule", "show"))
	checkCaptureRange(true)
	ordinaryProbe(true)
	verifyIdentity := func(key, roster string) {
		require(key == read(consumer+"/device.key") && roster == read(consumer+"/network.nri"), "consumer identity or roster mismatch")
	}
	key, roster := read(consumer+"/device.key"), read(consumer+"/network.nri")
	original := sha256.Sum256([]byte(read(installed)))
	// A late desktop integration conflict forces a real restart of the old core.
	desktop := installHome + "/.local/share/applications"
	must(os.MkdirAll(desktop, 0700))
	file := desktop + "/norain3.desktop"
	must(os.WriteFile(file, []byte("foreign"), 0600))
	started := time.Now()
	if _, err := os.Stat("/late"); err == nil {
		lateFailure(read("/late"), tunnel.Process.Pid)
	} else {
		invoke("正在恢复原程序", "/setup", "--yes", "--dir", installDir, "--shortcut")
	}
	if err := tunnel.Wait(); err != nil {
		// The old core can close its ephemeral TUN before deleting the associated
		// route. Only this exact ENODEV is tolerable. Verify the replacement
		// interface, effective policy and final rule cleanup independently.
		raw := strings.TrimSpace(tunnel.Stderr.(*bytes.Buffer).String())
		const gone = "norain3: ip -4 route del 198.51.100.0/24 dev home0 table 40663: exit status 1 Cannot find device \"home0\""
		require(tunnel.ProcessState.ExitCode() == 1 && raw == gone, fmt.Sprintf("unexpected %s exit: %v %s", legacy, err, raw))
		fmt.Println("WARN", legacy, "exited 1 after early TUN removal:", raw)
	}
	verifyIdentity(key, roster)
	require(original == sha256.Sum256([]byte(read(installed))) && read(file) == "foreign", "rollback did not preserve installed files")
	rolledBack := checkPolicy(family)
	checkCaptureRange(true)
	require(rolledBack != before, "old process did not restart during rollback")
	ordinaryProbe(true)
	fmt.Printf("PASS active capture rollback %s ifindex %d -> %d CIDR=198.51.100.0/24 Exit=ready MATCH,REJECT duration=%v\n", legacy, before, rolledBack, time.Since(started))
	started = time.Now()
	invoke("", "/setup", "--yes", "--dir", installDir)
	verifyIdentity(key, roster)
	require(sha256.Sum256([]byte(read(installed))) == sha256.Sum256([]byte(read("/norain3"))), "unexpected upgraded binary")
	now := checkPolicy("custom")
	require(now != rolledBack, "old process did not restart during upgrade")
	var health struct {
		System bool
		Proxy  bool `json:"proxy_active"`
		Exit   bool `json:"exit_ready"`
	}
	must(json.Unmarshal([]byte(invoke("", installed, "upgrade", "health", "-json")), &health))
	require(health.System && health.Proxy && health.Exit, "proxy did not recover after upgrade")
	fmt.Printf("PASS active capture upgrade %s -> %s ifindex %d -> %d CIDR=198.51.100.0/24 Exit=ready MATCH,REJECT duration=%v\n", legacy, invoke("", installed, "version"), rolledBack, now, time.Since(started))
}
