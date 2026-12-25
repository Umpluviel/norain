// Command regression checks exact test execution in the three independent verbose logs.
// Keep package-qualified IDs stable. Changes require an explicit review of this matrix.
package main

import (
	"encoding/json"
	"flag"
	"fmt"
	"os"
	"path/filepath"
	"strings"
)

type group struct {
	area, pkg, names string
	windowsOnly      bool
}

var required = []group{
	{"R03", "cmd/setup[norain_setup,norain_fixture]", "TestPreviousReleaseMaintenance TestInstallLifecycle TestInstallRollbackAtManifest TestPayloadArchive/windows TestPayloadArchive/linux", false},
	{"R03", "cmd/setup[norain_setup,norain_fixture]", "TestConsoleCommandCompatibility TestConsoleCommandInvalidInput TestConsoleCommandUTF16Limit", true},
	{"R03", "cmd/setup[norain_settings]", "TestLoginInstalledComponents TestConsoleCommandCompatibility TestConsoleCommandInvalidInput TestConsoleCommandUTF16Limit", true},
	{"R05", "internal/app", "TestC03ClientServerRoles TestC17DisposableIdentities TestC17ProxyExitLifecycle TestForwardQUICStreams/reliable-stream TestForwardTCPReverseHalfClose TestOverviewLaunchDefaults TestOverviewAuthorizedPaths/tcp TestOverviewAuthorizedPaths/quic TestOverviewReverseHalfClose/tcp TestOverviewReverseHalfClose/quic", false},
	{"R05", "internal/config", "TestRoutingSampleAndRedaction TestPublishedConfigSchema", false},
	{"R05", "internal/nrp", "TestC04C09TCPIdentity TestSprintFilesGrantLifecycle TestSprintFilesDirectDropRelayResume TestE2ERelayAndRevocation TestCriticLivePauseResumeRealBytesAndShutdownRecovery TestTCPExitRelayModes TestB03S04TransferQueueTaskIDCancelAndTimeout TestTransferReplyTimeoutPhases TestQUICExitLifecycle TestQUICExitNoFallback TestQUICExitIdentityAndALPN TestQUICExitReliableHalfClose TestQUICExitOriginHalfClose", false},
	{"R05", "cmd/package", "TestSprintSnapshot TestSourceExcludesLocalSetupArtifacts", false},
	{"R05", "cmd/verify", "TestProxyDenialRequiresForbidden TestOverviewPathChecksIdentityAndCounters TestQUICVerificationRejectsFallback", false},
	{"N", "internal/nrp", "TestMuxIPTunnel TestMuxDatagramAndStreams TestMuxDatagramIsolationAndRecovery TestMuxForcedAndAuto TestMuxAutoUnavailableAndLocatorChange TestMuxParallelCloseAndExpiry", false},
	{"N", "internal/app", "TestForwardDatagramPreview TestForwardDatagramMultiplex TestForwardTransportModes", false},
	{"U", "internal/desktop", "TestDesktopLoopback TestDesktopOwnership TestDesktopStatus TestDesktopFrames TestDesktopAccounting", false},
	{"U", "internal/desktop", "TestDesktopWindowsControls TestDesktopDPI", true},
	{"D", "internal/app", "TestConfiguredDNSProxy TestDNSUpdateRollback TestDNSImport TestDNSLookupCommand TestMultiExitDNS", false},
	{"D", "internal/dnsroute", "TestTransports TestGroupBoundaries TestFraming TestEncryptedDNSRejects TestCancellationStopsGroup", false},
	{"D", "internal/routing", "TestDatasetRouting TestRoutePrecedence", false},
	{"V", "internal/netplane", "TestWindowsTUNLifecycle TestWindowsTUNRollback TestWindowsTUNFrames TestWindowsTUNConcurrentClose", true},
	{"V", "internal/netplane", "TestAddressPool TestIPFragmentWindow TestTunnelAddressPolicy", false},
	{"A", "internal/proto", "TestHTTPConnectAndAuth TestHTTPSProxyTLS13 TestSOCKS5TCPAndUDP TestStandardProxyClients TestStandardAbsoluteHTTP", false},
	{"V", "internal/app", "TestTUNPlanCLI TestTUNPlanRejectsInvalidCLI TestTUNPlanPoolCLI", false},
	{"U", "cmd/norain-desktop", "TestDesktopPreview", false},
	{"H", "internal/app", "TestHY2Commands", false},
	{"H", "internal/proto", "TestHY2Standard TestHY2FixedForward TestHY2URI", false},
	{"R02", "internal/app[norain_crosshost]", "TestC17SegmentAccounting TestC17SegmentAccounting/exit TestC17SegmentAccounting/client", true},
}

type count struct{ run, pass, skip int }

func check(log string, guest bool, groups []group) (map[string][]string, error) {
	events := map[string]count{}
	pending := map[string]count{}
	// Shared Windows setup tests run in both tagged builds. Use the actual
	// go test flags, not the display label, to distinguish the two executions.
	tag := ""
	for _, line := range strings.Split(log, "\n") {
		f := strings.Fields(line)
		if len(f) < 2 {
			continue
		}
		if !guest && len(f) >= 4 && f[0] == "===" && f[2] == "go" && f[3] == "test" {
			if len(pending) > 0 {
				return nil, fmt.Errorf("incomplete suite before %s", f[1])
			}
			tag = ""
			for _, arg := range f[4:] {
				if tags, found := strings.CutPrefix(arg, "-tags="); found {
					if tag != "" || tags == "" {
						return nil, fmt.Errorf("invalid build tags in %q", line)
					}
					tag = "[" + tags + "]"
				}
			}
			continue
		}
		if (!guest && f[0] == "ok" && strings.HasPrefix(f[1], "norain.local/norain/")) || (guest && f[0] == "NORAIN_VM_SUITE_OK") {
			pkg := strings.TrimPrefix(f[1], "norain.local/norain/")
			if guest && pkg == "cmd/setup" {
				// The guest runs a single build with scripts/linuxvm.testTags.
				pkg += "[norain_setup,norain_fixture]"
			} else {
				pkg += tag
			}
			for name, c := range pending {
				id := pkg + "." + name
				if _, ok := events[id]; ok || c.run > 1 || c.pass+c.skip > 1 {
					return nil, fmt.Errorf("duplicate test %s", id)
				}
				events[id] = c
			}
			clear(pending)
			continue
		}
		if len(f) < 3 {
			continue
		}
		name := f[2]
		c := pending[name]
		switch f[0] + " " + f[1] {
		case "=== RUN":
			c.run++
		case "--- PASS:":
			c.pass++
		case "--- SKIP:":
			c.skip++
		case "--- FAIL:":
			return nil, fmt.Errorf("test failed: %s", name)
		default:
			continue
		}
		pending[name] = c
	}
	if len(pending) != 0 {
		return nil, fmt.Errorf("incomplete test suite")
	}
	for id, c := range events {
		if id == "internal/app.TestProcessGuard" && guest && c == (count{run: 1, skip: 1}) && strings.Contains(log, "INET_DIAG not available in diskless guest") {
			// The orchestration script requires a separate guest with INET_DIAG enabled.
			continue
		}
		if c.skip > 0 && id != "internal/nrp.TestLargeTransfer1GiB" && id != "internal/nrp.TestLargeTransfer10GiB" && id != "internal/desktop.TestDesktopTkControls" {
			return nil, fmt.Errorf("unreviewed skip: %s", id)
		}
	}
	result := map[string][]string{}
	for _, g := range groups {
		if guest && g.windowsOnly {
			continue
		}
		for _, name := range strings.Fields(g.names) {
			id := g.pkg + "." + name
			if c := events[id]; c != (count{run: 1, pass: 1}) {
				return nil, fmt.Errorf("%s %s: expected one run and pass, got %+v", g.area, id, c)
			}
			for sub, child := range events {
				if strings.HasPrefix(sub, id+"/") && child != (count{run: 1, pass: 1}) {
					return nil, fmt.Errorf("required subtest %s: %+v", sub, child)
				}
			}
			result[g.area] = append(result[g.area], id)
		}
	}
	return result, nil
}
func main() {
	dir := flag.String("evidence", "evidence/rc2", "directory with Windows, source and Linux guest logs")
	flag.Parse()
	results := map[string]map[string][]string{}
	for _, file := range []string{"tests.txt", "source-tests.txt", "linux-guest.txt"} {
		raw, err := os.ReadFile(filepath.Join(*dir, file))
		if err != nil {
			panic(err)
		}
		checks := required
		if file == "linux-guest.txt" {
			checks = append(checks, group{"U", "internal/desktop", "TestDesktopHeadless", false})
		}
		result, err := check(string(raw), file == "linux-guest.txt", checks)
		if err != nil {
			panic(file + ": " + err.Error())
		}
		results[file] = result
	}
	data, err := json.MarshalIndent(results, "", "  ")
	if err != nil {
		panic(err)
	}
	if err = os.WriteFile(filepath.Join(*dir, "required-tests.json"), data, 0644); err != nil {
		panic(err)
	}
	fmt.Println("Verified all mandatory tests in three logs")
}
