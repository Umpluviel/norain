package main

import (
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"norain.local/norain/internal/proxy"
)

func TestForceRecoveryQuarantinesOnlyConfirmedDNS(t *testing.T) {
	for _, scenario := range []string{"confirmed", "reset failed", "changed", "wrong type", "oversize", "route failure"} {
		t.Run(scenario, func(t *testing.T) {
			d := profile(t.TempDir())
			file := d.path("dns-lease.json")
			original := "{"
			if scenario == "oversize" {
				original = strings.Repeat("x", 5000)
			}
			write := func(path, data string) {
				t.Helper()
				if err := os.WriteFile(path, []byte(data), 0600); err != nil {
					t.Fatal(err)
				}
			}
			if scenario == "wrong type" {
				if err := os.Mkdir(file, 0700); err != nil {
					t.Fatal(err)
				}
			} else {
				write(file, original)
			}
			if scenario == "route failure" {
				write(d.path("routes-recovery.json"), "{")
			}
			if err := proxy.RecoverDNS(string(d), "norain3"); err == nil {
				t.Fatal("ordinary recovery accepted invalid lease")
			}
			resetErr := errors.New("simulated system reset failure")
			calls := 0
			err := forceProfiles(map[profile]bool{d: true}, func() error {
				calls++
				if _, e := os.Lstat(file); e != nil {
					t.Fatal("removed before confirmed global reset", e)
				}
				if scenario == "reset failed" {
					return resetErr
				}
				if scenario == "changed" {
					write(file, "[")
				}
				return nil
			})
			if calls != 1 {
				t.Fatal("global reset not run exactly once")
			}
			backups, _ := filepath.Glob(d.path("dns-recovery-*/dns-lease.json"))
			if scenario == "reset failed" || scenario == "changed" || scenario == "wrong type" {
				if err == nil || len(backups) > 0 {
					t.Fatal("discarded unconfirmed journal", err)
				}
				if scenario == "reset failed" && !errors.Is(err, resetErr) {
					t.Fatal(err)
				}
				if _, e := os.Lstat(file); e != nil {
					t.Fatal(e)
				}
				return
			}
			if len(backups) != 1 {
				t.Fatal("missing diagnostic copy", err)
			}
			if b, e := os.ReadFile(backups[0]); e != nil || string(b) != original {
				t.Fatal("lost original data", e)
			}
			if e := proxy.RecoverDNS(string(d), "norain3"); e != nil {
				t.Fatal(e)
			}
			if scenario == "route failure" {
				if err == nil || d.checkNoLeases() == nil {
					t.Fatal("unrelated recovery fault hidden")
				}
				return
			}
			if err != nil || d.checkNoLeases() != nil {
				t.Fatal("DNS blocked startup or archival", err)
			}
		})
	}
}

func TestForceResetScope(t *testing.T) {
	var actions []string
	simulated := errors.New("simulated DNS failure")
	err := resetWindowsNetwork(func(name string, args ...string) error {
		actions = append(actions, name+" "+strings.Join(args, " "))
		if len(actions) == 1 {
			return simulated
		}
		return nil
	})
	if !errors.Is(err, simulated) || len(actions) != 2 || actions[1] != "netsh.exe winsock reset" {
		t.Fatal("reset skipped an operation or masked a failure", actions, err)
	}
	for _, deny := range []string{"Set-NetIP", "Remove-Net", "-GpoName", "ip reset", "Restart-NetAdapter"} {
		if strings.Contains(actions[0], deny) {
			t.Fatal(deny)
		}
	}
	// Replace every system cmdlet with a fixture before evaluating the script.
	fake := strings.NewReplacer("Get-DnsClientServerAddress", "Read-StubAddress", "Set-DnsClientServerAddress", "Set-StubAddress", "Get-DnsClientNrptRule", "Read-StubRules", "Remove-DnsClientNrptRule", "Remove-StubRule", "Clear-DnsClientCache", "Clear-StubCache").Replace(forceDNS)
	if strings.Contains(fake, "DnsClient") {
		t.Fatal("unmocked command")
	}
	setup := `
$ErrorActionPreference="Stop"
$script:rules=@("a","b")
function Read-StubAddress {foreach($n in 3,3,8){[pscustomobject]@{InterfaceIndex=$n}}}
function Set-StubAddress($InterfaceIndex,[switch]$ResetServerAddresses){if(!$ResetServerAddresses){throw "reset missing"}; "link $InterfaceIndex"}
function Read-StubRules {foreach($n in $script:rules){[pscustomobject]@{Name=$n}}}
function Remove-StubRule($Name,[switch]$Force){$script:rules=@($script:rules|Where-Object {$_ -ne $Name});"rule $Name"}
function Clear-StubCache {"flush"}
`
	out, e := exec.Command("powershell.exe", "-NoProfile", "-NonInteractive", "-Command", setup+fake).CombinedOutput()
	if e != nil || strings.Join(strings.Fields(string(out)), " ") != "link 3 link 8 rule a rule b flush" {
		t.Fatalf("%s %v", out, e)
	}
}
