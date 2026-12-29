//go:build windows

package proxy

import (
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

func TestDNSLeaseRecovery(t *testing.T) {
	path := filepath.Join(t.TempDir(), "dns-lease.json")
	var first dnsLease
	configure := func(script string) (string, error) {
		l, err := readDNSLease(path)
		if err != nil || !strings.Contains(script, l.Owner) || !strings.Contains(script, "Add-DnsClientNrptRule") {
			t.Fatal("missing lease before change", err)
		}
		first = l
		return "{7482deb5-80e4-4b7e-9f00-93908cf43e24}", nil
	}
	_, err := configureDNSLease(path, "norain3", "198.18.0.53", configure)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := configureDNSLease(path, "other", "198.18.0.53", configure); err == nil {
		t.Fatal("lease overwritten")
	}
	calls := 0
	cleanup := func(script string) (string, error) {
		calls++
		if !strings.Contains(script, first.Owner) || !strings.Contains(script, "7482deb5-80e4-4b7e-9f00-93908cf43e24") || !strings.Contains(script, "Remove-DnsClientNrptRule") {
			t.Fatal("wrong recovery target")
		}
		if calls == 1 {
			return "", errors.New("simulated command failure")
		}
		return "", nil
	}
	if recoverDNS(path, nil, cleanup) == nil {
		t.Fatal("ignored failed recovery")
	}
	if err := recoverDNS(path, nil, cleanup); err != nil {
		t.Fatal(err)
	}
	if err := recoverDNS(path, nil, cleanup); err != nil || calls != 2 {
		t.Fatal("repeated cleanup touched DNS", err)
	}
	if err := os.WriteFile(path, []byte("{}"), 0600); err != nil {
		t.Fatal(err)
	}
	if recoverDNS(path, nil, cleanup) == nil || calls != 2 {
		t.Fatal("corrupt journal used")
	}
}

func TestActiveDNSLeaseMissingJournal(t *testing.T) {
	path := filepath.Join(t.TempDir(), "dns-lease.json")
	calls := 0
	const id = "{7482deb5-80e4-4b7e-9f00-93908cf43e24}"
	undo, err := configureDNSLease(path, "norain3", "198.18.0.53", func(s string) (string, error) {
		if strings.Contains(s, "Remove-DnsClientNrptRule") && strings.Contains(s, id) {
			calls++
		}
		return id, nil
	})
	if err != nil {
		t.Fatal(err)
	}
	if err = os.Remove(path); err != nil {
		t.Fatal(err)
	}
	if err = undo(); err != nil || calls != 1 {
		t.Fatal(err, calls)
	}
}

func TestDNSLeaseAcquireFailure(t *testing.T) {
	path := filepath.Join(t.TempDir(), "dns-lease.json")
	count := 0
	undo, err := configureDNSLease(path, "Lab VPN", "fd66:6e6f:7261:696e::53", func(string) (string, error) {
		count++
		if count < 3 {
			return "", errors.New("interrupted")
		}
		return "", nil
	})
	if err == nil || undo == nil || count != 2 {
		t.Fatal("missing cleanup after partial failure")
	}
	if err := undo(); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Lstat(path); !os.IsNotExist(err) {
		t.Fatal("retained lease after successful cleanup")
	}
}

func TestNRPTMockOwnership(t *testing.T) {
	// Run the actual filtering logic. Replace all DNS cmdlets with test-only
	// names and disable module loading. No real system policy is consulted.
	l := dnsLease{Interface: "Lab VPN", DNS: "198.18.0.53", Owner: strings.Repeat("1", 32), RuleID: "{7482deb5-80e4-4b7e-9f00-93908cf43e24}"}
	mock := strings.NewReplacer("Get-DnsClientNrptRule", "Test-Read", "Add-DnsClientNrptRule", "Test-Add", "Remove-DnsClientNrptRule", "Test-Remove", "Clear-DnsClientCache", "Test-Clear")
	prefix := `
$ErrorActionPreference='Stop'
$PSModuleAutoLoadingPreference='None'
$rules=@()
function Test-Read { $rules }
function Test-Add($DisplayName,$Comment,$Namespace,$NameServers,[switch]$PassThru) {
  $script:rules=@([pscustomobject]@{Name='{7482deb5-80e4-4b7e-9f00-93908cf43e24}';DisplayName=$DisplayName;Comment=$Comment;Namespace=$Namespace;NameServers=$NameServers})
  if ($PassThru){$script:rules[0]}
}
function Test-Remove($Name,[switch]$Force) {
  if ($Name -ne $rules[0].Name) {throw 'Unexpected rule'}
  $script:rules=@()
}
function Test-Clear {}
`
	add := mock.Replace(l.script(true))
	remove := mock.Replace(l.script(false))
	script := prefix + add + `
if ($rules.Count -ne 1) {throw 'Missing rule'}
$rule=$rules[0]
$marker=$rule.Comment
$rule.Comment='external'
` + remove + `
if ($rules.Count -ne 1) {throw 'Removed unrelated rule'}
$refused=$false
try {
` + add + `
} catch { $refused=$true }
if (!$refused) {throw 'Overwrote existing rule'}
$rule.Comment=$marker
$rule.NameServers='203.0.113.1'
$refused=$false
try {
` + remove + `
} catch { $refused=$true }
if (!$refused -or $rules.Count -ne 1) {throw 'Changed rule removed'}
$rule.NameServers=@('198.18.0.53')
$rule.Name='{aaa2deb5-80e4-4b7e-9f00-93908cf43e24}'
$refused=$false
try {
` + remove + `
} catch { $refused=$true }
if (!$refused -or $rules.Count -ne 1) {throw 'Replacement rule removed'}
$rule.Name='{7482deb5-80e4-4b7e-9f00-93908cf43e24}'
` + remove + `
if ($rules.Count -ne 0) {throw 'Did not remove own rule'}
`
	if strings.Contains(script, "-DnsClient") {
		t.Fatal("unmocked DNS operation")
	}
	if out, err := exec.Command("powershell.exe", "-NoProfile", "-NonInteractive", "-Command", script).CombinedOutput(); err != nil {
		t.Fatalf("mock NRPT: %v %s", err, out)
	}
}
