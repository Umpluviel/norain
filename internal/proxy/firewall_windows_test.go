package proxy

import (
	"context"
	"net/netip"
	"os/exec"
	"strings"
	"testing"
	"time"

	child "norain.local/norain/internal/command"
)

// No firewall module can load. Each query and mutation is an in-memory mock.
func TestFirewallOwnershipChecks(t *testing.T) {
	m := meshAccess{iface: "Norain", local: netip.MustParseAddr("10.66.0.1"), owner: "device", peers: []string{"10.66.0.2"}, guests: []string{"10.66.0.2"}, port: 1080}
	script := firewallScript(m, "C:\\Test's folder\\norain3.exe")
	mock := `
$PSModuleAutoLoadingPreference="None"
$script:writes=0
function Get-NetFirewallRule {
 param($Name,$ErrorAction)
 if ($Name -eq 'Norain3-Local-10.66.0.1-service') {
    [pscustomobject]@{Group="Norain 3 mesh";Direction="Inbound";DisplayName="Norain 3 mesh service";Action="Allow";Description=$script:description}
 }
}
function Get-NetFirewallInterfaceFilter {[pscustomobject]@{InterfaceAlias=$script:iface}}
function Get-NetFirewallApplicationFilter {[pscustomobject]@{Program=$script:exe}}
function Get-NetFirewallAddressFilter {[pscustomobject]@{LocalAddress="10.66.0.1";RemoteAddress=$script:member}}
function Get-NetFirewallPortFilter {[pscustomobject]@{Protocol="TCP"}}
function Remove-NetFirewallRule {$script:writes++}
function New-NetFirewallRule {$script:writes++}
function Check-Plan {
` + script + `
}
foreach ($check in 'other-app','owner','iface','range','ok') {
 $script:writes=0
 $script:description="Norain 3 device device"
 $script:member="10.66.0.2"
 $script:iface="Norain"
 $script:exe="C:\Test's folder\norain3.exe"
 switch($check) {
  "other-app" {$script:exe="Other"}
  "owner" {$script:description="Someone else"}
  "iface" {$script:iface="WAN"}
  "range" {$script:member="Any"}
 }
 $rejected=$false
 try {Check-Plan} catch {$rejected=$true}
 if ($check -eq 'ok') {
  if ($rejected -or $script:writes -ne 4){throw 'valid rule rejected'}
 } elseif (!$rejected -or $script:writes -ne 0){throw 'foreign rule was altered'}
}
'PASS'
`
	ctx, cancel := context.WithTimeout(t.Context(), 30*time.Second)
	defer cancel()
	out, err := child.Quiet(exec.CommandContext(ctx, "powershell.exe", "-NoProfile", "-NonInteractive", "-Command", mock)).CombinedOutput()
	if err != nil || strings.TrimSpace(string(out)) != "PASS" {
		t.Fatalf("mock ownership checks failed %v: %s", err, out)
	}
}
