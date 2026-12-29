package proxy

import (
	"context"
	"fmt"
	"net/netip"
	"os"
	"os/exec"
	"strings"
	"time"

	child "norain.local/norain/internal/command"
	"norain.local/norain/internal/network/tunnel"
)

type meshFirewall struct{}

func psLiteral(s string) string { return "'" + strings.ReplaceAll(s, "'", "''") + "'" }
func psIPs(ips []string) string {
	parts := make([]string, len(ips))
	for i, s := range ips {
		parts[i] = psLiteral(s)
	}
	return "@(" + strings.Join(parts, ",") + ")"
}

func firewallScript(m meshAccess, exe string) string {
	return "$ErrorActionPreference='Stop';$app=" + psLiteral(exe) + ";$dev=" + psLiteral(m.iface) + ";$localIP=" + psLiteral(m.local.String()) + ";$peers=" + psIPs(m.peers) + ";$guests=" + psIPs(m.guests) + ";$port=" + psLiteral(m.portText()) + ";$owner=" + psLiteral("Norain 3 device "+m.owner) + ";" + `
$prefix='Norain3-Local-'+$localIP
function Update-NorainRule($suffix,$proto,$ports,$members,$apply) {
 $id=$prefix+'-'+$suffix
 $old=@(Get-NetFirewallRule -Name $id -ErrorAction SilentlyContinue)
 if($old.Count -gt 0){
    if($old.Count -ne 1 -or $old[0].Group -ne 'Norain 3 mesh' -or $old[0].DisplayName -ne ('Norain 3 mesh '+$suffix) -or $old[0].Direction -ne 'Inbound' -or $old[0].Action -ne 'Allow'){throw 'Firewall rule name conflict'}
    $bin=($old | Get-NetFirewallApplicationFilter).Program
    $address=$old | Get-NetFirewallAddressFilter
    $device=($old | Get-NetFirewallInterfaceFilter).InterfaceAlias
    $protocol=($old | Get-NetFirewallPortFilter).Protocol
    if($bin -ne $app -or ($device -join ',') -ne $dev -or ($address.LocalAddress -join ',') -ne $localIP -or $protocol -ne $proto){throw 'Firewall rule scope conflict'}
    if($old[0].Description -and $old[0].Description -ne $owner){throw 'Firewall rule owner conflict'}
    foreach($src in $address.RemoteAddress){if($src -notmatch '^10\.66\.0\.[0-9]{1,3}$'){throw 'Unexpected firewall rule source range'}}
    if($apply){$old | Remove-NetFirewallRule}
 }
 if($apply -and $members.Count -gt 0){
    New-NetFirewallRule -Name $id -DisplayName ('Norain 3 mesh '+$suffix) -Description $owner -Group 'Norain 3 mesh' -Profile Any -Direction Inbound -Action Allow -Program $app -InterfaceAlias $dev -LocalAddress $localIP -RemoteAddress $members -Protocol $proto -LocalPort $ports | Out-Null
 }
}
foreach($apply in @($false,$true)){
    Update-NorainRule 'exit-tcp' TCP $port $guests $apply
    Update-NorainRule 'exit-udp' UDP '49152-65535' $guests $apply
    Update-NorainRule 'service' TCP 40663 $peers $apply
}
`
}

func (*meshFirewall) update(m meshAccess) error {
	exe, err := os.Executable()
	if err != nil {
		return err
	}
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	cmd := child.Quiet(exec.CommandContext(ctx, "powershell.exe", "-NoProfile", "-NonInteractive", "-Command", firewallScript(m, exe)))
	if out, err := cmd.CombinedOutput(); err != nil {
		return fmt.Errorf("Windows firewall: %w: %s", err, strings.TrimSpace(string(out)))
	}
	return nil
}

func allowRelay(*tunnel.Tunnel, netip.Addr, uint16) (func(), error) { return func() {}, nil }
