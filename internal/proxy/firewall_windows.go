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
	return "$ErrorActionPreference='Stop';$app=" + psLiteral(exe) + ";$dev=" + psLiteral(m.iface) + ";$localIP=" + psLiteral(m.local.String()) + ";$peers=" + psIPs(m.peers) + ";$guests=" + psIPs(m.guests) + ";$port=" + psLiteral(m.portText()) + ";" + `
$prefix='Norain3-Local-'+$localIP
function Update-NorainRule($suffix,$proto,$ports,$members) {
 $id=$prefix+'-'+$suffix
 $old=Get-NetFirewallRule -Name $id -ErrorAction SilentlyContinue
 if($old){
    if($old.Group -ne 'Norain 3 mesh' -or $old.Action -ne 'Allow'){throw 'Firewall rule name conflict'}
    Remove-NetFirewallRule -Name $id
 }
 if($members.Count -gt 0){
    New-NetFirewallRule -Name $id -DisplayName ('Norain 3 mesh '+$suffix) -Group 'Norain 3 mesh' -Profile Any -Direction Inbound -Action Allow -Program $app -InterfaceAlias $dev -LocalAddress $localIP -RemoteAddress $members -Protocol $proto -LocalPort $ports | Out-Null
 }
}
Update-NorainRule 'exit-tcp' TCP $port $guests
Update-NorainRule 'exit-udp' UDP '49152-65535' $guests
Update-NorainRule 'service' TCP 40663 $peers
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
