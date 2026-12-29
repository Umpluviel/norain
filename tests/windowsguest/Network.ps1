# Loaded by the disposable Windows VM runner after the interactive installation.
# Dot-sourcing this file defines a function only. No environment-based opt-in.
function Test-NorainGuestNetwork([string]$Media, [string]$Work, [string]$Baseline) {
    Assert-NorainTestGuest
    $ErrorActionPreference = 'Stop'
    if ($Baseline -notin '3.0.0','3.0.1') { throw 'Unsupported guest network baseline' }
    $user = [Security.Principal.WindowsPrincipal]::new([Security.Principal.WindowsIdentity]::GetCurrent())
    if (!$user.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) { throw 'Elevated guest required' }
    foreach ($root in $Media,$Work) {
        if ($root -notmatch '^[a-z]:\\' -or [IO.DriveInfo]::new($root.Substring(0,3)).DriveType -notin 'Fixed','CDRom') {
            throw 'Expected local guest disks'
        }
    }
    $installed = Join-Path $Work 'Program bin\norain3.exe'
    $scratch = Join-Path $Work "network-$Baseline"
    $bin = Join-Path $scratch 'old bin'
    $cli = Join-Path $bin 'norain3.exe'
    $member = Join-Path $scratch 'Guest'
    $owner = Join-Path $scratch 'Exit'
    $rules = Join-Path $scratch 'reject.txt'
    $tun = 'NorainGuest'
    $prefix = '203.0.113.0/24'
    $internet = 'HKCU:\Software\Microsoft\Windows\CurrentVersion\Internet Settings'
    $nics = @(Get-NetAdapter -Physical | Where-Object { $_.Status -eq 'Up' } | Sort-Object ifIndex)
    if ($nics.Count -ne 2 -or @(Get-NetRoute -AddressFamily IPv4 | Where-Object { $_.DestinationPrefix -in '0.0.0.0/0','0.0.0.0/1','128.0.0.0/1',$prefix }).Count) {
        throw 'Expected exactly two isolated guest adapters and no default/capture routes'
    }
    $lan,$other = $nics
    if ($other.Name -notmatch '^[\p{L}\p{Nd}_][\p{L}\p{Nd}_ -]{0,31}$') {
        throw 'Second guest adapter needs a valid TUN test name (for example Ethernet 2)'
    }
    if ((Get-Service MpsSvc).Status -ne 'Running' -or @(Get-NetFirewallProfile -PolicyStore ActiveStore | Where-Object { $_.Enabled -ne 'True' }).Count) {
        throw 'Guest firewall protection must already be enabled'
    }
    if ((Get-NetAdapter -Name $tun -ErrorAction SilentlyContinue) -or
        (Get-NetFirewallRule -Name 'Norain3-Local-10.66.0.2-*' -ErrorAction SilentlyContinue) -or
        @(Get-DnsClientNrptRule | Where-Object { $_.Namespace -contains '.' -or $_.DisplayName -eq "norain3:$tun" }).Count -or
        (Get-Item -LiteralPath $internet).GetValue('Norain3ProxyLease') -or
        (Test-Path -LiteralPath $scratch) -or !(Test-Path -LiteralPath $installed)) {
        throw 'Guest network fixtures are not clean'
    }
    $null = New-Item -ItemType Directory -Path $scratch
    $null = New-Item -ItemType Directory -Path $bin
    [IO.File]::WriteAllText($rules, 'MATCH,REJECT', [Text.Encoding]::ASCII)

    $candidate = Get-NorainGuestPackage $Media 'candidate'
    $source = Get-NorainGuestPackage $Media $Baseline
    $setup = $candidate.Setup
    if ((Get-FileHash -LiteralPath $installed).Hash -ne $candidate.Payload['norain3.exe']) { throw 'Unexpected installed test core' }
    $package = Join-Path (Split-Path -Parent $source.Setup) "Norain3-$Baseline-windows-amd64.zip"
    $zip = [IO.Compression.ZipFile]::OpenRead($package)
    try {
        foreach ($name in 'norain3.exe','Norain-Desktop.exe','wintun.dll') {
            [IO.Compression.ZipFileExtensions]::ExtractToFile($zip.GetEntry($name), (Join-Path $bin $name))
        }
    } finally { $zip.Dispose() }
    [IO.File]::WriteAllText((Join-Path $bin 'norain.profile'),$member,[Text.UTF8Encoding]::new($false))

    function Wait-GuestCheck([string]$label,[scriptblock]$check,[int]$seconds=60) {
        $watch = [Diagnostics.Stopwatch]::StartNew()
        do {
            if (& $check) { return }
            Start-Sleep -Milliseconds 400
        } while ($watch.Elapsed.TotalSeconds -lt $seconds)
        throw "Network test timeout waiting for $label"
    }
    function Read-GuestState {
        return (Invoke-NorainGuestCLI $installed $member @('proxy','list') | ConvertFrom-Json)
    }
    function Start-GuestNode([string]$exe,[string]$config,[string]$adapter='') {
        $options = '-dir "' + $config + '" up -loopback -family 4'
        if ($adapter) { $options += ' -tun -tun-name "' + $adapter + '"' }
        $start = [Diagnostics.ProcessStartInfo]::new($exe,$options)
        $start.WorkingDirectory = Split-Path -Parent $exe
        $start.UseShellExecute = $false
        $start.CreateNoWindow = $true
        $start.RedirectStandardError = $true
        $start.StandardErrorEncoding = [Text.UTF8Encoding]::new($false)
        $process = [Diagnostics.Process]::Start($start)
        $process | Add-Member -NotePropertyName GuestErrors -NotePropertyValue ($process.StandardError.ReadToEndAsync())
        return $process
    }
    function Wait-GuestNode($process,[string]$config) {
        Wait-GuestCheck 'node startup' {
            if ($process.HasExited) {
                throw "Guest core exited $($process.ExitCode) $($process.GuestErrors.Result)"
            }
            (Test-Path -LiteralPath "$config\control.key") -and (Test-Path -LiteralPath "$config\status.json")
        } 90
    }
    function Stop-GuestNode([string]$config,$process) {
        if (!$process -or $process.HasExited) { return }
        $null = Invoke-NorainGuestCLI $installed $config @('upgrade','stop','-pid',"$($process.Id)")
        if (!$process.WaitForExit(45000)) { throw 'Guest core did not stop' }
        if ($process.ExitCode -ne 0 -or (Test-Path -LiteralPath "$config\control.key")) { throw 'Unclean guest shutdown' }
    }
    function Wait-GuestExit {
        Wait-GuestCheck 'authorized exit over direct ICE' {
            $s = Read-GuestState
            $s.IP -eq '10.66.0.2' -and $s.System -and $s.TunName -eq $tun -and
                @($s.Peers).Count -eq 1 -and $s.Peers[0].Control -and $s.Peers[0].Path -like 'direct/udp4*' -and
                @($s.Exits).Count -eq 1 -and $s.Exits[0].Device -eq 'Exit' -and $s.Exits[0].State -eq 'ready'
        } 90
    }
    function Get-GuestRoutes([string]$cidr) {
        Get-NetRoute -AddressFamily IPv4 -PolicyStore ActiveStore | Where-Object { $_.DestinationPrefix -eq $cidr }
    }
    function Assert-GuestPath([string]$remote,[int]$index) {
        $route = @(Find-NetRoute -RemoteIPAddress $remote | Where-Object { $_.PSObject.Properties['DestinationPrefix'] })
        if ($route.Count -ne 1 -or $route[0].InterfaceIndex -ne $index) { throw "Wrong guest route to $remote, expected ifIndex $index" }
    }
    function Assert-GuestAdapter {
        $dev = Get-NetAdapter -Name $tun
        $address = Get-NetIPAddress -InterfaceIndex $dev.ifIndex -AddressFamily IPv4
        $driver = Get-CimInstance Win32_NetworkAdapter -Filter "InterfaceIndex=$($dev.ifIndex)"
        if ($dev.Status -ne 'Up' -or $driver.ServiceName -ne 'wintun' -or $address.IPAddress -ne '10.66.0.2' -or $address.PrefixLength -ne 24) {
            throw 'Missing Wintun identity or virtual address'
        }
        return $dev.ifIndex
    }
    function Assert-GuestCapture([bool]$legacy) {
        Wait-GuestExit
        $index = Assert-GuestAdapter
        $s = Read-GuestState
        $r = @(Get-GuestRoutes $prefix)
        if ($s.Mode -ne 'custom' -or $s.Rules -ne 'MATCH,REJECT' -or $s.SelectedExit -ne 'Exit' -or
            $s.PhysicalInterface -ne $lan.Name -or (!$legacy -and $s.Family -ne 'custom') -or
            $r.Count -ne 1 -or $r[0].InterfaceIndex -ne $index -or $r[0].NextHop -ne '0.0.0.0' -or
            (!$legacy -and ($r[0].RouteMetric -lt 2048 -or $r[0].RouteMetric -ge 8192))) {
            throw 'Changed custom policy or capture route'
        }
        Assert-GuestPath '203.0.113.42' $index
        Assert-GuestPath '192.0.2.77' $lan.ifIndex
        Assert-GuestPath '198.51.100.77' $other.ifIndex
        Assert-GuestPath '198.18.1.15' $lan.ifIndex
        if (@(Get-DnsClientNrptRule | Where-Object { $_.Namespace -contains '.' }).Count) { throw 'Unexpected DNS takeover for custom CIDR' }
        if (!$legacy) {
            # A single ordinary datagram must reach the Wintun policy engine.
            $udp = [Net.Sockets.UdpClient]::new()
            try { $null = $udp.Send([byte[]](1,2,3,4),4,'203.0.113.42',43123) } finally { $udp.Dispose() }
            Wait-GuestCheck 'TUN rejected UDP datagram' { (Read-GuestState).ProxyStats -match '拒绝 [1-9]\d* ' }
        }
    }
    function Assert-GuestFirewall([string]$suffix,[string]$protocol,[string]$ports) {
        $rule = Get-NetFirewallRule -Name "Norain3-Local-10.66.0.2-$suffix"
        $address = $rule | Get-NetFirewallAddressFilter
        $filter = $rule | Get-NetFirewallPortFilter
        if ($rule.Direction -ne 'Inbound' -or $rule.Action -ne 'Allow' -or $rule.Enabled -ne 'True' -or
            $rule.Description -ne "Norain 3 device $guestId" -or $rule.Group -ne 'Norain 3 mesh' -or
            ($rule | Get-NetFirewallApplicationFilter).Program -ne $installed -or
            (($rule | Get-NetFirewallInterfaceFilter).InterfaceAlias -join ',') -ne $tun -or
            ($address.LocalAddress -join ',') -ne '10.66.0.2' -or ($address.RemoteAddress -join ',') -ne '10.66.0.1' -or
            $filter.Protocol -ne $protocol -or ($filter.LocalPort -join ',') -ne $ports) {
            throw "Unexpected firewall scope on $suffix"
        }
    }
    function Assert-GuestRefusal([string[]]$options) {
        $failed = $false
        try { $null = Invoke-NorainGuestCLI $installed $member $options } catch {
            if ($_.Exception.Message -notmatch '^Guest CLI proxy exit 1 ' -or $_.Exception.Message -match 'timeout|timed out|超时') { throw }
            $failed = $true
        }
        if (!$failed) { throw "Expected refusal of $($options[0]) $($options[1])" }
    }
    function Assert-GuestStoppedProxy {
        if ((Read-GuestState).Mode -or @(Get-GuestRoutes $prefix).Count -or
            @(Get-GuestRoutes '0.0.0.0/1').Count -or @(Get-GuestRoutes '128.0.0.0/1').Count -or
            @(Get-DnsClientNrptRule | Where-Object { $_.DisplayName -eq "norain3:$tun" }).Count -or
            (Get-Item -LiteralPath $internet).GetValue('Norain3ProxyLease')) {
            throw 'Unexpected persistent proxy state'
        }
        foreach ($file in 'manual-proxy-lease.json','dns-lease.json','routes-recovery.json') {
            if (Test-Path -LiteralPath (Join-Path $member $file)) { throw "Unreleased $file" }
        }
        Assert-GuestPath '203.0.113.42' $lan.ifIndex
    }
    function Assert-GuestReleased {
        Wait-GuestCheck 'Wintun release' { !(Get-NetAdapter -Name $tun -ErrorAction SilentlyContinue) }
        if ((Get-NetFirewallRule -Name 'Norain3-Local-10.66.0.2-*' -ErrorAction SilentlyContinue) -or
            @(Get-NetRoute -AddressFamily IPv4 | Where-Object { $_.DestinationPrefix -in $prefix,'10.66.0.0/24','0.0.0.0/1','128.0.0.0/1' }).Count) {
            throw 'Unexpected firewall or route after exit'
        }
    }
    function Invoke-GuestHandoff {
        # Invoke the production transaction on the private test copy only.
        # Installation UI / HKCU / PATH are exercised by the earlier ZIP-matched
        # installation fixture. Keep them intact for the next login test.
        $type = [Reflection.Assembly]::LoadFile($setup).GetType('Setup',$true)
        $method = $type.GetMethod('Extract',[Reflection.BindingFlags]'Static, NonPublic')
        $update = [Action[int,string]]{ param($progress,$message) }
        $configure = [Action[System.Collections.Generic.Stack[System.Action]]]{ param($undo) }
        $null = $method.Invoke($null,[object[]]@([string]$bin,[string]$member,$update,$configure))
    }
    function Get-UpgradedCore {
        $image = $cli.Replace('\','\\').Replace("'","\'")
        $cores = @(Get-CimInstance Win32_Process -Filter "ExecutablePath='$image'")
        if ($cores.Count -ne 1 -or !$cores[0].CommandLine.Contains($member) -or !$cores[0].CommandLine.Contains('-tun-name')) {
            throw 'Expected one restarted TUN child in private guest installation'
        }
        $p = Get-Process -Id $cores[0].ProcessId
        $null = $p.Handle # Retain a process handle for WaitForExit and ExitCode.
        if ($p.Path -ne $cli) { throw 'Upgraded child path mismatch' }
        return $p
    }

    $provider = $null
    $consumer = $null
    $handoffStarted = $false
    $conflict = $null
    $firewallMarker = 'NorainGuest-' + [guid]::NewGuid().ToString('N')
    $markerRule = $null
    $foreignDNS = $null
    $testRoute = $null
    $default = $null
    $settings = Get-Item -LiteralPath $internet
    $before = @{}
    foreach ($key in 'ProxyEnable','ProxyServer') {
        if ($settings.GetValueNames() -contains $key) {
            $before[$key] = @($settings.GetValue($key,$null,[Microsoft.Win32.RegistryValueOptions]::DoNotExpandEnvironmentNames),$settings.GetValueKind($key))
        }
    }
    $settings.Close()
    $touched = $false
    $ips = @{}
    $dhcp = @{}
    try {
        foreach ($adapter in $nics) {
            $addr = if ($adapter.ifIndex -eq $lan.ifIndex) { '192.0.2.10' } else { '198.51.100.10' }
            $dhcp[$adapter.ifIndex] = (Get-NetIPInterface -InterfaceIndex $adapter.ifIndex -AddressFamily IPv4).Dhcp
            $null = New-NetIPAddress -InterfaceIndex $adapter.ifIndex -IPAddress $addr -PrefixLength 24 -PolicyStore ActiveStore
            $ips[$adapter.ifIndex] = $addr
            Wait-GuestCheck "guest address $addr" {
                @(Get-NetIPAddress -InterfaceIndex $adapter.ifIndex -AddressFamily IPv4 |
                    Where-Object { $_.IPAddress -eq $addr -and $_.AddressState -eq 'Preferred' }).Count -eq 1
            }
        }
        $default = New-NetRoute -InterfaceIndex $lan.ifIndex -DestinationPrefix '0.0.0.0/0' -NextHop '192.0.2.1' -PolicyStore ActiveStore
        Assert-GuestPath '203.0.113.42' $lan.ifIndex
        $markerRule = New-NetFirewallRule -Name $firewallMarker -DisplayName $firewallMarker -Direction Inbound -Action Block -Protocol TCP -LocalPort 43129 -RemoteAddress '198.51.100.71'
        Write-Output "NETWORK $Baseline guest adapters $($lan.Name) / $($other.Name), isolated route checks"

        $null = Invoke-NorainGuestCLI $cli $owner @('network','create','-name','Exit','-addr','127.0.0.1:43111')
        $null = Invoke-NorainGuestCLI $cli $member @('network','request','-name','Guest')
        $guestId = ((Invoke-NorainGuestCLI $cli $member @('network','id')) -split 'id=')[-1].Trim()
        $exitId = ((Invoke-NorainGuestCLI $cli $owner @('network','id')) -split 'id=')[-1].Trim()
        if ($guestId -notmatch '^[a-f0-9]{64}$' -or $exitId -notmatch '^[a-f0-9]{64}$') { throw 'Network fixture identity mismatch' }
        $null = Invoke-NorainGuestCLI $cli $owner @('network','invite','-id',$guestId,'-file',"$member\Guest.request")
        $null = Invoke-NorainGuestCLI $cli $member @('network','join','-id',$exitId,'-file',"$owner\network.nri")
        $identity = @(Get-FileHash -LiteralPath "$member\device.key","$member\network.nri").Hash
        $provider = Start-GuestNode $installed $owner
        Wait-GuestNode $provider $owner
        $null = Invoke-NorainGuestCLI $installed $owner @('proxy','provide','-allow','Guest')
        $consumer = Start-GuestNode $cli $member $tun
        Wait-GuestNode $consumer $member
        Wait-GuestExit
        $common = @('proxy','use','-exit','Exit','-iface',$lan.Name,'-mode','custom','-rules',$rules)
        $custom = $common + @('-capture',$prefix)
        $full = $common + @('-family','4','-pause-system-proxy')
        $null = Invoke-NorainGuestCLI $cli $member $custom
        Assert-GuestCapture $true
        Write-Output "PASS $Baseline legacy Wintun, authorized exit, exact custom route and original physical paths"
        $prior = $consumer
        $handoffStarted = $true
        Invoke-GuestHandoff
        $consumer = Get-UpgradedCore
        $handoffStarted = $false
        if (!$prior.HasExited -or $prior.Id -eq $consumer.Id -or
            (Get-FileHash -LiteralPath $cli).Hash -ne (Get-FileHash -LiteralPath $installed).Hash -or
            (Compare-Object $identity @(Get-FileHash -LiteralPath "$member\device.key","$member\network.nri").Hash)) {
            throw 'Live handoff did not preserve the identity and installed image'
        }
        Assert-GuestCapture $false
        $health = Invoke-NorainGuestCLI $installed $member @('upgrade','health','-pid',"$($consumer.Id)",'-json') | ConvertFrom-Json
        if (!$health.system -or !$health.proxy_active -or !$health.exit_ready) { throw 'Incomplete live proxy recovery' }
        $null = Invoke-NorainGuestCLI $installed $member @('proxy','stop')
        Assert-GuestStoppedProxy
        Stop-GuestNode $member $consumer
        Assert-GuestReleased
        Write-Output "PASS $Baseline active TUN transaction PID $($prior.Id) -> $($consumer.Id), identity, authorization, exact CIDR, rejection and release"

        # Conflict startup must fail before touching the existing adapter.
        $conflict = Start-GuestNode $installed $member $other.Name
        if (!$conflict.WaitForExit(30000) -or $conflict.ExitCode -ne 1 -or
            $conflict.GuestErrors.Result -notmatch '已存在|已被占用' -or
            (Get-NetAdapter -Name $other.Name).InterfaceGuid -ne $other.InterfaceGuid) {
            throw 'Same-name adapter collision was not safely rejected'
        }
        Assert-GuestPath '198.51.100.77' $other.ifIndex
        $consumer = Start-GuestNode $installed $member $tun
        Wait-GuestNode $consumer $member
        Wait-GuestExit
        $index = Assert-GuestAdapter
        Assert-GuestFirewall 'service' 'TCP' '40663'
        $null = Invoke-NorainGuestCLI $installed $member @('proxy','provide','-allow','Exit','-port','43124','-iface',$lan.Name)
        Assert-GuestFirewall 'exit-tcp' 'TCP' '43124'
        Assert-GuestFirewall 'exit-udp' 'UDP' '49152-65535'
        $null = Invoke-NorainGuestCLI $installed $member @('proxy','withdraw')
        if (Get-NetFirewallRule -Name 'Norain3-Local-10.66.0.2-exit-*' -ErrorAction SilentlyContinue) { throw 'Exit firewall not withdrawn' }
        Assert-GuestFirewall 'service' 'TCP' '40663'
        Write-Output 'PASS same-name adapter preserved, service and authorized TCP/UDP exit firewall rules scoped and withdrawn'

        $testRoute = New-NetRoute -DestinationPrefix $prefix -InterfaceIndex $other.ifIndex -NextHop '198.51.100.1' -RouteMetric 61 -PolicyStore ActiveStore
        Assert-GuestRefusal $custom
        $remaining = @(Get-GuestRoutes $prefix)
        if ($remaining.Count -ne 1 -or $remaining[0].InterfaceIndex -ne $other.ifIndex -or $remaining[0].RouteMetric -ne 61 -or
            $remaining[0].NextHop -ne '198.51.100.1' -or (Read-GuestState).Mode) { throw 'Third-party capture collision altered the original route' }
        $testRoute | Remove-NetRoute -Confirm:$false
        $testRoute = $null
        $null = Invoke-NorainGuestCLI $installed $member $custom
        Assert-GuestCapture $false
        $metric = (Get-GuestRoutes $prefix).RouteMetric
        $mine = @{ DestinationPrefix=$prefix; InterfaceIndex=$index; NextHop='0.0.0.0'; PolicyStore='ActiveStore' }
        Set-NetRoute @mine -RouteMetric 8900 -Confirm:$false
        Assert-GuestRefusal @('proxy','stop')
        if ((Get-GuestRoutes $prefix).RouteMetric -ne 8900) { throw 'Changed route removed or rewritten during stop' }
        Set-NetRoute @mine -RouteMetric $metric -Confirm:$false
        $null = Invoke-NorainGuestCLI $installed $member @('proxy','stop')
        Assert-GuestStoppedProxy
        Write-Output 'PASS existing external route and changed active metric preserved, retry removed the exact owned route'

        $foreignDNS = Add-DnsClientNrptRule -DisplayName $firewallMarker -Namespace '.' -NameServers '192.0.2.53' -PassThru
        Assert-GuestRefusal $full
        if (((Get-DnsClientNrptRule -Name $foreignDNS.Name).NameServers -join ',') -ne '192.0.2.53') {
            throw 'External NRPT rule was changed'
        }
        Assert-GuestStoppedProxy
        Remove-DnsClientNrptRule -Name $foreignDNS.Name -Force
        $foreignDNS = $null

        $touched = $true
        $null = New-ItemProperty -LiteralPath $internet -Name ProxyServer -PropertyType String -Value '127.0.0.1:43127' -Force
        $null = New-ItemProperty -LiteralPath $internet -Name ProxyEnable -PropertyType DWord -Value 1 -Force
        $null = Invoke-NorainGuestCLI $installed $member $full
        $nrpt = @(Get-DnsClientNrptRule | Where-Object { $_.Namespace -contains '.' })
        $state = Read-GuestState
        if (!$state.SystemProxyPaused -or $state.Family -ne '4' -or $state.PhysicalInterface -ne $lan.Name -or
            (Get-ItemProperty -LiteralPath $internet).ProxyEnable -ne 0 -or !(Get-Item -LiteralPath $internet).GetValue('Norain3ProxyLease') -or
            $nrpt.Count -ne 1 -or $nrpt[0].DisplayName -ne "norain3:$tun" -or $nrpt[0].Comment -notmatch '^Norain3-DNS:[a-f0-9]{32}$' -or
            ($nrpt[0].NameServers -join ',') -ne '198.18.0.53') { throw 'NRPT and manual proxy takeover not confirmed' }
        foreach ($cidr in '0.0.0.0/1','128.0.0.0/1') {
            if ((Get-GuestRoutes $cidr).InterfaceIndex -ne $index) { throw "Missing active $cidr" }
        }
        Assert-GuestPath '198.18.0.53' $index
        Assert-GuestPath '192.0.2.79' $lan.ifIndex
        Assert-GuestPath '198.51.100.79' $other.ifIndex
        $null = Invoke-NorainGuestCLI $installed $member @('proxy','stop')
        Assert-GuestStoppedProxy
        $restored = Get-ItemProperty -LiteralPath $internet
        if ($restored.ProxyEnable -ne 1 -or $restored.ProxyServer -ne '127.0.0.1:43127') { throw 'Manual proxy did not recover' }
        Write-Output 'PASS original NRPT policy preserved on conflict, owned NRPT and manual proxy pause verified and restored'

        $null = Invoke-NorainGuestCLI $installed $member $full
        $owned = Get-DnsClientNrptRule | Where-Object { $_.DisplayName -eq "norain3:$tun" }
        if (!$owned.Name -or (Get-ItemProperty -LiteralPath $internet).ProxyEnable -ne 0) { throw 'Second DNS and manual pause missing' }
        Set-ItemProperty -LiteralPath $internet -Name ProxyServer -Value '127.0.0.1:43128'
        Set-DnsClientNrptRule -Name $owned.Name -NameServers '192.0.2.54' -Confirm:$false
        Assert-GuestRefusal @('proxy','stop')
        $changed = Get-ItemProperty -LiteralPath $internet
        if ($changed.ProxyEnable -ne 0 -or $changed.ProxyServer -ne '127.0.0.1:43128' -or
            ((Get-DnsClientNrptRule -Name $owned.Name).NameServers -join ',') -ne '192.0.2.54') {
            throw 'A later manual proxy or DNS edit was lost'
        }
        Set-DnsClientNrptRule -Name $owned.Name -NameServers '198.18.0.53' -Confirm:$false
        $null = Invoke-NorainGuestCLI $installed $member @('proxy','stop')
        Assert-GuestStoppedProxy
        Stop-GuestNode $member $consumer
        Stop-GuestNode $owner $provider
        Assert-GuestReleased
        $foreign = Get-NetFirewallRule -Name $firewallMarker
        if ($foreign.Action -ne 'Block' -or ($foreign | Get-NetFirewallPortFilter).LocalPort -ne 43129 -or
            (($foreign | Get-NetFirewallAddressFilter).RemoteAddress -join ',') -ne '198.51.100.71') {
            throw 'Third-party firewall rule changed'
        }
        Write-Output 'PASS later proxy and NRPT edits preserved, retry released policy, unrelated firewall rule retained after shutdown'
    } finally {
        # All fixtures are local to this disposable VM. Never delete by broad
        # prefix, clear system DNS/firewall state or stop by image name.
        if ($handoffStarted -and $consumer.HasExited) {
            # Setup can restore the original image under a fresh PID on rollback.
            try { $consumer = Get-UpgradedCore } catch { Write-Output 'WARN no verified replacement process found' }
        }
        foreach ($p in @($conflict,$consumer)) {
            if ($p -and !$p.HasExited) {
                try { Stop-GuestNode $member $p } catch { Write-Output 'WARN guest member did not exit cleanly' }
            }
        }
        if ($provider -and !$provider.HasExited) {
            try { Stop-GuestNode $owner $provider } catch { Write-Output 'WARN guest provider did not exit cleanly' }
        }
        if ($touched) {
            foreach ($key in 'ProxyServer','ProxyEnable') {
                if ($before.ContainsKey($key)) {
                    $null = New-ItemProperty -LiteralPath $internet -Name $key -PropertyType $before[$key][1] -Value $before[$key][0] -Force
                } elseif ((Get-Item -LiteralPath $internet).GetValueNames() -contains $key) {
                    Remove-ItemProperty -LiteralPath $internet -Name $key
                }
            }
        }
        if ($foreignDNS) { Remove-DnsClientNrptRule -Name $foreignDNS.Name -Force }
        if ($markerRule) { $markerRule | Remove-NetFirewallRule -Confirm:$false }
        if ($testRoute) { $testRoute | Remove-NetRoute -Confirm:$false }
        if ($default) { $default | Remove-NetRoute -Confirm:$false }
        foreach ($id in $ips.Keys) {
            Remove-NetIPAddress -InterfaceIndex $id -IPAddress $ips[$id] -PolicyStore ActiveStore -Confirm:$false
        }
        foreach ($id in $dhcp.Keys) {
            if ($dhcp[$id] -eq 'Enabled') { Set-NetIPInterface -InterfaceIndex $id -AddressFamily IPv4 -Dhcp Enabled -PolicyStore ActiveStore }
        }
    }
    Write-Output "PASS Windows guest network $Baseline cleanup complete"
}
