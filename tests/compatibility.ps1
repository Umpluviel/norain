#requires -Version 7.3
# Run with the published platform ZIPs, e.g. -Archive ./Norain3-3.0.0-windows-amd64.zip,./Norain3-3.0.1-windows-amd64.zip
# Only A advertises a loopback address. B must initiate control, even when A upgrades.
# This exercises userspace networking, not the installer, system TUN or Internet egress.
param(
    [Parameter(Mandatory)][string[]]$Archive,
    [string]$Candidate
)
$ErrorActionPreference = 'Stop'
$PSNativeCommandUseErrorActionPreference = $false
$binary = if ($IsWindows) { 'norain3.exe' } elseif ($IsLinux) { 'norain3' } else { throw 'Windows or Linux required' }
# SHA256SUMS.txt from the corresponding local release bundles. Reject unknown binaries.
$known = if ($IsWindows) {
    @{
        '71002d0f06aa4c6be94c45ff493ca1b649b721c10b89133b5bfa3e8f7085052e' = '3.0.0'
        '2e7c878bee96749a5fe9d694a47f24736e65115e3cbab8ba724f10ef19688ad9' = '3.0.1'
    }
} else {
    @{
        '732db5825c434addb0bc4bcc2435f847af2e81522821fdab74f7fdf43a0ce376' = '3.0.0'
        '163524114538872d8468a59077743a45578a35505df7b5205fb3907435c9bdd7' = '3.0.1'
    }
}

function Invoke-NodeCLI([string]$node, [string[]]$params, [switch]$Reject) {
    $output = & $exe[$node] -dir "$work/$node" @params 2>&1
    if ($Reject) {
        if ($LASTEXITCODE -ne 1) { throw "Expected $node $params to be refused, exit $LASTEXITCODE" }
        return
    }
    if ($LASTEXITCODE) { throw "$node $params failed ($LASTEXITCODE) $output" }
    return ($output -join "`n")
}

function Wait-Condition([string]$label, [scriptblock]$check) {
    $until = [DateTime]::UtcNow.AddSeconds(25)
    do {
        foreach ($name in $running.Keys) {
            if ($running[$name].HasExited) { throw "$name exited while waiting for $label" }
        }
        if (& $check) { return }
        Start-Sleep -Milliseconds 250
    } while ([DateTime]::UtcNow -lt $until)
    throw "Timed out waiting for $label"
}

function Start-TestNode([string]$node) {
    $info = [Diagnostics.ProcessStartInfo]::new($exe[$node])
    $info.UseShellExecute = $false
    $info.CreateNoWindow = $true
    $info.WorkingDirectory = $work
    $info.RedirectStandardOutput = $true
    foreach ($arg in '-dir', "$work/$node", 'up', '-loopback', '-family', '4') { $info.ArgumentList.Add($arg) }
    $running[$node] = [Diagnostics.Process]::Start($info)
    $running[$node].BeginOutputReadLine()
    Wait-Condition "$node startup" { Test-Path -LiteralPath "$work/$node/status.json" }
}

function Stop-TestNode([string]$node) {
    $p = $running[$node]
    try {
        # Pin exactly the temporary process we started. The legacy CLI polls
        # control.key during removal and can block its own shutdown on Windows.
        $null = & $Candidate -dir "$work/$node" upgrade stop -pid $p.Id
        if ($LASTEXITCODE) { throw "verified stop failed for $node" }
        if (!$p.WaitForExit(10000) -or $p.ExitCode) { throw "$node did not stop cleanly" }
    } catch {
        $ended = $p.WaitForExit(10000)
        throw "Shutdown failed ($node, $($exe[$node]), process exited after grace period = $ended): $_"
    } finally {
        if (!$p.HasExited) { $p.Kill(); $p.WaitForExit() }
        $p.Dispose()
        $running.Remove($node)
    }
}

function Test-Connected([int]$version) {
    foreach ($n in 'A','B') {
        Wait-Condition "$n control + data path" {
            # Both legacy versions publish the same peer state via their API.
            # Holding status.json while they rename their next tick can kill
            # the very node this test is measuring on Windows.
            $s = Invoke-NodeCLI $n @('proxy','list') | ConvertFrom-Json
            $s.Version -eq $version -and $s.IP -eq $ip[$n] -and $s.Peers.Count -eq 1 -and
                $s.Peers[0].Control -and $s.Peers[0].Path -like 'direct/udp4*'
        }
        if ((Invoke-NodeCLI $n @('network','id')) -ne $identity[$n]) { throw "$n identity changed" }
    }
    $a = Invoke-NodeCLI A @('proxy','list') | ConvertFrom-Json
    if ($a.WholeNetwork -or $a.Allow.Count -ne 1 -or $a.Allow[0] -ne 'B') { throw 'Unexpected exit permissions' }
    Wait-Condition 'B discovers authorized exit A' {
        $b = Invoke-NodeCLI B @('proxy','list') | ConvertFrom-Json
        $b.Exits.Count -eq 1 -and $b.Exits[0].Device -eq 'A' -and $b.Exits[0].State -eq 'ready'
    }
}

function Test-FileTransfer([string]$from, [string]$to) {
    $file = "$work/$from.bin"
    [IO.File]::WriteAllBytes($file, [Security.Cryptography.RandomNumberGenerator]::GetBytes(1048589))
    $id = Invoke-NodeCLI $from @('file','send','-to',$to,$file)
    Wait-Condition "$to pending file" {
        $list = Invoke-NodeCLI $to @('file','list') | ConvertFrom-Json
        @($list | Where-Object { $_.ID -eq $id -and $_.State -eq 'pending' }).Count -eq 1
    }
    $null = Invoke-NodeCLI $to @('file','accept',$id,"$work/inbox")
    Wait-Condition "$from transfer completed" {
        (Invoke-NodeCLI $from @('file','show',$id) | ConvertFrom-Json).State -eq 'completed'
    }
    if ((Get-FileHash -LiteralPath $file).Hash -ne (Get-FileHash -LiteralPath "$work/inbox/Norain-$id/$from.bin").Hash) {
        throw "SHA256 mismatch for $from -> $to"
    }
    $jobs.Add($id)
}

function Test-Baseline([string]$old) {
    $exe = @{A=$old; B=$old; C=$old}
    $ip = @{A='10.66.0.1'; B='10.66.0.2'}
    $jobs = [Collections.Generic.List[string]]::new()
    $listener = [Net.Sockets.TcpListener]::new([Net.IPAddress]::Loopback, 0)
    $listener.Start()
    try { $port = $listener.LocalEndpoint.Port } finally { $listener.Stop() }
    $null = Invoke-NodeCLI A @('network','create','-name','A','-addr',"127.0.0.1:$port")
    foreach ($n in 'B','C') { $null = Invoke-NodeCLI $n @('network','request','-name',$n) }
    $identity = @{}
    foreach ($n in 'A','B','C') { $identity[$n] = Invoke-NodeCLI $n @('network','id') }
    $null = Invoke-NodeCLI A @('network','invite','-file',"$work/B/B.request",'-id',$identity.B.Split('=')[-1])
    $join = @('network','join','-file',"$work/A/network.nri",'-id',$identity.A.Split('=')[-1])
    $null = Invoke-NodeCLI B $join
    Start-TestNode A
    $null = Invoke-NodeCLI A @('proxy','provide','-allow','B')
    Start-TestNode B
    Test-Connected 2
    $invite = @('network','invite','-file',"$work/C/C.request",'-id',$identity.C.Split('=')[-1])
    foreach ($node in 'B','A') {
        $null = & $Candidate -dir "$work/$node" upgrade check -offline 2>&1
        if ($LASTEXITCODE -ne 1) { throw "Offline check accepted running baseline $node" }
        $clock = [Diagnostics.Stopwatch]::StartNew()
        Stop-TestNode $node
        $exe[$node] = $Candidate
        $null = Invoke-NodeCLI $node @('upgrade','check','-offline')
        Start-TestNode $node
        Test-Connected 2
        $elapsed = $clock.ElapsedMilliseconds
        Invoke-NodeCLI B $invite -Reject
        Test-FileTransfer A B
        Test-FileTransfer B A
        "PASS refused live upgrade, restarted $node, B -> A control, same identities/IPs, authorized exit discovery in ${elapsed}ms, member invitation denied, SHA256 files both ways"
        if ($node -eq 'A') { Stop-TestNode B }
        Stop-TestNode $node
        if ($node -eq 'B') {
            $exe.B = $old
            Start-TestNode B
            Test-Connected 2
        }
    }
    # Preserve the latest signed roster while rolling back the executable only.
    $null = Invoke-NodeCLI A $invite
    Copy-Item -LiteralPath "$work/A/network.nri" -Destination "$work/stale.nri"
    $null = Invoke-NodeCLI A @('network','remove','-name','C')
    Copy-Item -LiteralPath "$work/A/network.nri" -Destination "$work/latest.nri"
    Copy-Item -LiteralPath "$work/stale.nri" -Destination "$work/A/network.nri" -Force
    Invoke-NodeCLI A @('upgrade','check','-offline') -Reject
    Copy-Item -LiteralPath "$work/latest.nri" -Destination "$work/A/network.nri" -Force
    $null = Invoke-NodeCLI A @('upgrade','check','-offline')
    $exe.A = $old
    $null = Invoke-NodeCLI B $join
    Invoke-NodeCLI B @('network','join','-file',"$work/stale.nri",'-id',$identity.A.Split('=')[-1]) -Reject
    Start-TestNode A
    Start-TestNode B
    Test-Connected 4
    foreach ($n in 'B','A') {
        foreach ($id in $jobs) {
            if ((Invoke-NodeCLI $n @('file','show',$id) | ConvertFrom-Json).State -ne 'completed') {
                throw "$n transfer history changed after rollback"
            }
        }
        Stop-TestNode $n
    }
    'PASS old/old restart, latest roster after revocation, stale signed roster rejected, transfer history preserved'
}

$temp = [IO.Directory]::CreateTempSubdirectory('norain-compat-').FullName
$running = @{}
try {
    if ($Candidate) {
        $Candidate = (Resolve-Path -LiteralPath $Candidate).Path
    } else {
        $Candidate = Join-Path $temp $binary
        go build -C "$PSScriptRoot/.." -buildvcs=false -o $Candidate ./cmd/norain
        if ($LASTEXITCODE) { throw 'Candidate build failed' }
    }
    $reported = & $Candidate -dir $temp version
    if ($LASTEXITCODE) { throw 'Candidate version check failed' }
    "Candidate $reported SHA256 $((Get-FileHash -LiteralPath $Candidate).Hash)"
    foreach ($zip in $Archive) {
        $path = (Resolve-Path -LiteralPath $zip).Path
        $digest = (Get-FileHash -LiteralPath $path).Hash
        $version = $known[$digest]
        if (!$version) { throw "Unknown platform or archive SHA256 $digest" }
        $work = [IO.Directory]::CreateDirectory((Join-Path $temp $version)).FullName
        $old = Join-Path $work $binary
        $bundle = [IO.Compression.ZipFile]::OpenRead($path)
        try { [IO.Compression.ZipFileExtensions]::ExtractToFile($bundle.GetEntry($binary), $old) }
        finally { $bundle.Dispose() }
        if ($IsLinux) { [IO.File]::SetUnixFileMode($old, [IO.UnixFileMode]448) }
        if ((& $old -dir $work version) -ne "Norain $version" -or $LASTEXITCODE) { throw 'Wrong baseline version' }
        "Baseline $version ZIP SHA256 $digest"
        Test-Baseline $old
    }
} finally {
    foreach ($p in $running.Values) {
        if (!$p.HasExited) { $p.Kill(); $p.WaitForExit() }
        $p.Dispose()
    }
    $resolved = (Resolve-Path -LiteralPath $temp).Path
    if ($resolved -ne $temp -or (Split-Path -Leaf $resolved) -notlike 'norain-compat-*') { throw 'Unexpected test directory' }
    Remove-Item -LiteralPath $resolved -Recurse -Force
}
