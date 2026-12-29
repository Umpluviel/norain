#requires -Version 7.3
# Isolated CLI upgrades only. Never launch Setup.Main or use a caller's profile.
param(
    [Parameter(Mandatory)][string]$V300,
    [Parameter(Mandatory)][string]$V301,
    [ValidateSet('3.0.0','3.0.1')][string[]]$From=@('3.0.0','3.0.1'),
    [Parameter(Mandatory,ParameterSetName='Upgrade')][string]$Candidate,
    [Parameter(ParameterSetName='Upgrade')][string]$Version='3.0.2-dev.2',
    [Parameter(Mandatory,ParameterSetName='Baseline')][switch]$BaselineOnly
)
$ErrorActionPreference = 'Stop'
$PSNativeCommandUseErrorActionPreference = $false
if (!$IsWindows) { throw 'Requires Windows x64 and .NET Framework 4.8' }

function Get-CheckedInstaller([string]$folder, [string]$pin) {
    $file = (Resolve-Path -LiteralPath (Join-Path $folder 'Norain3-Setup.exe')).Path
    $digest = (Get-FileHash -LiteralPath $file).Hash
    $match = @(Get-Content -LiteralPath (Join-Path $folder 'SHA256SUMS.txt') | Where-Object {
        $_ -match ('^' + $digest + '\s+Norain3-Setup\.exe$')
    })
    if (($pin -and $digest -ne $pin) -or $match.Count -ne 1) { throw "Unexpected installer in $folder" }
    Write-Host "Verified $((Split-Path -Leaf $folder)) setup SHA256 $digest"
    return $file
}

function Invoke-TestCLI([string[]]$Arguments, [switch]$Reject) {
    $result = & $cli -dir $profileDir @Arguments 2>&1
    if ($Reject) {
        if ($LASTEXITCODE -ne 1) { throw "Expected refusal of $Arguments" }
        return
    }
    if ($LASTEXITCODE) {
        $code = $LASTEXITCODE
        $count = @(Get-TestCore).Count
        $endpoint = Test-Path -LiteralPath "$profileDir/control.key"
        $snapshot = Test-Path -LiteralPath "$profileDir/status.json"
        throw "Temporary CLI $Arguments failed ($code), cores=$count, control=$endpoint, status=$snapshot. $result"
    }
    return ($result -join "`n")
}

function Get-TestCore {
    # WMI query is scoped to this fresh executable; no unrelated node command lines.
    $where = $cli.Replace('\','\\').Replace("'","\'")
    Get-CimInstance Win32_Process -Filter "ExecutablePath='$where'" -Property ProcessId,ExecutablePath,CommandLine
}

function Assert-TestInstance {
    $active = @(Get-TestCore)
    if ($active.Count -ne 1) { throw "Expected exactly one test core, got $($active.Count)" }
    $node = $active[0]
    $line = $node.CommandLine.Replace('"','')
    foreach ($required in @($profileDir,'up','-loopback','-family 4',"-listen 127.0.0.1:$port")) {
        if (!$line.Contains($required)) { throw "Test node missing argument $required" }
    }
    $ep = Get-Content -LiteralPath "$profileDir/control.key" -Raw | ConvertFrom-Json
    if ($ep.Addr -notmatch '^127\.0\.0\.1:(\d+)$') { throw 'Expected isolated administration endpoint' }
    $adminPort = [int]$Matches[1]
    $owned = @(Get-NetTCPConnection -State Listen -LocalAddress '127.0.0.1' -OwningProcess $node.ProcessId).LocalPort
    if ($port -notin $owned -or $adminPort -notin $owned) { throw 'Listener does not belong to the temporary core' }
    # Ask the authenticated API. Old status commands open status.json
    # without FILE_SHARE_DELETE, which can race a legacy core's rename.
    $live = Invoke-TestCLI @('proxy','list') | ConvertFrom-Json
    if ($live.IP -ne '10.66.0.1' -or $live.Version -ne $rosterVersion -or $live.System -or $live.Mode -or $live.Port) { throw 'Unexpected active node or proxy' }
    return $node.ProcessId
}

function Stop-TestInstance {
    if (!(Test-Path -LiteralPath $cli)) { return }
    $alive = @(Get-TestCore)
    if (!$alive.Count) { return }
    if ($alive.Count -ne 1 -or !$alive[0].CommandLine.Contains($profileDir)) { throw 'Unexpected test ownership' }
    $proc = Get-Process -Id $alive[0].ProcessId
    if ($proc.Path -ne $cli) { throw 'Test process path changed' }
    try {
        $null = Invoke-TestCLI @('stop')
        if (!$proc.WaitForExit(15000)) { throw 'Test node did not stop normally' }
    } finally {
        # Only an already-open process handle from this isolated executable is eligible.
        if (!$proc.HasExited) { $proc.Kill(); $proc.WaitForExit() }
        $proc.Dispose()
    }
}

function Invoke-TestSetup([string]$Setup, [string]$Stage, [int]$Expected=0) {
    $timer = [Diagnostics.Stopwatch]::StartNew()
    # Wait for the installer process only. The resumed long-lived child
    # must not hold a PowerShell Tee-Object capture pipe open indefinitely.
    $info = [Diagnostics.ProcessStartInfo]::new($probe)
    $info.UseShellExecute=$false
    $info.CreateNoWindow=$true
    foreach ($value in $Setup,$work,$Stage,$port) { $info.ArgumentList.Add([string]$value) }
    $process=[Diagnostics.Process]::Start($info)
    try {
        if (!$process.WaitForExit(180000)) { throw "Timed out waiting for $Stage" }
        if ($process.ExitCode -ne $Expected) {
            $details = Get-Content -LiteralPath "$work/probe-error.txt" -Raw -ErrorAction SilentlyContinue
            throw "$Stage expected $Expected, got $($process.ExitCode). $details"
        }
    } finally { $process.Dispose() }
    Write-Host "$Stage finished in $($timer.ElapsedMilliseconds) ms (exit $Expected)"
}

function Assert-Settings {
    $actual = @(Get-FileHash -LiteralPath $protected).Hash
    if (Compare-Object -ReferenceObject $original -DifferenceObject $actual) { throw 'Test profile changed' }
    if ((Invoke-TestCLI @('network','id')) -ne $identity) { throw 'Device identity changed' }
    if ((Get-Content -LiteralPath "$bin/norain.profile" -Raw).Trim() -ne $profileDir) { throw 'Profile pointer changed' }
}

function Assert-Payload {
    $name = "Norain3-$Version-windows-amd64.zip"
    $path = Join-Path $Candidate $name
    if (!(Test-Path -LiteralPath $path)) { return } # Allow a development fixture without a distribution ZIP.
    $hash = (Get-FileHash -LiteralPath $path).Hash
    $manifest = Get-Content -LiteralPath (Join-Path $Candidate 'SHA256SUMS.txt')
    if (!($manifest -match ('^' + $hash + '\s+' + [regex]::Escape($name) + '$'))) { throw 'Candidate ZIP checksum missing' }
    $zip = [IO.Compression.ZipFile]::OpenRead((Resolve-Path -LiteralPath $path).Path)
    try {
        foreach ($app in 'norain3.exe','Norain-Desktop.exe','wintun.dll') {
            $stream = $zip.GetEntry($app).Open()
            try { $expected = (Get-FileHash -InputStream $stream).Hash } finally { $stream.Dispose() }
            if ($expected -ne (Get-FileHash -LiteralPath (Join-Path $bin $app)).Hash) { throw "Installed file mismatch $app" }
        }
        Write-Host "PASS installed CLI, desktop, Wintun match ZIP SHA256 $hash"
    } finally { $zip.Dispose() }
}

function Assert-Result([string]$expected) {
    $latest = Get-ChildItem -LiteralPath $bin -File -Filter 'norain-upgrade-*.json' |
        Sort-Object LastWriteTimeUtc -Descending | Select-Object -First 1
    if (!$latest) { throw 'Missing installer transaction report' }
    $record = Get-Content -LiteralPath $latest.FullName -Raw | ConvertFrom-Json
    if ($record.verification -ne $expected -or !$record.running_before -or $record.desktop -or $record.installer -ne $Version) {
        throw "Expected upgrade verification $expected, got $($record.verification)"
    }
    Write-Host "PASS installer report $expected"
}

function Assert-OldRestored([int]$Prior) {
    $now = Assert-TestInstance
    if ($now -eq $Prior -or (Get-FileHash -LiteralPath $cli).Hash -ne $oldHash) { throw 'Original core was not restored' }
    if ((Invoke-TestCLI @('version')) -ne "Norain $oldVersion") { throw 'Unexpected rollback version' }
    Assert-Settings
    return $now
}

function Test-BusyStatus([int]$ExpectedPid) {
    # Ordinary File.OpenRead on Windows denies replacing the open file.
    # Hold this diagnostic long enough to overlap at least one snapshot.
    $path = Join-Path $profileDir 'status.json'
    $file = [IO.File]::OpenRead($path)
    try {
        $before = [IO.File]::GetLastWriteTimeUtc($path)
        Start-Sleep -Milliseconds 2100
    } finally { $file.Dispose() }
    $deadline = [datetime]::UtcNow.AddSeconds(8)
    while ([IO.File]::GetLastWriteTimeUtc($path) -le $before) {
        if ([datetime]::UtcNow -ge $deadline) { throw 'Status publication did not recover after the reader released its handle' }
        Start-Sleep -Milliseconds 200
    }
    if ((Assert-TestInstance) -ne $ExpectedPid) { throw 'Diagnostic reader interrupted the node' }
    Write-Host 'PASS temporary read contention on status.json, publication recovered on the same PID'
}

function Test-Upgrade([string]$oldVersion, [string]$oldInstaller) {
    $work = [IO.Directory]::CreateTempSubdirectory('norain-setup-test-').FullName
    $bin = Join-Path $work '测试程序 bin'
    $profileDir = Join-Path $work '设备 profile'
    $cli = Join-Path $bin 'norain3.exe'
    $probe = Join-Path $work 'ExtractProbe.exe'
    $other = [Net.Sockets.TcpListener]::new([Net.IPAddress]::Loopback,0)
    try {
        $other.Start()
        $reserved = [Net.Sockets.TcpListener]::new([Net.IPAddress]::Loopback,0)
        $reserved.Start()
        try { $port = $reserved.LocalEndpoint.Port } finally { $reserved.Stop() }
        [IO.File]::WriteAllText("$work/.isolated-test",'disposable')
        & "$env:WINDIR\Microsoft.NET\Framework64\v4.0.30319\csc.exe" /nologo /platform:x64 /codepage:65001 "/out:$probe" "$PSScriptRoot\ExtractProbe.cs"
        if ($LASTEXITCODE) { throw 'Could not build extractor' }
        Write-Host "Testing $oldVersion"
        Invoke-TestSetup $oldInstaller 'baseline'
        if ((Invoke-TestCLI @('version')) -ne "Norain $oldVersion") { throw 'Unexpected baseline version' }
        $oldHash = (Get-FileHash -LiteralPath $cli).Hash
        $null = Invoke-TestCLI @('network','create','-name','Owner')
        $rosterVersion = 1
        $verification = 'ready'
        if ($oldVersion -eq '3.0.1') {
            # Keep one enrolled guest offline. An unavailable external peer
            # must result in pending verification, never automatic downgrade.
            $guest = Join-Path $work 'offline-peer'
            $null = & $cli -dir $guest network request -name Guest
            if ($LASTEXITCODE) { throw 'Could not prepare offline guest' }
            $guestId = & $cli -dir $guest network id
            if ($LASTEXITCODE -or $guestId -notmatch 'id=([a-f0-9]{64})$') { throw 'Could not identify guest' }
            $null = Invoke-TestCLI @('network','invite','-file',"$guest/Guest.request",'-id',$Matches[1])
            $rosterVersion = 2
            $verification = 'pending'
        }
        $identity = Invoke-TestCLI @('network','id')
        [IO.File]::WriteAllText("$profileDir/desktop-reconnect",'off')
        [IO.File]::WriteAllText("$profileDir/tun-name.txt",'Isolated')
        [IO.File]::WriteAllText("$profileDir/enhanced-rules.txt","DOMAIN,one.invalid,PROXY`nDOMAIN-SUFFIX,invalid,DIRECT`n")
        $protected = @("$bin/norain.profile","$profileDir/device.key","$profileDir/network.nri","$profileDir/desktop-reconnect","$profileDir/tun-name.txt","$profileDir/enhanced-rules.txt")
        $original = @(Get-FileHash -LiteralPath $protected).Hash
        if (!$BaselineOnly) {
            # A reused loopback port belongs to a separate temporary service.
            # An unauthenticated probe may connect, but it must never send data.
            $control = Join-Path $profileDir 'control.key'
            $dummy = @{Addr=$other.LocalEndpoint.ToString();Token='X'*64} | ConvertTo-Json
            [IO.File]::WriteAllText($control,$dummy)
            Invoke-TestSetup $candidateInstaller 'unrelated' 33
            if ((Get-FileHash -LiteralPath $cli).Hash -ne $oldHash -or [IO.File]::ReadAllText($control) -ne $dummy) { throw 'Unrelated endpoint or original program changed' }
            while ($other.Pending()) {
                $accepted = $other.AcceptTcpClient()
                try {
                    $accepted.ReceiveTimeout=3000
                    if ($accepted.GetStream().ReadByte() -ne -1) { throw 'Upgrade sent data to an unrelated listener' }
                } finally { $accepted.Dispose() }
            }
            Remove-Item -LiteralPath $control
            Assert-Settings
            Write-Host "PASS $oldVersion unrelated listener protected without sending the control token"
        }
        $start = @('start','-loopback','-family','4','-listen',"127.0.0.1:$port")
        $null = Invoke-TestCLI $start
        $oldPid = Assert-TestInstance
        Assert-Settings
        Write-Host "PASS $oldVersion baseline owner, settings, PID $oldPid owns isolated listeners"
        if ($BaselineOnly) { return }

        Invoke-TestSetup $candidateInstaller 'collision' 31
        $restored = Assert-OldRestored $oldPid
        Assert-Result 'rolled_back'
        Write-Host "PASS $oldVersion healthy rollback PID $restored after replacement bind failure"

        Invoke-TestSetup $candidateInstaller 'interrupt' 42
        if (@(Get-TestCore).Count -ne 0) { throw 'Interrupted deployment left a core running' }
        # Force the first replay to restore only a subset of the original files.
        $held = [IO.File]::OpenRead("$bin/Norain-Desktop.exe")
        try { Invoke-TestSetup $candidateInstaller 'blocked-recovery' 35 } finally { $held.Dispose() }
        $journal = @(Get-ChildItem -LiteralPath $bin -Directory -Filter '.stage-*')
        if ($journal.Count -ne 1 -or !(Test-Path -LiteralPath (Join-Path $journal[0].FullName 'previous/Norain-Desktop.exe')) -or
            !(Test-Path -LiteralPath (Join-Path $journal[0].FullName 'journal.dat'))) {
            throw 'Blocked recovery did not retain backup and journal'
        }
        Write-Host "PASS $oldVersion first recovery blocked, journal and backup preserved"
        Invoke-TestSetup $candidateInstaller 'recover' 32
        $recovered = Assert-OldRestored $restored
        Assert-Result 'recovered_after_interruption'
        Write-Host "PASS $oldVersion abrupt interruption, restored PID $recovered"

        Invoke-TestSetup $candidateInstaller 'crash' 34
        $recovered = Assert-OldRestored $recovered
        Assert-Result 'rolled_back'
        Write-Host "PASS $oldVersion rollback after a candidate crash, restored PID $recovered"

        Invoke-TestSetup $candidateInstaller 'upgrade'
        Write-Host 'Checking the automatically restarted candidate'
        $newPid = Assert-TestInstance
        if ($newPid -eq $recovered -or (Invoke-TestCLI @('version')) -ne "Norain $Version") { throw 'Expected a new running candidate' }
        Assert-Payload
        Assert-Result $verification
        $health = Invoke-TestCLI @('upgrade','health','-json','-pid',"$newPid") | ConvertFrom-Json
        if ($health.verification -ne $verification -or $health.pid -ne $newPid) { throw 'Candidate health disagrees with installer' }
        Assert-Settings
        Test-BusyStatus $newPid
        Write-Host 'Checking rejection of concurrent second launch'
        Invoke-TestCLI $start -Reject
        if ((Assert-TestInstance) -ne $newPid) { throw 'Second launch interrupted the candidate' }
        Stop-TestInstance
        $null = Invoke-TestCLI @('upgrade','check','-offline')
        Write-Host 'Checking manual candidate restart'
        $null = Invoke-TestCLI $start
        $secondPid = Assert-TestInstance
        if ($secondPid -eq $newPid) { throw 'Candidate restart failed' }
        Assert-Settings
        $client = [Net.Sockets.TcpClient]::new()
        try {
            $client.Connect($other.LocalEndpoint)
            if (!$other.Pending()) { throw 'Unrelated local listener changed' }
        } finally { $client.Dispose() }
        Write-Host "PASS $oldVersion -> $Version automatic start PID $newPid, unique process, manual restart PID $secondPid, identity, IP, flags, settings and independent listener"
    } finally {
        $other.Stop()
        Stop-TestInstance
        $resolved = (Resolve-Path -LiteralPath $work).Path
        $temp = [IO.Path]::GetTempPath().TrimEnd('\')
        if ($resolved -eq $work -and (Split-Path -Parent $resolved) -eq $temp -and (Split-Path -Leaf $resolved) -like 'norain-setup-test-*') {
            Remove-Item -LiteralPath $resolved -Recurse -Force
        }
    }
}

$old300 = Get-CheckedInstaller $V300 '89063d1a9bc496ded30de502428474ec20678cb7870b85e1586247ff8488cd6f'
$old301 = Get-CheckedInstaller $V301 '0e90b85634e22e3ae592e09479ba2d56310addbf55d72bef47950f6fe173ea08'
if (!$BaselineOnly) { $candidateInstaller = Get-CheckedInstaller $Candidate '' }
if ('3.0.0' -in $From) { Test-Upgrade '3.0.0' $old300 }
if ('3.0.1' -in $From) { Test-Upgrade '3.0.1' $old301 }
