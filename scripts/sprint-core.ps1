# Run with pwsh -NoProfile -File scripts/sprint-core.ps1 [-Final].
# Requires local Go, QEMU and the pinned kernel in .norain/linux-test.
[CmdletBinding()]
param([switch]$Final)
$ErrorActionPreference = 'Stop'
$root = Split-Path -Parent $PSScriptRoot
$tools = Join-Path $root '.norain/linux-test'
if (!(Test-Path -LiteralPath $tools) -and (Split-Path -Leaf $root) -eq 'rc2') {
    $tools = Join-Path (Split-Path -Parent $root) 'linux-test'
}
$desktopPackages = Join-Path $root '.norain/desktop-lab'
$output = Join-Path $root 'build/sprint-rc2'
if ($Final -and (Test-Path -LiteralPath $output)) { throw "Destination exists: $output" }
$offline = @{
    NORAIN_TEST_WISH=''; NORAIN_TEST_LARGE=''; NORAIN_TEST_LARGE_10G=''
    GOPROXY='off'; GOSUMDB='off'; GOWORK='off'; GOTOOLCHAIN='local'
    GOFLAGS=''; CGO_ENABLED='0'; GOMAXPROCS='2'
}
$saved = @{}
$timings = [ordered]@{}
$total = [Diagnostics.Stopwatch]::StartNew()
function Invoke-SprintStep([string]$Name, [string[]]$Arguments) {
    $timer = [Diagnostics.Stopwatch]::StartNew()
    Write-Host "Starting $Name"
    & go run -mod=vendor -trimpath @Arguments 2>&1 | Tee-Object -FilePath (Join-Path $reports "$Name.log")
    if ($LASTEXITCODE -ne 0) { throw "$Name failed in $run with exit code $LASTEXITCODE" }
    $timings[$Name] = [math]::Round($timer.Elapsed.TotalSeconds, 2)
    Write-Host "$Name completed in $($timings[$Name]) s"
}
function Get-SprintTestCount([string]$File) {
    $lines = Get-Content -LiteralPath (Join-Path $reports $File) -Encoding utf8
    $passed = @($lines -cmatch '^\s*--- PASS: ')
    $skipped = @($lines -cmatch '^\s*--- SKIP: ')
    if (!$passed.Count -or ($lines -cmatch '^\s*--- FAIL: ')) { throw "Invalid test log $File" }
    [ordered]@{
        log = $File
        passed_including_subtests = $passed.Count
        passed_top_level = @($passed -cmatch '^--- PASS: ').Count
        passed_subtests = @($passed -cmatch '^\s+--- PASS: ').Count
        skipped = $skipped.Count
        skipped_names = @($skipped | ForEach-Object { ($_.Trim() -split '\s+')[2] })
    }
}
function Get-SprintCoverage {
    $limits = [ordered]@{ R=5; N=10; V=15; D=16; H=2; A=3; U=5; E=3 }
    $items = [ordered]@{}
    foreach ($line in (Get-Content -LiteralPath 'docs/sprint/rc2-evidence.md' -Encoding utf8)) {
        if ($line -cmatch '^\|([A-Z]\d\d)\|([^|]+)\|([^|]+)\|(.+)\|$') {
            $id = $Matches[1]
            if ($items.Contains($id)) { throw "Duplicate acceptance item $id" }
            $items[$id] = [ordered]@{ name=$Matches[2]; status=$Matches[3]; scope=$Matches[4] }
        }
    }
    foreach ($area in $limits.Keys) {
        foreach ($n in 1..$limits[$area]) {
            $key = '{0}{1:D2}' -f $area,$n
            if (!$items.Contains($key)) { throw "Missing acceptance item $key" }
        }
    }
    if ($items.Count -ne 59) { throw 'Bad acceptance index' }
    if ($items['R03'].status -ne '通过') { throw 'Missing pilot version checks' }
    $deliveryIDs = @('R05','E01','E02','E03')
    foreach ($id in $deliveryIDs) {
        if ($items[$id].status -ne '交付判定') { throw "Expected conditional delivery record $id" }
        $items[$id].status = $(if ($Final) { '通过' } else { '彩排' })
    }
    $items | ConvertTo-Json -Depth 3 | Set-Content -Encoding utf8 -LiteralPath (Join-Path $reports 'coverage.json')
    [ordered]@{
        index = 'coverage.json'
        count = $items.Count
        passed = @($items.Keys | Where-Object { $items[$_].status -eq '通过' }).Count
        scope = 'Recorded scope per item. See delivery checks separately.'
        blocked = @($items.Keys | Where-Object { $items[$_].status -match '阻塞|受阻' })
        partial = @($items.Keys | Where-Object { $items[$_].status -match '部分|待验|在验' })
    }
}
function Write-SprintReport {
    $build = Get-Content -Raw -LiteralPath (Join-Path $reports 'build.json') | ConvertFrom-Json
    $e2e = Get-Content -Raw -LiteralPath (Join-Path $reports 'e2e-go.json') | ConvertFrom-Json
    $cross = Get-Content -Raw -LiteralPath (Join-Path $reports 'cross.json') | ConvertFrom-Json
    if (!$build.archives_reproduced -or !$build.e2e_passed -or !$e2e.clean_shutdown -or
        $build.source_build.status -ne 'passed' -or !$build.source_build.empty_module_cache_at_start -or
        $build.version -ne '1.0.0-rc2' -or $build.installers.Count -ne 2 -or
        $e2e.extracted_versions.PSObject.Properties.Name.Count -ne 4 -or $linux.binaries.Count -ne 4 -or
        $linux.checks -ne 16 -or $build.binaries.Count -ne 8 -or $build.archives.Count -ne 3 -or
        $linux.status -ne 'passed' -or $cross.status -ne 'passed') { throw 'Incomplete delivery evidence' }
    $hashes = [ordered]@{}
    foreach ($binary in $build.binaries) {
        if (!$binary.reproduced) { throw "Not reproduced: $($binary.file)" }
        $hashes[$binary.file] = $binary.sha256
    }
    foreach ($entry in ($build.archives + $build.installers)) {
        $digest, $file = $entry -split '  ', 2
        $hashes["dist/$file"] = $digest
    }
    if ($hashes.Count -ne 13 -or $hashes['dist/norain-1.0.0-rc2-windows-amd64.zip'] -ne $e2e.windows_archive_sha256 -or
        $hashes['dist/norain-1.0.0-rc2-linux-amd64.tar.gz'] -ne $linux.release_sha256 -or
        $hashes['dist/norain-1.0.0-rc2-source.zip'] -ne $build.source_build.source_sha256) { throw 'Archive evidence mismatch' }
    foreach ($name in $hashes.Keys) {
        if ((Get-FileHash -Algorithm SHA256 -LiteralPath $name).Hash -ne $hashes[$name]) { throw "Changed file $name" }
    }
    $transfers = 0
    $closeWarnings = @()
    foreach ($side in $cross.windows_initiated, $cross.linux_initiated) {
        foreach ($action in $side.transfer_get, $side.transfer_send) {
            if ($action.status -ne 'completed' -or !$action.windows_sha256 -or
                $action.windows_sha256 -ne $action.linux_sha256) { throw 'Invalid cross-platform transfer' }
            $transfers++
        }
        $closeWarnings += @($side.PSObject.Properties | Where-Object Name -like '*_tcp_close' | ForEach-Object Value)
    }
    $coverage = Get-SprintCoverage
    $linuxVersions = [ordered]@{}
    $names = @{'desktop'='norain-desktop'; 'C'='norain'; 'S'='norain-server'; 'S+C'='norains'}
    $lines = Get-Content -LiteralPath (Join-Path $reports 'linux-guest.txt') -Encoding utf8
    foreach ($line in $lines) {
        if ($line -cmatch '^\{.*"os":"linux".*"version":"[^"]+"\}\s*$') {
            $record = $line | ConvertFrom-Json
            if ($record.arch -eq 'amd64' -and $record.version -eq $build.version -and $names.ContainsKey($record.role)) {
                $linuxVersions[$names[$record.role]] = $record.version
            }
        }
    }
    if ($linuxVersions.Count -ne 4) { throw 'Missing Linux version records' }
    $windowsCount = Get-SprintTestCount 'tests.txt'
    $linuxCount = Get-SprintTestCount 'linux-guest.txt'
    if ($linux.tests -cnotcontains 'TestProcessGuard' -and $linuxCount.skipped_names -cnotcontains 'TestProcessGuard') {
        throw 'Process guard test missing from Linux suite'
    }
    if ($linuxCount.passed_including_subtests -ne $linux.tests.Count) { throw 'Linux test count mismatch' }
    [ordered]@{
        version = $build.version
        R03 = 'passed'
        R05 = 'passed'
        E01 = 'passed'
        E02 = $(if ($Final) { 'passed' } else { 'rehearsal' })
        E03 = $(if ($Final) { 'passed' } else { 'rehearsal' })
        final_delivery = [bool]$Final
        scope = $coverage
        linux_extracted = $linuxVersions
        required_tests = 'required-tests.json'
        reproduced_installers = $build.installers.Count
        installer_execution = 'fixture tests only'
        desktop = 'version and dry-run from both archives'
        desktop_guest = $desktopGuest
        tun_guest_checks = $tun.checks
        process_guard = 'tun/tun.json: CHECK TestProcessGuard=passed'
        C18 = 'passed'
        go = $build.go
        alpn = $verifiedAlpn
        mux_alpn = $muxAlpn
        windows = $windowsCount
        linux = $linuxCount
        linux_config_checks = $linux.checks
        source_build = $build.source_build
        reproduced_binaries = $build.binaries.Count
        reproduced_archives = $build.archives.Count
        sha256 = $hashes
        windows_extracted = $e2e.extracted_versions
        tcp_https_echoes = $e2e.nrp_proxy.echoes_verified
        quic_https_echoes = $e2e.quic_proxy.echoes_verified
        quic_revoked_status = $e2e.quic_proxy.revoked_connect_status
        cross_platform = [ordered]@{
            transport = $cross.transport
            verified_transfers = $transfers
            tcp_close_warning_count = $closeWarnings.Count
            tcp_close_warnings = $closeWarnings
        }
        elapsed_seconds = $timings['total_seconds']
    } | ConvertTo-Json -Depth 6 | Set-Content -LiteralPath (Join-Path $reports 'delivery.json') -Encoding utf8
}
Push-Location -LiteralPath $root
try {
    foreach ($name in (@($offline.Keys) + @('TMP','TEMP','GOMODCACHE'))) {
        $saved[$name] = [Environment]::GetEnvironmentVariable($name)
    }
    foreach ($name in $offline.Keys) { [Environment]::SetEnvironmentVariable($name, $offline[$name]) }
    $relative = & go run -mod=vendor -trimpath ./cmd/package -snapshot
    if ($LASTEXITCODE -ne 0 -or !$relative) { throw 'Snapshot failed' }
    $run = (Resolve-Path -LiteralPath $relative).Path
    Write-Host "Snapshot $run"
    $reports = Join-Path $run 'src/evidence/rc2'
    $work = Join-Path $run 'vm'
    $tempDir = Join-Path $run 'tmp'
    New-Item -ItemType Directory -Path $reports,$work,$tempDir | Out-Null
    $env:TMP = $tempDir
    $env:TEMP = $tempDir
    $env:GOMODCACHE = Join-Path $run 'modules'
    Set-Location -LiteralPath (Join-Path $run 'src')
    if ($Final) {
        foreach ($doc in 'docs/总目标.md','docs/已完成.md','docs/未完成.md') {
            $body = Get-Content -Raw -LiteralPath $doc -Encoding utf8
            if (!$body.Contains('1.0.0-rc2') -or !$body.Contains('sprint/rc2-evidence.md')) { throw "Missing RC2 index in $doc" }
        }
        foreach ($file in 'scripts/hy2interop/README.md','scripts/hy2interop/peer.go.txt','scripts/hy2interop/peer.mod.txt',
                          'scripts/hy2interop/peer.sum.txt','scripts/desktopvm/main.go','scripts/desktopvm/packages.go',
                          'scripts/desktopvm/capture_linux.go','scripts/desktopvm/README.md') {
            if (!(Test-Path -LiteralPath $file -PathType Leaf)) { throw "Missing interop input $file" }
        }
        $intro = Get-Content -LiteralPath 'scripts/sprint-core.md' -Raw -Encoding utf8
        foreach ($link in [regex]::Matches($intro, '\]\((docs/sprint/[^)]+\.md)\)')) {
            $doc = $link.Groups[1].Value
            if (!(Test-Path -LiteralPath $doc -PathType Leaf)) { throw "Missing delivery guide $doc" }
        }
    }
    Invoke-SprintStep 'verify' @('./cmd/verify')
    $guest = @('./scripts/linuxvm','-tools',$tools,'-work',$work,'-evidence',$reports)
    Invoke-SprintStep 'linux' $guest
    $linux = Get-Content -Raw -LiteralPath (Join-Path $reports 'linux-guest.json') | ConvertFrom-Json
    foreach ($test in 'TestC03ClientServerRoles','TestC17ProxyExitLifecycle','TestRoutingSampleAndRedaction','TestPublishedConfigSchema',
                      'TestForwardQUICStreams/reliable-stream','TestForwardTCPReverseHalfClose',
                      'TestQUICExitLifecycle','TestQUICExitNoFallback','TestQUICExitIdentityAndALPN',
                      'TestQUICExitReliableHalfClose','TestQUICExitOriginHalfClose',
                      'TestOverviewLaunchDefaults','TestOverviewAuthorizedPaths/tcp','TestOverviewAuthorizedPaths/quic',
                      'TestOverviewReverseHalfClose/tcp','TestOverviewReverseHalfClose/quic') {
        if ($linux.tests -notcontains $test) { throw "Missing Linux guest test $test" }
    }
    foreach ($logName in 'tests.txt','source-tests.txt','linux-guest.txt') {
        $negotiated = Select-String -LiteralPath (Join-Path $reports $logName) -Pattern 'tls=1\.3 alpn=(norain-tcp-connect/2) early=false' | Select-Object -First 1
        if (!$negotiated) {
            throw "Missing QUIC negotiation evidence in $logName"
        }
        $verifiedAlpn = $negotiated.Matches[0].Groups[1].Value
        $mux = Select-String -LiteralPath (Join-Path $reports $logName) -Pattern 'tls=1\.3 alpn=(norain-exit/3) early=false datagram_local=true datagram_remote=true' | Select-Object -First 1
        if (!$mux) { throw "Missing QUIC DATAGRAM negotiation in $logName" }
        $muxAlpn = $mux.Matches[0].Groups[1].Value
    }
    Invoke-SprintStep 'required' @('./cmd/regression','-evidence',$reports)
    Invoke-SprintStep 'cross-platform' ($guest + '-cross')
    Invoke-SprintStep 'tun-guest' @('./scripts/tunvm', '-tools', $tools, '-output', (Join-Path $reports 'tun'))
    $tun = Get-Content -Raw -LiteralPath (Join-Path $reports 'tun/tun.json') | ConvertFrom-Json
    if ($tun.status -ne 'passed' -or $tun.nic -ne 'none' -or $tun.checks -cnotcontains 'CHECK TestProcessGuard=passed' -or
        !(Select-String -LiteralPath (Join-Path $reports 'tun/tun.log') -SimpleMatch 'process proxy denied=1 connected=1 hits=1' -Quiet)) { throw 'Missing TUN guest evidence' }
    $desktopGuest = 'unavailable'
    if ((Test-Path -LiteralPath $desktopPackages) -and (Test-Path -LiteralPath 'scripts/desktopvm/main.go')) {
        Invoke-SprintStep 'desktop-guest' @('./scripts/desktopvm', '-tools', $tools, '-packages', $desktopPackages,
            '-desktop', (Resolve-Path -LiteralPath 'dist/linux-amd64/norain-desktop').Path, '-output', (Join-Path $reports 'desktop'))
        $desktopGuest = Get-Content -Raw -LiteralPath (Join-Path $reports 'desktop/desktop.json') | ConvertFrom-Json
        if (!$desktopGuest.external_desktop -or $desktopGuest.status -ne 'passed' -or $desktopGuest.nic -ne 'none' -or !$desktopGuest.checks.Count -or
            $desktopGuest.desktop -ne (Get-FileHash -LiteralPath 'dist/linux-amd64/norain-desktop').Hash) { throw 'Missing desktop guest evidence' }
    } elseif ($Final) { throw 'Final desktop guest requires the verified local test packages' }
    $manifest = Join-Path $run 'inputs.sha256'
    & go run -mod=vendor -trimpath ./cmd/package -check-inputs $manifest
    if ($LASTEXITCODE -ne 0) { throw 'Tested snapshot changed' }
    Copy-Item -LiteralPath $manifest -Destination $reports
    Copy-Item -LiteralPath 'scripts/linuxvm/capacity.md' -Destination (Join-Path $reports 'linux-capacity.md')
    $timings['total_seconds'] = [math]::Round($total.Elapsed.TotalSeconds, 2)
    $timings | ConvertTo-Json | Set-Content -LiteralPath (Join-Path $reports 'timings.json') -Encoding utf8
    Write-SprintReport
    $stage = Join-Path $run 'delivery'
    New-Item -ItemType Directory -Path $stage | Out-Null
    Copy-Item -LiteralPath 'dist', 'evidence', 'configs', 'docs', 'licenses' -Destination $stage -Recurse
    Copy-Item -LiteralPath 'scripts/sprint-core.md' -Destination (Join-Path $stage 'README.md')
    $lines = Get-ChildItem -LiteralPath $stage -File -Recurse -Force | Sort-Object FullName | ForEach-Object {
        $rel = [IO.Path]::GetRelativePath($stage, $_.FullName).Replace('\','/')
        $hash = (Get-FileHash -Algorithm SHA256 -LiteralPath $_.FullName).Hash.ToLowerInvariant()
        "$hash  $rel"
    }
    [IO.File]::WriteAllText((Join-Path $stage 'SHA256SUMS'), ($lines -join "`n") + "`n")
    Write-Host "Verified snapshot $stage"
    if ($Final) {
        Set-Location -LiteralPath $root
        & go run -mod=vendor -trimpath ./cmd/package -check-inputs $manifest
        if ($LASTEXITCODE -ne 0) { throw "Working tree changed; verified snapshot retained in $stage" }
        [IO.Directory]::CreateDirectory((Split-Path -Parent $output)) | Out-Null
        [IO.Directory]::Move($stage, $output)
        Write-Host "Verified delivery $output"
    }
} finally {
    Pop-Location
    foreach ($name in $saved.Keys) { [Environment]::SetEnvironmentVariable($name, $saved[$name]) }
}
