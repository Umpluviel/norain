#requires -Version 7.3
# Requires the isolated UI build from scripts/desktop.ps1 -UITest.
param(
    [Parameter(Mandatory)][string]$Build,
    [string[]]$Archive = @(),
    [switch]$UseLegacyStop
)
$ErrorActionPreference = 'Stop'
$ui = (Resolve-Path -LiteralPath (Join-Path $Build Norain-UITest.exe)).Path
$candidate = (Resolve-Path -LiteralPath (Join-Path $Build norain3.exe)).Path
$work = [IO.Directory]::CreateTempSubdirectory('norain-ui-handoff-').FullName
$known = @{
    '71002d0f06aa4c6be94c45ff493ca1b649b721c10b89133b5bfa3e8f7085052e' = '3.0.0'
    '2e7c878bee96749a5fe9d694a47f24736e65115e3cbab8ba724f10ef19688ad9' = '3.0.1'
}

function Start-HandoffProcess([string]$exe, [string[]]$params, [string]$restore, [bool]$legacy=$false) {
    $info = [Diagnostics.ProcessStartInfo]::new($exe)
    $info.WorkingDirectory = $work
    $info.UseShellExecute = $false
    $info.CreateNoWindow = $true
    $info.WindowStyle = 'Hidden'
    if ($restore) {
        $info.Environment['NORAIN_UI_HANDOFF'] = '1'
        $info.Environment['NORAIN_UI_LEGACY'] = if ($legacy) { '1' } else { '0' }
        $info.Environment['NORAIN_UPGRADE_RESTORE'] = $restore
    }
    foreach ($p in $params) { $info.ArgumentList.Add($p) }
    return [Diagnostics.Process]::Start($info)
}

function Wait-HandoffFile([string]$path, [Diagnostics.Process]$producer) {
    $until = [DateTime]::UtcNow.AddSeconds(30)
    while (!(Test-Path -LiteralPath $path)) {
        if ($producer.HasExited -or [DateTime]::UtcNow -gt $until) { throw "Missing $path" }
        Start-Sleep -Milliseconds 100
    }
}

function Test-Handoff([string]$label, [string]$exe, [bool]$attach) {
    $profile = [IO.Directory]::CreateDirectory((Join-Path $work "$label profile")).FullName
    $settings = Join-Path $profile desktop-reconnect
    $node = $null
    $window = $null
    try {
        if ($attach) {
            $null = & $exe -dir $profile network create -name Test
            if ($LASTEXITCODE) { throw 'Temporary network creation failed' }
            $node = Start-HandoffProcess $exe @('-dir',$profile,'up','-loopback','-family','4') ''
            Wait-HandoffFile "$profile/status.json" $node
            $window = Start-HandoffProcess $ui @('-dir',$profile,'-attach') '1' ($label -in '3.0.0','3.0.1')
        } else {
            [IO.File]::WriteAllText($settings,'on')
            $window = Start-HandoffProcess $ui @('-dir',$profile,'-loopback','-family','4') 'tray'
        }
        Wait-HandoffFile "$profile/handoff.ready" $window
        if ($attach -and $label -in '3.0.0','3.0.1' -and !$UseLegacyStop) {
            # Use the candidate's PID-bound handoff just like Setup.Launch.Stop.
            # The old CLI stop command is still available as a separate diagnostic.
            if ($node.HasExited) { throw "Old process disappeared before handoff for $label" }
            "Requesting installer stop for $label PID $($node.Id)"
            $null = & $candidate -dir $profile upgrade stop -pid "$($node.Id)"
        } else {
            $null = & $exe -dir $profile stop
        }
        $stopExit = $LASTEXITCODE
        if (!$window.WaitForExit(15000) -or $window.ExitCode) { throw "Desktop shutdown blocked for $label, stop exit $stopExit" }
        if ($node -and (!$node.WaitForExit(10000) -or $node.ExitCode)) { throw "CLI shutdown blocked for $label" }
        if (Test-Path -LiteralPath "$profile/control.key") { throw 'Control endpoint not released' }
        if ($stopExit) { throw "Stop command reported exit $stopExit for $label although the desktop, core and endpoint closed" }
        if ($attach -and (Test-Path -LiteralPath $settings)) { throw 'CLI preference changed' }
        if (!$attach -and [IO.File]::ReadAllText($settings) -ne 'on') { throw 'Desktop preference changed' }
        "PASS $label clean handoff, no modal dialog, preferences preserved"
    } finally {
        foreach ($p in $window,$node) {
            if ($null -eq $p) { continue }
            if (!$p.HasExited) { $p.Kill($true); $p.WaitForExit() }
            $p.Dispose()
        }
    }
}

try {
    Test-Handoff 'tray' $candidate $false
    Test-Handoff 'attach' $candidate $true
    foreach ($archivePath in $Archive) {
        $version = $known[(Get-FileHash -LiteralPath $archivePath).Hash]
        if (!$version) { throw 'Unexpected baseline archive digest' }
        $exe = Join-Path $work "$version.exe"
        $zip = [IO.Compression.ZipFile]::OpenRead((Resolve-Path -LiteralPath $archivePath).Path)
        try { [IO.Compression.ZipFileExtensions]::ExtractToFile($zip.GetEntry('norain3.exe'), $exe) }
        finally { $zip.Dispose() }
        Test-Handoff $version $exe $true
    }
} finally {
    $resolved = (Resolve-Path -LiteralPath $work).Path
    if ($resolved -ne $work -or (Split-Path -Leaf $resolved) -notlike 'norain-ui-handoff-*') { throw 'Unexpected test directory' }
    Remove-Item -LiteralPath $resolved -Recurse -Force
}
