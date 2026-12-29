# A real package performs the handoff. The progress callback blocks at a named
# boundary while the host kills only the dedicated QEMU process. The recovery
# and second upgrade are performed through the unmodified installer's UI.
function Test-NorainGuestPower([string]$Media,[string]$Work,[string]$Baseline,[int]$CutAt) {
    Assert-NorainTestGuest
    $ErrorActionPreference = 'Stop'
    if ($Baseline -notin '3.0.0','3.0.1' -or $CutAt -notin 81,96 -or $Work -ne 'C:\NorainLab') {
        throw 'Unknown power-loss fixture'
    }
    $state = Get-Content -LiteralPath (Join-Path $Work 'installed-guest.json') -Encoding UTF8 -Raw | ConvertFrom-Json
    $old = Get-NorainGuestPackage $Media $Baseline
    $new = Get-NorainGuestPackage $Media 'candidate'
    $boot = (Get-CimInstance Win32_OperatingSystem).LastBootUpTime.ToUniversalTime().Ticks
    if ($state.Baseline -ne $Baseline -or $state.Candidate -ne $new.SetupHash -or
        $state.User -ne [Security.Principal.WindowsIdentity]::GetCurrent().User.Value -or
        (Split-Path -Parent $state.Bin) -ne $Work -or (Split-Path -Parent $state.Config) -ne $Work -or
        $boot -le [long]$state.Boot) { throw 'Expected the original tested account, profile, packages and a reboot' }
    $bin = $state.Bin
    $config = $state.Config
    $cli = Join-Path $bin 'norain3.exe'
    $stage = @(Get-ChildItem -LiteralPath $bin -Directory -Force -Filter '.stage-*')
    if (!$stage.Count) {
        Assert-NorainGuestState $state $old $false -Rebooted
        $shell = New-Object -ComObject WScript.Shell
        $link = $shell.CreateShortcut($state.DesktopLink)
        $psi = [Diagnostics.ProcessStartInfo]::new($link.TargetPath,$link.Arguments)
        $psi.WorkingDirectory = $link.WorkingDirectory
        $psi.UseShellExecute = $false
        $desktop = [Diagnostics.Process]::Start($psi)
        try {
            $running = Wait-NorainGuestDesktop $state $old
            if ($running.Desktop -ne $desktop.Id) { throw 'Unexpected original GUI process' }
        } finally { $desktop.Dispose() }
        Write-Output "PASS before cut $Baseline desktop=$($running.Desktop) core=$($running.Core) IP=10.66.0.1"
        $type = [Reflection.Assembly]::LoadFile($new.Setup).GetType('Setup',$true)
        $method = $type.GetMethod('Extract',[Reflection.BindingFlags]'Static, NonPublic')
        $report = [Action[int,string]]{
            param($progress,$message)
            if ($progress -ne $CutAt) { return }
            $pending = @(Get-ChildItem -LiteralPath $bin -Directory -Force -Filter '.stage-*')
            if ($pending.Count -ne 1 -or !(Test-Path -LiteralPath (Join-Path $pending[0].FullName 'journal.dat'))) {
                throw 'No pending journal before interruption'
            }
            $expected = if ($progress -eq 96) { $new } else { $old }
            if ((Get-FileHash -LiteralPath $cli).Hash -ne $expected.Payload['norain3.exe']) {
                throw 'Wrong executable at interruption point'
            }
            # PowerShell 5.1 Test-Path tries to open a handle which is denied
            # once FileDispositionInfo is set. Enumerate the containing directory,
            # then independently confirm that the present writer is exclusive.
            $writerPath = Join-Path $config 'write.lock'
            $writer = [IO.Directory]::GetFiles($config,'write.lock') -contains $writerPath
            if ($writer -ne ($progress -eq 81)) { throw 'Unexpected pre-cut lock state' }
            if ($writer) {
                try {
                    $reader = [IO.File]::OpenRead($writerPath)
                    $reader.Dispose()
                    throw 'Pre-cut writer was not held exclusively'
                } catch {
                    if (($_.Exception.GetBaseException().HResult -band 65535) -notin 5,32) { throw }
                }
            }
            if ([IO.Directory]::GetFiles($bin,'.norain-setup.lock') -notcontains (Join-Path $bin '.norain-setup.lock')) {
                throw 'Missing installer lock before cut'
            }
            Write-NorainGuestResult "READY progress=$progress image=$($expected.Version) writer=$writer journal=present"
            Write-NorainGuestResult "NORAIN_WINDOWS_CUT $Baseline $progress"
            Start-Sleep -Seconds 90
            throw 'The planned power cut did not occur'
        }
        $configure = [Action[System.Collections.Generic.Stack[System.Action]]]{ param($undo) }
        $null = $method.Invoke($null,[object[]]@([string]$bin,[string]$config,$report,$configure))
        throw 'Missed the chosen power cut boundary'
    }
    if ($stage.Count -ne 1 -or !(Test-Path -LiteralPath (Join-Path $stage[0].FullName 'journal.dat'))) {
        throw 'Missing or ambiguous journal following power cut'
    }
    $setupLock = Test-Path -LiteralPath (Join-Path $bin '.norain-setup.lock')
    $writer = Test-Path -LiteralPath (Join-Path $config 'write.lock')
    Write-Output "COLD $Baseline progress=$CutAt setup_lock=$setupLock writer=$writer journal=present"
    if ($CutAt -eq 96) {
        if ((Get-FileHash -LiteralPath $cli).Hash -ne $new.Payload['norain3.exe'] -or
            (Get-FileHash -LiteralPath (Join-Path $stage[0].FullName 'previous\norain3.exe')).Hash -ne $old.Payload['norain3.exe']) {
            throw 'Missing new binary or exact original backup after cut'
        }
    } elseif ((Get-FileHash -LiteralPath $cli).Hash -ne $old.Payload['norain3.exe']) { throw 'Original core changed before switch' }
    $timer = [Diagnostics.Stopwatch]::StartNew()
    Invoke-NorainGuestSetup $new.Setup $bin $config 'Recovery'
    $restored = Wait-NorainGuestDesktop $state $old
    Assert-NorainGuestState $state $old $false -Rebooted
    $reports = @(Get-ChildItem -LiteralPath $bin -File -Filter 'norain-upgrade-*.json' |
        ForEach-Object { [IO.File]::ReadAllText($_.FullName) | ConvertFrom-Json } |
        Where-Object { $_.verification -eq 'recovered_after_interruption' -and $_.running_before -and $_.desktop })
    if ($reports.Count -ne 1 -or (Test-Path -LiteralPath (Join-Path $config 'write.lock')) -or
        (Test-Path -LiteralPath (Join-Path $bin '.norain-setup.lock'))) { throw 'Unresolved locks or missing recovery proof' }
    Write-Output "RECOVERED $Baseline progress=$CutAt old_desktop=$($restored.Desktop) core=$($restored.Core) elapsed_ms=$($timer.ElapsedMilliseconds) IP=10.66.0.1"
    $timer.Restart()
    Invoke-NorainGuestSetup $new.Setup $bin $config 'UpgradeNoLogin'
    $upgraded = Wait-NorainGuestDesktop $state $new
    Assert-NorainGuestState $state $new $false -Rebooted
    Write-Output "REUPGRADED $Baseline progress=$CutAt new_desktop=$($upgraded.Desktop) core=$($upgraded.Core) elapsed_ms=$($timer.ElapsedMilliseconds) IP=10.66.0.1"
    Stop-NorainGuestDesktop $state $upgraded
    Write-Output "PASS Windows power loss $Baseline $CutAt"
}
