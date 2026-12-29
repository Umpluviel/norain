# Windows PowerShell 5.1 inside the test image. Never run this file on the host.
$ErrorActionPreference = 'Stop'
$ProgressPreference = 'SilentlyContinue'
$script:NorainGuestEntryPath = $PSCommandPath
function Assert-NorainTestGuest {
    if ([Environment]::MachineName -ne 'NORAIN-LAB' -or ![Environment]::UserInteractive -or
        $script:NorainGuestEntryPath -notmatch '^[a-z]:\\Guest\.ps1$') { throw 'Wrong computer or test disc' }
    $bios = Get-ItemProperty -LiteralPath 'HKLM:\HARDWARE\DESCRIPTION\System\BIOS'
    if ($bios.SystemManufacturer -ne 'NorainLab' -or $bios.SystemProductName -ne 'NorainAirgap') {
        throw 'Not an isolated Norain QEMU system'
    }
    $disc = [IO.DriveInfo]::new($script:NorainGuestEntryPath.Substring(0,3))
    $user = [Security.Principal.WindowsPrincipal]::new([Security.Principal.WindowsIdentity]::GetCurrent())
    if ($disc.DriveType -ne 'CDRom' -or $disc.VolumeLabel -notin 'NORAINBOOT','NORAINTEST' -or
        !$user.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator) -or
        [IO.DriveInfo]::new('C:\').VolumeLabel -ne 'NorainLab') { throw 'Wrong optical disc, user or boot volume' }
}

function Write-NorainGuestResult([string]$Line) {
    $line = $line -replace '[A-Za-z0-9_+/=-]{78,}', '[redacted]' -replace '[\r\n]+', ' '
    $serial.WriteLine([DateTime]::UtcNow.ToString('s')+' '+$line)
}

function Invoke-NorainGuestCheck([string]$Label,[scriptblock]$Command) {
    Write-NorainGuestResult "BEGIN $Label"
    $timer = [Diagnostics.Stopwatch]::StartNew()
    & $Command *>&1 | ForEach-Object { Write-NorainGuestResult "$_" }
    Write-NorainGuestResult "END $Label elapsed_ms=$($timer.ElapsedMilliseconds)"
}

Assert-NorainTestGuest
$serial = [IO.Ports.SerialPort]::new('COM1',115200)
$serial.Encoding = [Text.UTF8Encoding]::new($false)
$serial.WriteTimeout = 10000
$serial.Open()
$reboot = $false
try {
    $os = Get-CimInstance Win32_OperatingSystem
    $drives = @(Get-CimInstance Win32_DiskDrive)
    if ($drives.Count -ne 1 -or $drives[0].Model -notmatch 'QEMU HARDDISK' -or $os.Caption -notmatch 'Server 2025.*Evaluation') {
        throw 'Expected one disposable QEMU disk and Server 2025 Evaluation'
    }
    $root = $PSScriptRoot
    $caseName = (Get-Content -Raw -LiteralPath (Join-Path $root 'NorainLab.txt')).Trim()
    Write-NorainGuestResult "BOOT $caseName $($os.Caption) $($os.Version) edition=$($os.OperatingSystemSKU) interactive=$([Environment]::UserInteractive)"
    foreach ($item in @(Get-NetAdapter -Physical)) {
        Write-NorainGuestResult "NIC $($item.InterfaceDescription) $($item.Name) $($item.Status)"
    }
    foreach ($item in @(Get-CimInstance Win32_PnPEntity -Filter 'ConfigManagerErrorCode = 28')) {
        Write-NorainGuestResult "Missing driver $($item.Name) $($item.DeviceID)"
    }
    if (@(Get-NetRoute -ErrorAction Stop | Where-Object DestinationPrefix -in '0.0.0.0/0','::/0').Count) {
        throw 'Unexpected gateway on offline test system'
    }
    $work = 'C:\NorainLab'
    if ($caseName -eq 'Prepare') {
        $null = New-Item -ItemType Directory -Path $work
        $startup = [Environment]::GetFolderPath('Startup')
        $shell = New-Object -ComObject WScript.Shell
        $shortcut = $shell.CreateShortcut((Join-Path $startup 'NorainOfflineTest.lnk'))
        $shortcut.TargetPath = Join-Path $PSHOME 'powershell.exe'
        $shortcut.WorkingDirectory = $work
        $shortcut.Arguments = '-NoLogo -NoProfile -NonInteractive -WindowStyle Hidden -Command "foreach ($d in [IO.DriveInfo]::GetDrives()) { if ($d.DriveType -eq 5 -and $d.IsReady -and $d.VolumeLabel -eq ''NORAINTEST'') { & ($d.RootDirectory.FullName + ''Guest.ps1'') } }"'
        $shortcut.WindowStyle = 7
        $shortcut.Save()
        Write-NorainGuestResult 'NORAIN_WINDOWS_READY'
    } elseif ($caseName -eq 'Unicode') {
        . (Join-Path $root 'Install.ps1')
        Invoke-NorainGuestCheck 'unicode' { Test-NorainGuestInstallation $root $work $caseName }
        Write-NorainGuestResult 'NORAIN_WINDOWS_UNICODE_OK'
    } elseif ($caseName -in '3.0.0','3.0.1') {
        . (Join-Path $root 'Install.ps1')
        . (Join-Path $root 'Network.ps1')
        . (Join-Path $root 'Power.ps1')
        $power = [int](Get-Content -LiteralPath (Join-Path $root 'CutAt.txt') -Raw)
        if ($power -notin 0,81,96) { throw 'Unexpected power cut position' }
        if (!(Test-Path -LiteralPath (Join-Path $work 'installed-guest.json'))) {
            Invoke-NorainGuestCheck 'installation' { Test-NorainGuestInstallation $root $work $caseName -PowerBaseline:($power -ne 0) }
            Write-NorainGuestResult "NORAIN_WINDOWS_REBOOT $caseName"
            $reboot = $true
        } elseif ($power) {
            Invoke-NorainGuestCheck 'power' { Test-NorainGuestPower $root $work $caseName $power }
            Write-NorainGuestResult "NORAIN_WINDOWS_POWER_OK $caseName $power"
        } else {
            Invoke-NorainGuestCheck 'login' { Test-NorainGuestLogin $root $work $caseName }
            $unit = Join-Path $root 'login.test.exe'
            if (Test-Path -LiteralPath $unit) {
                Invoke-NorainGuestCheck 'supplementary registry unit' {
                    $output = & $unit '-test.run=^TestLoginSettings$' -test.v -test.count=1
                    if ($LASTEXITCODE -or !($output -match '^--- PASS: TestLoginSettings ')) {
                        throw 'TestLoginSettings failed in disposable guest'
                    }
                    $output
                }
            }
            Invoke-NorainGuestCheck 'network' { Test-NorainGuestNetwork $root $work $caseName }
            Write-NorainGuestResult "NORAIN_WINDOWS_OK $caseName"
        }
    } else { throw 'Unexpected test disc contents' }
} catch {
    Write-NorainGuestResult "NORAIN_WINDOWS_FAIL $($_.Exception.Message) $($_.ScriptStackTrace)"
    Start-Sleep -Seconds 8
} finally {
    $serial.Close()
    $serial.Dispose()
}
Assert-NorainTestGuest
if ($reboot) { & "$env:SystemRoot\System32\shutdown.exe" /r /t 0 }
else { & "$env:SystemRoot\System32\shutdown.exe" /s /t 0 }
