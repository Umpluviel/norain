# The host uses a local QMP pipe. The only writable disk is created in a new
# test directory. Each Ethernet device connects to its own empty private hub.
function New-NorainPrivateDirectory([string]$Path) {
    $ErrorActionPreference = 'Stop'
    $item = New-Item -ItemType Directory -Path $Path
    $acl = Get-Acl -LiteralPath $item.FullName
    $acl.SetAccessRuleProtection($true,$false)
    $acl.AddAccessRule([Security.AccessControl.FileSystemAccessRule]::new(
        [Security.Principal.WindowsIdentity]::GetCurrent().User,'FullControl','ContainerInherit,ObjectInherit','None','Allow'))
    Set-Acl -LiteralPath $item.FullName -AclObject $acl
    return $item.FullName
}

function Assert-NorainLabFile([string]$Path,[string]$Digest) {
    $ErrorActionPreference = 'Stop'
    $item = Get-Item -LiteralPath $Path
    if ($item.FullName -notmatch '^[a-z]:\\' -or $item.PSIsContainer -or $item.FullName.Contains(',') -or
        ($item.Attributes -band [IO.FileAttributes]::ReparsePoint) -or (Get-FileHash -LiteralPath $item.FullName).Hash -ne $Digest) {
        throw "Unexpected file or digest $Path"
    }
    return $item.FullName
}

function Start-NorainOfflineVM {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)][string]$Directory,
        [Parameter(Mandatory)][string]$QemuDirectory,
        [Parameter(Mandatory)][string]$ImageTool,
        [ValidateSet('Probe','Prepare','3.0.0','3.0.1','Unicode')][string]$Scenario,
        [ValidateSet('whpx','tcg')][string]$Accel='whpx',
        [ValidateRange(1024,8192)][int]$MemoryMB=3584,
        [string]$InstallationISO, [string]$ParentDirectory,
        [int]$CutAt=0, [switch]$AfterCut,
        [ValidateRange(10,7200)][int]$TimeoutSeconds=2700
    )
    $ErrorActionPreference = 'Stop'
    if ($PSVersionTable.PSVersion.Major -lt 7 -or !$IsWindows) { throw 'Windows PowerShell 7 host required' }
    $dir = (Get-Item -LiteralPath $Directory).FullName
    if ($dir -notmatch '^[a-z]:\\' -or $dir.Contains(',') -or ((Get-Item -LiteralPath $dir).Attributes -band [IO.FileAttributes]::ReparsePoint)) {
        throw 'Local test directory required'
    }
    $exe = Assert-NorainLabFile (Join-Path $QemuDirectory 'qemu-system-x86_64.exe') 'c685be563d0e139596a8aa9ddb6be7236e205ab104b89a69a7798d1b319d11bc'
    $img = Assert-NorainLabFile $ImageTool 'd248c5850385c93e74eeb6d33b86052733d03f4c73c89513757998de0ca00f9a'
    $disk = Join-Path $dir 'system.qcow2'
    if ($CutAt -notin 0,81,96 -or ($AfterCut -and !$CutAt) -or ($CutAt -and $Scenario -notin '3.0.0','3.0.1')) {
        throw 'Select an isolated baseline for a power cut'
    }
    $prefix = if ($AfterCut) { 'cold-' } else { '' }
    $serial = Join-Path $dir ($prefix+'guest.log')
    $errors = Join-Path $dir ($prefix+'qemu.log')
    $qmp = Join-Path $dir ($prefix+'qmp.log')
    $marker = "NORAIN_WINDOWS_CUT $Scenario $CutAt"
    $cutPin = Join-Path $dir 'interrupted.sha256'
    foreach ($item in $serial,$qmp,$errors) {
        if (Test-Path -LiteralPath $item) { throw 'Start in a fresh test directory' }
    }
    if ($AfterCut) {
        if (!(Get-Content -LiteralPath "$dir\guest.log" -Raw -Encoding UTF8).Contains($marker)) { throw 'No cut signal' }
        $null = Assert-NorainLabFile $disk (Get-Content -LiteralPath $cutPin -Raw).Trim()
    } elseif (Test-Path -LiteralPath $disk) { throw 'Refusing to overwrite a disk' }
    $diskFlags = if ($CutAt) { ',cache=writethrough' } else { '' }
    $options = @('-name',"Norain-$Scenario",'-nodefaults','-no-user-config','-display','none','-monitor','none',
        '-L',(Join-Path (Split-Path -Parent $exe) 'share'),'-machine','q35','-accel',$Accel,'-cpu','max,svm=off',
        '-smp','2','-m',"$MemoryMB",'-vga','std','-rtc','base=utc','-qmp','stdio','-serial',("file:"+$prefix+"guest.log"),
        '-smbios','type=1,manufacturer=NorainLab,product=NorainAirgap,serial=NorainTestVM',
        '-netdev','hubport,id=isolated1,hubid=1','-device','e1000e,netdev=isolated1,mac=52:54:00:13:01:01,romfile=',
        '-netdev','hubport,id=isolated2,hubid=2','-device','e1000e,netdev=isolated2,mac=52:54:00:13:02:02,romfile=',
        '-drive',('file=system.qcow2,if=none,id=osdisk,format=qcow2'+$diskFlags),'-device','ide-hd,drive=osdisk,bus=ide.0')
    $create = @('create','-f','qcow2')
    if ($Scenario -eq 'Prepare') {
        $iso = Assert-NorainLabFile $InstallationISO '7b052573ba7894c9924e3e87ba732ccd354d18cb75a883efa9b900ea125bfd51'
        if (!(Test-Path -LiteralPath "$dir\boot.iso" -PathType Leaf)) { throw 'Missing guest boot CD' }
        $options += @('-drive',"file=$iso,if=none,media=cdrom,id=setup,format=raw,readonly=on",'-device','ide-cd,drive=setup,bus=ide.1',
            '-drive','file=boot.iso,if=none,media=cdrom,id=answer,format=raw,readonly=on','-device','ide-cd,drive=answer,bus=ide.2',
            '-boot','order=c,once=d,menu=off')
    } elseif ($Scenario -in '3.0.0','3.0.1','Unicode') {
        $base = Join-Path $ParentDirectory 'system.qcow2'
        $pin = (Get-Content -LiteralPath (Join-Path $ParentDirectory 'system.sha256') -Raw).Trim()
        $base = Assert-NorainLabFile $base $pin
        if (!(Test-Path -LiteralPath "$dir\test.iso" -PathType Leaf)) { throw 'Missing guest test CD' }
        $create += @('-F','qcow2','-b',$base)
        $options += @('-drive','file=test.iso,if=none,media=cdrom,id=test,format=raw,readonly=on',
            '-device','ide-cd,drive=test,bus=ide.1','-boot','order=c')
    } elseif ($Scenario -ne 'Probe') { throw 'Select a test scenario' }
    $savedPath = $env:PATH
    try {
        $env:PATH = (Split-Path -Parent $exe) + ';' + $savedPath
        if (!$AfterCut) {
            & $img @create $disk 48G
            if ($LASTEXITCODE) { throw 'Disk creation failed' }
        }
    } finally { $env:PATH = $savedPath }

    $start = [Diagnostics.ProcessStartInfo]::new($exe)
    $start.CreateNoWindow = $true
    $start.WorkingDirectory = $dir
    $start.UseShellExecute = $false
    $start.RedirectStandardError = $start.RedirectStandardInput = $start.RedirectStandardOutput = $true
    $start.StandardInputEncoding = [Text.UTF8Encoding]::new($false)
    foreach ($argument in $options) { $start.ArgumentList.Add($argument) }
    $p = [Diagnostics.Process]::Start($start)
    $timer = [Diagnostics.Stopwatch]::StartNew()
    $log = [IO.File]::Open($errors,'CreateNew','Write','Read')
    $copy = $p.StandardError.BaseStream.CopyToAsync($log)
    try {
        $p.StandardInput.AutoFlush = $true
        $p.StandardInput.NewLine = [char]10
        foreach ($command in @('',
            '{"execute":"qmp_capabilities"}',
            '{"execute":"human-monitor-command","arguments":{"command-line":"info network"}}',
            '{"execute":"human-monitor-command","arguments":{"command-line":"info block"}}')) {
            if ($command) { $p.StandardInput.WriteLine($command) }
            do {
                $line = $p.StandardOutput.ReadLineAsync()
                if (!$line.Wait(12000) -or !$line.Result) { throw "Missing QMP response, see $errors" }
                Add-Content -LiteralPath $qmp -Value $line.Result -Encoding UTF8
                $reply = ConvertFrom-Json -InputObject $line.Result
                if ($reply.error) { throw "QMP error $($reply.error.desc)" }
            } while ($reply.event)
        }
        $line = $p.StandardOutput.ReadLineAsync()
        $next = 3
        $send = 2
        $lastSerial = 0
        $shot = 0
        $failed = $false
        $failureDeadline = $null
        $interrupted = $false
        "VM $Scenario pid=$($p.Id) accel=$Accel local hub 1 + local hub 2, no uplink"
        while (!$p.WaitForExit(300)) {
            $elapsed = [int]$timer.Elapsed.TotalSeconds
            while ($line.IsCompleted) {
                if ($null -eq $line.Result) { break }
                Add-Content -LiteralPath $qmp -Value $line.Result -Encoding UTF8
                $line = $p.StandardOutput.ReadLineAsync()
            }
            if ($Scenario -eq 'Prepare' -and $send -le 6 -and $elapsed -ge $send) {
                $p.StandardInput.WriteLine('{"execute":"human-monitor-command","arguments":{"command-line":"sendkey spc"}}')
                $send += 2
            }
            if ([IO.File]::Exists($serial)) {
                $size = [IO.FileInfo]::new($serial).Length
                if ($size -gt $lastSerial) {
                    try {
                        $latest = Get-Content -LiteralPath $serial -Tail 1 -Encoding UTF8
                        $lastSerial = $size
                        if ($latest -match 'NORAIN_WINDOWS_FAIL') {
                            $failed = $true
                            $failureDeadline = $elapsed + 35
                            $next = 0
                        }
                        if ($latest) { "Guest $latest" }
                        if ($CutAt -and $latest -and $latest.Trim().EndsWith(" "+$marker)) {
                            if ($AfterCut -or $failed) { throw 'Unexpected second cut signal' }
                            # Stop only the live process object returned by this invocation.
                            # No guest power button, quit monitor event or graceful shutdown.
                            $p.Kill()
                            $interrupted = $true
                            break
                        }
                    } catch [IO.IOException] { }
                }
            }
            if ($elapsed -ge $next) {
                $shot++
                $name = $prefix+('display-{0:d4}.png' -f $shot)
                $p.StandardInput.WriteLine('{"execute":"screendump","arguments":{"filename":"' + $name + '","format":"png"}}')
                $next = $elapsed + $(if ($failed) { 3 } elseif ($elapsed -lt 40) { 10 } else { 35 })
            }
            if ($Scenario -eq 'Probe' -and $elapsed -ge 5) {
                $p.StandardInput.WriteLine('{"execute":"quit"}')
                break
            }
            if ($failed -and $elapsed -ge $failureDeadline) {
                # Preserve the error screen and serial record, then close only
                # this test if a failed modal installer vetoed guest shutdown.
                $p.StandardInput.WriteLine('{"execute":"quit"}')
                break
            }
            if ($elapsed -ge $TimeoutSeconds -or [IO.File]::Exists((Join-Path $dir 'stop-lab'))) {
                throw "Guest test timed out or cancelled after $elapsed seconds"
            }
        }
        if (!$p.WaitForExit(30000)) { throw 'QEMU did not exit' }
        $copy.GetAwaiter().GetResult() | Out-Null
        if ($interrupted) {
            if (!$p.ExitCode) { throw 'Expected QEMU interruption' }
        } elseif ($p.ExitCode) { throw "QEMU exit $($p.ExitCode), see $errors" }
    } finally {
        if (!$p.HasExited) {
            try { $p.StandardInput.WriteLine('{"execute":"quit"}') } catch {}
            if (!$p.WaitForExit(5000)) { $p.Kill(); $null = $p.WaitForExit(15000) }
        }
        $log.Dispose()
        $p.Dispose()
    }
    if ($Scenario -eq 'Probe') {
        if (!(Test-Path -LiteralPath "$dir\display-0001.png")) { throw 'No QMP display' }
        return
    }
    $events = Get-Content -LiteralPath $serial -Raw -Encoding UTF8
    if (!$events -or $events.Contains('NORAIN_WINDOWS_FAIL')) { throw "Guest checks failed, see $serial" }
    if ($interrupted) {
        if (!$events.Contains("NORAIN_WINDOWS_REBOOT $Scenario") -or !$events.Contains($marker)) { throw 'No baseline reboot and power marker' }
        Set-Content -LiteralPath $cutPin -Value (Get-FileHash -LiteralPath $disk).Hash -Encoding Ascii
        "CUT Windows $Scenario at $CutAt QEMU terminated, no guest shutdown"
        return
    }
    if ($CutAt) {
        if (!$AfterCut -or !$events.Contains("NORAIN_WINDOWS_POWER_OK $Scenario $CutAt") -or
            !$events.Contains("RECOVERED $Scenario") -or !$events.Contains("REUPGRADED $Scenario")) {
            throw 'Incomplete power cut or Windows recovery'
        }
    } elseif ($Scenario -eq 'Unicode') {
        if (!$events.Contains('NORAIN_WINDOWS_UNICODE_OK') -or !$events.Contains('END unicode')) {
            throw 'Incomplete Unicode installation'
        }
    } elseif ($Scenario -eq 'Prepare') {
        if (!$events.Contains('NORAIN_WINDOWS_READY')) { throw 'No clean baseline' }
        Set-Content -LiteralPath "$dir\system.sha256" -Value (Get-FileHash -LiteralPath $disk).Hash -Encoding Ascii
    } elseif (!$events.Contains("NORAIN_WINDOWS_OK $Scenario") -or !$events.Contains("NORAIN_WINDOWS_REBOOT $Scenario") -or
        !$events.Contains('END login') -or !$events.Contains('END installation') -or !$events.Contains('END network')) {
        throw 'Incomplete Windows matrix'
    }
    "PASS Windows $Scenario $([int]$timer.Elapsed.TotalSeconds)s"
}
