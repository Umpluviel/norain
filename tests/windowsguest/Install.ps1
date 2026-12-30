# Dot-source in the disposable guest only. No code runs when this file is loaded.
# Each baseline starts on a clean snapshot; keep the same user across the reboot.
# Desktop Experience, Windows PowerShell 5.1 x64 and .NET Framework 4.8 are required.

function Invoke-NorainGuestCLI([string]$Exe,[string]$Config,[string[]]$Arguments) {
    Assert-NorainTestGuest
    if (!$?) { throw 'Missing or failed disposable guest check' }
    $ErrorActionPreference = 'Stop'
    foreach ($path in $Exe,$Config) {
        if ($path -notmatch '^[a-z]:\\' -or [IO.DriveInfo]::new($path.Substring(0,3)).DriveType -ne 'Fixed') {
            throw 'Only local guest executables and profiles are supported'
        }
    }
    # ProcessStartInfo on .NET Framework has no ArgumentList. Quote for CommandLineToArgvW.
    $argv = @('-dir',$Config) + $Arguments
    $parts = foreach ($arg in $argv) {
        '"' + ($arg -replace '(\\*)"', '$1$1\"' -replace '(\\+)$', '$1$1') + '"'
    }
    $info = [Diagnostics.ProcessStartInfo]::new($Exe,($parts -join ' '))
    $info.WorkingDirectory = [IO.Path]::GetDirectoryName($Exe)
    $info.UseShellExecute = $false
    $info.CreateNoWindow = $true
    $info.RedirectStandardOutput = $true
    $info.RedirectStandardError = $true
    $info.StandardOutputEncoding = $info.StandardErrorEncoding = [Text.UTF8Encoding]::new($false)
    $p = [Diagnostics.Process]::Start($info)
    try {
        $stdout = $p.StandardOutput.ReadToEndAsync()
        $stderr = $p.StandardError.ReadToEndAsync()
        if (!$p.WaitForExit(120000)) { throw "Guest CLI $($Arguments[0]) timed out after 120 seconds" }
        if ($p.ExitCode -ne 0) {
            throw "Guest CLI $($Arguments[0]) exit $($p.ExitCode) $($stderr.Result.Trim())"
        }
        return $stdout.Result.TrimEnd([char[]]@(13,10))
    } finally { $p.Dispose() }
}

function Get-NorainGuestPackage([string]$Media,[ValidateSet('3.0.0','3.0.1','candidate')][string]$Release) {
    Assert-NorainTestGuest
    if (!$?) { throw 'Missing or failed disposable guest check' }
    $ErrorActionPreference = 'Stop'
    if ($Media -notmatch '^[a-z]:\\' -or [IO.DriveInfo]::new($Media.Substring(0,3)).DriveType -notin 'Fixed','CDRom') {
        throw 'Guest packages must reside on local media'
    }
    $pins = @{
        '3.0.0' = @('89063d1a9bc496ded30de502428474ec20678cb7870b85e1586247ff8488cd6f','71002d0f06aa4c6be94c45ff493ca1b649b721c10b89133b5bfa3e8f7085052e')
        '3.0.1' = @('0e90b85634e22e3ae592e09479ba2d56310addbf55d72bef47950f6fe173ea08','2e7c878bee96749a5fe9d694a47f24736e65115e3cbab8ba724f10ef19688ad9')
    }
    $version = if ($Release -eq 'candidate') { '3.3.1' } else { $Release }
    $folder = Join-Path $Media $Release
    $manifest = Get-Content -LiteralPath (Join-Path $folder 'SHA256SUMS.txt') -Encoding UTF8
    $files = @('Norain3-Setup.exe',"Norain3-$version-windows-amd64.zip")
    $digests = foreach ($name in $files) {
        $sha = (Get-FileHash -Algorithm SHA256 -LiteralPath (Join-Path $folder $name)).Hash
        if (@($manifest -match ('^' + $sha + '\s+\*?' + [Regex]::Escape($name) + '$')).Count -ne 1) {
            throw "Guest media digest mismatch $Release $name"
        }
        $sha
    }
    if ($pins.ContainsKey($Release) -and ($pins[$Release] -join '/') -ne ($digests -join '/')) {
        throw "Unrecognized historical package $Release"
    }
    Add-Type -AssemblyName System.IO.Compression.FileSystem
    $zip = [IO.Compression.ZipFile]::OpenRead((Join-Path $folder $files[1]))
    $payload = @{}
    try {
        foreach ($name in 'norain3.exe','Norain-Desktop.exe','wintun.dll') {
            $stream = $zip.GetEntry($name).Open()
            try { $payload[$name] = (Get-FileHash -Algorithm SHA256 -InputStream $stream).Hash }
            finally { $stream.Dispose() }
        }
    } finally { $zip.Dispose() }
    return [pscustomobject]@{
        Version=$version; Setup=(Join-Path $folder $files[0]); SetupHash=$digests[0]; ZipHash=$digests[1]; Payload=$payload
    }
}

function Invoke-NorainGuestSetup(
    [string]$Exe,[string]$Directory,[string]$Config,
    [ValidateSet('Baseline','Conflict','Upgrade','UpgradeNoLogin','Recovery')][string]$Mode
) {
    Assert-NorainTestGuest
    if (!$?) { throw 'Missing or failed disposable guest check' }
    $ErrorActionPreference = 'Stop'
    if (![Environment]::UserInteractive -or ![Environment]::Is64BitProcess) { throw 'Need interactive x64 guest' }
    foreach ($path in $Directory,$Config) {
        if ($path -notmatch '^[a-z]:\\' -or [IO.DriveInfo]::new($path.Substring(0,3)).DriveType -ne 'Fixed') {
            throw 'Only local guest install and profile folders are supported'
        }
    }
    if ($Exe -notmatch '^[a-z]:\\.*\\Norain3-Setup\.exe$' -or [IO.DriveInfo]::new($Exe.Substring(0,3)).DriveType -notin 'Fixed','CDRom') {
        throw 'Only a local packaged installer is supported'
    }
    Add-Type -AssemblyName UIAutomationClient,UIAutomationTypes,WindowsBase
    $children = [System.Windows.Automation.TreeScope]::Children
    $desc = [System.Windows.Automation.TreeScope]::Descendants
    $byName = [System.Windows.Automation.AutomationElement]::NameProperty
    $invoke = [System.Windows.Automation.InvokePattern]::Pattern
    $toggle = [System.Windows.Automation.TogglePattern]::Pattern
    # Some Server Desktop Experience builds expose WinForms EDIT controls
    # without ValuePattern. Use their real HWND and the standard text messages.
    # Never type into the foreground window or send keystrokes to a different app.
    if (!('NorainLab.Controls' -as [type])) {
        Add-Type -ReferencedAssemblies 'Accessibility' -TypeDefinition @'
using System;
using System.Text;
using System.Runtime.InteropServices;
using Accessibility;
namespace NorainLab {
    public static class Controls {
        [DllImport("user32.dll")] static extern uint GetWindowThreadProcessId(IntPtr h, out uint pid);
        [DllImport("user32.dll",CharSet=CharSet.Unicode)] static extern int GetClassName(IntPtr h,StringBuilder s,int size);
        [DllImport("user32.dll",CharSet=CharSet.Unicode,SetLastError=true)] static extern IntPtr SendMessageTimeout(
            IntPtr h,uint msg,IntPtr w,StringBuilder s,uint flags,uint ms,out IntPtr result);
        [DllImport("oleacc.dll")] static extern int AccessibleObjectFromWindow(IntPtr h,uint id,ref Guid guid,
            [MarshalAs(UnmanagedType.Interface)] out IAccessible acc);
        static IntPtr Resolve(int pid,int handle,string expected) {
            uint owner;
            IntPtr h = new IntPtr(handle);
            var name = new StringBuilder(256);
            if (h == IntPtr.Zero || GetWindowThreadProcessId(h,out owner)==0 || owner!=(uint)pid ||
                GetClassName(h,name,name.Capacity)==0 || (name.ToString().ToUpperInvariant()+".").IndexOf(expected)<0)
                throw new InvalidOperationException("Unexpected setup control " + name + " HWND " + handle);
            return h;
        }
        public static string Text(int pid,int handle,bool write,string value) {
            var h = Resolve(pid,handle,".EDIT.");
            IntPtr result;
            if (write && (SendMessageTimeout(h,12,IntPtr.Zero,new StringBuilder(value),2,5000,out result)==IntPtr.Zero || result==IntPtr.Zero))
                throw new InvalidOperationException("WM_SETTEXT failed on setup field");
            var b = new StringBuilder(2048);
            if (SendMessageTimeout(h,13,new IntPtr(b.Capacity),b,2,5000,out result)==IntPtr.Zero)
                throw new InvalidOperationException("WM_GETTEXT failed on setup field");
            return b.ToString();
        }
        static IAccessible ObjectFor(int pid,int handle) {
            var h = Resolve(pid,handle,"BUTTON.");
            IAccessible acc;
            Guid id = typeof(IAccessible).GUID;
            Marshal.ThrowExceptionForHR(AccessibleObjectFromWindow(h,0xFFFFFFFC,ref id,out acc));
            return acc;
        }
        public static bool Checked(int pid,int handle) {
            IAccessible acc = ObjectFor(pid,handle);
            if ((int)acc.get_accRole(0) != 44) throw new InvalidOperationException("Setup option is not a checkbox");
            return ((int)acc.get_accState(0) & 16)!=0;
        }
        public static void Invoke(int pid,int handle) { ObjectFor(pid,handle).accDoDefaultAction(0); }
    }
}
'@
    }
    function Invoke-NorainGuestButton($Element) {
        $pattern = $null
        if ($Element.TryGetCurrentPattern($invoke,[ref]$pattern)) { $pattern.Invoke() }
        else { [NorainLab.Controls]::Invoke($p.Id,$Element.Current.NativeWindowHandle) }
    }
    $info = [Diagnostics.ProcessStartInfo]::new($Exe)
    $info.UseShellExecute = $false
    $info.WorkingDirectory = [IO.Path]::GetDirectoryName($Exe)
    # Start the actual program and click its controls. No extracted assemblies,
    # direct Extract calls or test-only configure callbacks in this suite.
    $p = [Diagnostics.Process]::Start($info)
    try {
        $byPid = [System.Windows.Automation.PropertyCondition]::new([System.Windows.Automation.AutomationElement]::ProcessIdProperty,$p.Id)
        $root = [System.Windows.Automation.AutomationElement]::RootElement
        $startName = [System.Windows.Automation.PropertyCondition]::new($byName,'开始安装')
        $watch = [Diagnostics.Stopwatch]::StartNew()
        $startButton = $null
        while (!$startButton) {
            if ($p.HasExited -or $watch.Elapsed.TotalSeconds -gt 120) { throw "Setup $Mode window not found" }
            Start-Sleep -Milliseconds 300
            foreach ($w in $root.FindAll($children,$byPid)) {
                if ($w.Current.Name -like '安装 Norain 3*') {
                    $form = $w
                    $startButton = $form.FindFirst($desc,$startName)
                    if ($startButton) { break }
                }
            }
        }
        # Query the real tree after WinForms finishes laying out the panel.
        # Inspect the UIA type directly. Do not pass a PowerShell-wrapped
        # ControlType as an object-valued PropertyCondition on .NET Framework.
        $watch.Restart()
        do {
            $controls = $form.FindAll($desc,[System.Windows.Automation.Condition]::TrueCondition)
            $edits = @()
            $types = @()
            for ($k=0; $k -lt $controls.Count; $k++) {
                $c = $controls[$k]
                $id = $c.Current.ControlType.ProgrammaticName
                $types += "$id/$($c.Current.ClassName)"
                if ($c.Current.ProcessId -eq $p.Id -and
                    ($id -eq 'ControlType.Edit' -or $c.Current.ClassName -match '^WindowsForms\d+\.EDIT\.')) {
                    $edits += $c
                }
            }
            if ($edits.Count -eq 2) { break }
            if ($watch.Elapsed.TotalSeconds -gt 15) {
                throw "Setup $Mode expected two directory fields, found $($edits.Count). Controls: $($types -join ',')"
            }
            Start-Sleep -Milliseconds 250
        } while ($true)
        $edits = @($edits | Sort-Object { $_.Current.BoundingRectangle.Top })
        Write-Output "UIA $Mode matched $($edits.Count) directory fields in PID $($p.Id)"
        $expected = @($Directory,$Config)
        for ($i=0; $i -lt 2; $i++) {
            $actual = [NorainLab.Controls]::Text($p.Id,$edits[$i].Current.NativeWindowHandle,($Mode -eq 'Baseline'),$expected[$i])
            if ($actual -cne $expected[$i]) { throw "Setup $Mode path $i not set or auto-detected" }
        }
        $checks = [ordered]@{
            '登录 Windows 时自动启动 Norain' = $Mode -in @('Upgrade','Conflict')
            '将 norain3 命令加入当前用户的 PATH' = $true
            '创建桌面和开始菜单快捷方式' = $true
        }
        foreach ($label in $checks.Keys) {
            $box = $form.FindFirst($desc,[System.Windows.Automation.PropertyCondition]::new($byName,$label))
            if (!$box) { throw "Setup $Mode missing option $label" }
            $pattern = $null
            $hwnd = $box.Current.NativeWindowHandle
            $useUIA = $box.TryGetCurrentPattern($toggle,[ref]$pattern)
            $read = {
                if ($useUIA) { [int]$pattern.Current.ToggleState }
                else { [int][NorainLab.Controls]::Checked($p.Id,$hwnd) }
            }
            if ((& $read) -ne [int]$checks[$label]) {
                if ($useUIA) { $pattern.Toggle() }
                else { [NorainLab.Controls]::Invoke($p.Id,$hwnd) }
                $watch.Restart()
                while ((& $read) -ne [int]$checks[$label] -and $watch.Elapsed.TotalSeconds -lt 10) {
                    Start-Sleep -Milliseconds 200
                }
            }
            if ((& $read) -ne [int]$checks[$label]) { throw "Setup $Mode option not applied $label" }
        }
        Write-Output "UIA $Mode starting packaged installer PID $($p.Id)"
        Invoke-NorainGuestButton $startButton
        $dialogFilter = [System.Windows.Automation.PropertyCondition]::new($byName,'Norain 安装')
        $watch.Restart()
        while ($true) {
            if ($p.HasExited -or $watch.Elapsed.TotalSeconds -gt 420) { throw "Setup $Mode exited early or timed out" }
            Start-Sleep -Milliseconds 500
            if ($startButton.Current.Name -eq '完成' -and $startButton.Current.IsEnabled) {
                if ($Mode -in 'Conflict','Recovery') { throw "Missing expected $Mode result" }
                Invoke-NorainGuestButton $startButton
                break
            }
            if ($startButton.Current.IsEnabled -and $form.Current.IsEnabled) { continue }
            # Depending on the WinForms accessibility bridge, owned dialogs
            # may appear either under the main window or on the desktop.
            $dialog = $form.FindFirst($children,$dialogFilter)
            if (!$dialog) {
                foreach ($w in $root.FindAll($children,$byPid)) {
                    if ($w.Current.Name -eq 'Norain 安装') { $dialog = $w; break }
                }
            }
            if (!$dialog) { continue }
            if ($dialog.Current.ProcessId -ne $p.Id) { throw 'Unexpected dialog owner' }
            $message = ($dialog.FindAll($desc,[System.Windows.Automation.Condition]::TrueCondition) |
                ForEach-Object { $_.Current.Name }) -join ' '
            $rollback = $Mode -eq 'Conflict' -and $message -like '*已有其他快捷方式*' -and $message -like '*已恢复原程序和节点*'
            $recovered = $Mode -eq 'Recovery' -and $message -like '*已恢复上次中断的安装事务*'
            if (!$rollback -and !$recovered) {
                throw "Unexpected setup dialog ($Mode) $message"
            }
            $buttons = @($dialog.FindAll($desc,[System.Windows.Automation.Condition]::TrueCondition) |
                Where-Object { ($_.Current.ControlType.ProgrammaticName -eq 'ControlType.Button' -or $_.Current.ClassName -eq 'Button') -and
                   ($_.Current.AutomationId -eq '1' -or $_.Current.Name -in 'OK','确定') })
            if ($buttons.Count -ne 1) { throw "No unique IDOK on rollback dialog $message" }
            Invoke-NorainGuestButton $buttons[0]
            $watch.Restart()
            while (!$form.Current.IsEnabled -or !$startButton.Current.IsEnabled) {
                if ($watch.Elapsed.TotalSeconds -gt 30) { throw 'Setup did not return from rollback dialog' }
                Start-Sleep -Milliseconds 200
            }
            $window = $null
            if ($form.TryGetCurrentPattern([System.Windows.Automation.WindowPattern]::Pattern,[ref]$window)) {
                $window.Close()
            } else {
                $p.Refresh()
                if ($p.MainWindowHandle.ToInt64() -ne $form.Current.NativeWindowHandle -or !$p.CloseMainWindow()) {
                    throw 'Could not close the verified setup window'
                }
            }
            break
        }
        if (!$p.WaitForExit(60000) -or $p.ExitCode -ne 0) { throw "Installer $Mode did not exit cleanly" }
        Write-Output "PASS UIA $Mode completed through the package's own setup window"
    } finally { $p.Dispose() }
}

function Get-NorainGuestService {
    Assert-NorainTestGuest
    if (!$?) { throw 'Missing or failed disposable guest check' }
    $svc = Get-CimInstance Win32_Service -Filter "Name='EventLog'" -ErrorAction Stop
    if ($svc.State -ne 'Running' -or !$svc.ProcessId) { throw 'Independent Windows Event Log service not running' }
    return [pscustomobject]@{
        ProcessId=$svc.ProcessId; Path=$svc.PathName; Mode=$svc.StartMode; Account=$svc.StartName
    }
}

function Assert-NorainGuestState($State,$Package,[bool]$Login,[switch]$Rebooted) {
    Assert-NorainTestGuest
    if (!$?) { throw 'Missing or failed disposable guest check' }
    $ErrorActionPreference = 'Stop'
    $bin = $State.Bin
    $config = $State.Config
    $cli = Join-Path $bin 'norain3.exe'
    $desktop = Join-Path $bin 'Norain-Desktop.exe'
    $hkcu = [Microsoft.Win32.Registry]::CurrentUser
    $install = 'Software\Norain\3'
    $run = 'Software\Microsoft\Windows\CurrentVersion\Run'
    $uninstall = 'Software\Microsoft\Windows\CurrentVersion\Uninstall'
    if ($hkcu.OpenSubKey($install).GetValue('Directory') -cne $bin -or
        $hkcu.OpenSubKey($install).GetValue('Profile') -cne $config -or
        [IO.File]::ReadAllText((Join-Path $bin 'norain.profile')).Trim() -cne $config) {
        throw 'Registry directories and profile marker disagree'
    }
    $key = $hkcu.OpenSubKey('Environment')
    try {
        $raw = $key.GetValue('Path','',[Microsoft.Win32.RegistryValueOptions]::DoNotExpandEnvironmentNames)
        if ($raw -cne $State.ExpectedPath -or $key.GetValueKind('Path') -ne 'ExpandString' -or
            @($raw.Split(';') | Where-Object { $_ -eq $bin }).Count -ne 1) {
            throw 'User PATH changed, lost original entries/type, or contains duplicate install paths'
        }
    } finally { $key.Dispose() }
    $key = $hkcu.OpenSubKey($run)
    try {
        $cmd = '"' + $desktop + '" -login -dir "' + $config + '"'
        if ($Login) {
            if ($key.GetValue('Norain3') -cne $cmd -or $key.GetValueKind('Norain3') -ne 'String') { throw 'Incorrect login command or registry type' }
        } elseif ('Norain3' -in $key.GetValueNames()) { throw 'Unexpected login command after install or rollback' }
    } finally { $key.Dispose() }
    if ($hkcu.OpenSubKey($install).GetValue('GuestOtherSetting') -ne 117 -or
        $hkcu.OpenSubKey("$uninstall\GuestOtherApp").GetValue('DisplayName') -cne 'Guest Other Application') {
        throw 'Third-party registry values changed'
    }
    $candidate=$Package.Version -eq '3.3.1'
    if ($candidate) {
        $registered=$hkcu.OpenSubKey("$uninstall\Norain3")
        if (!$registered -or $registered.GetValue('UninstallString') -cne ('"'+$desktop+'" -uninstall') -or
            !(Test-Path -LiteralPath "$bin\Norain-Recover.exe") -or !(Test-Path -LiteralPath "$bin\docs\Norain3-files.md")) {
            throw 'Missing 3.3 maintenance files or uninstall registration'
        }
    }
    foreach ($branch in "HKCU:\$uninstall","HKLM:\$uninstall",'HKLM:\Software\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall') {
        if (Test-Path -LiteralPath $branch) {
            foreach ($entry in Get-ChildItem -LiteralPath $branch) {
                if ($entry.PSChildName -match 'Norain' -or $entry.GetValue('DisplayName','') -match 'Norain') {
                    if ($candidate -and $branch -eq "HKCU:\$uninstall" -and $entry.PSChildName -eq 'Norain3') { continue }
                    throw "Unexpected Norain uninstall entry under $branch"
                }
            }
        }
    }
    $svc = Get-NorainGuestService
    if ($svc.Path -cne $State.Service.Path -or $svc.Mode -ne $State.Service.Mode -or
        $svc.Account -ne $State.Service.Account -or (!$Rebooted -and $svc.ProcessId -ne $State.Service.ProcessId)) {
        throw 'Independent service changed or restarted unexpectedly'
    }
    $shell = New-Object -ComObject WScript.Shell
    foreach ($file in $State.DesktopLink,$State.MenuLink) {
        if (!(Test-Path -LiteralPath $file -PathType Leaf)) { throw "Missing shortcut $file" }
        if ($State.Baseline -eq 'Unicode') {
            $explorer = New-Object -ComObject Shell.Application
            $folder = $explorer.NameSpace([IO.Path]::GetDirectoryName($file))
            $link = $folder.ParseName([IO.Path]::GetFileName($file)).GetLink
            $target = $link.Path
        } else {
            $link = $shell.CreateShortcut($file)
            $target = $link.TargetPath
        }
        if ($target -ne $desktop -or $link.WorkingDirectory -ne $bin -or $link.Arguments) {
            throw "Invalid shortcut target or command line $file"
        }
    }
    foreach ($name in $Package.Payload.Keys) {
        if ((Get-FileHash -LiteralPath (Join-Path $bin $name)).Hash -ne $Package.Payload[$name]) { throw "Wrong $name installed" }
    }
    if ((Invoke-NorainGuestCLI $cli $config @('version')) -cne "Norain $($Package.Version)") { throw 'CLI version mismatch' }
    if ((Invoke-NorainGuestCLI $cli $config @('network','id')) -cne $State.Identity) { throw 'Device identity changed' }
    foreach ($field in $State.Protected.PSObject.Properties) {
        if ((Get-FileHash -LiteralPath (Join-Path $config $field.Name)).Hash -ne $field.Value) { throw "Changed $($field.Name)" }
    }
    if (@(Get-ChildItem -LiteralPath $bin -Directory -Force -Filter '.stage-*').Count) { throw 'Unresolved installation transaction' }
    Write-Output "PASS $($Package.Version) payload, identity, registry paths, user PATH, login=$Login, shortcuts, independent service PID $($svc.ProcessId), third-party settings and uninstall entry. Checked version-specific uninstall registration."
}

function Wait-NorainGuestDesktop($State,$Package,[switch]$Login) {
    Assert-NorainTestGuest
    if (!$?) { throw 'Missing or failed disposable guest check' }
    $ErrorActionPreference = 'Stop'
    $desktop = Join-Path $State.Bin 'Norain-Desktop.exe'
    $cli = Join-Path $State.Bin 'norain3.exe'
    $config = $State.Config
    $control = Join-Path $config 'control.key'
    $watch = [Diagnostics.Stopwatch]::StartNew()
    while (!(Test-Path -LiteralPath $control) -or !(Test-Path -LiteralPath (Join-Path $config 'status.json'))) {
        if ($watch.Elapsed.TotalSeconds -gt 180) { throw "No ready desktop after 180 seconds, login=$Login" }
        Start-Sleep -Milliseconds 500
    }
    # Wait for the first desktop poll to finish before a legacy window is asked to exit.
    Start-Sleep -Seconds 3
    $processes = @(Get-CimInstance Win32_Process -Filter "Name='Norain-Desktop.exe' OR Name='frontend.exe' OR Name='norain3.exe'" -Property Name,ProcessId,ParentProcessId,CommandLine,ExecutablePath)
    $app = @($processes | Where-Object { $_.ExecutablePath -eq $desktop })
    $core = @($processes | Where-Object { $_.Name -eq 'norain3.exe' -and $_.CommandLine.Contains($config) })
    $frontend = @($processes | Where-Object { $_.Name -eq 'frontend.exe' -and $_.CommandLine.Contains($config) })
    if ($app.Count -ne 1 -or $frontend.Count -ne 1 -or $core.Count -ne 1 -or
        $core[0].ParentProcessId -ne $frontend[0].ProcessId -or $frontend[0].ParentProcessId -ne $app[0].ProcessId -or
        !$core[0].CommandLine.Contains('desktop-host') -or [IO.Path]::GetDirectoryName($core[0].ExecutablePath) -ne [IO.Path]::GetDirectoryName($frontend[0].ExecutablePath)) {
        throw "Expected one desktop -> frontend -> core for this profile (got $($app.Count),$($frontend.Count),$($core.Count))"
    }
    if ($Login -and (!$app[0].CommandLine.Contains('-login -dir ') -or !$app[0].CommandLine.Contains($config))) {
        throw 'Desktop is not the registered login launch'
    }
    if ((Get-FileHash -LiteralPath $core[0].ExecutablePath).Hash -ne $Package.Payload['norain3.exe']) { throw 'Running desktop core differs from shipped CLI' }
    $ep = [IO.File]::ReadAllText($control) | ConvertFrom-Json
    if ($ep.Addr -notmatch '^127\.0\.0\.1:(\d+)$') { throw 'Non-loopback admin endpoint' }
    $port = [int]$Matches[1]
    $ports = @(Get-NetTCPConnection -State Listen -LocalAddress '127.0.0.1' -OwningProcess $core[0].ProcessId | ForEach-Object { $_.LocalPort })
    if ($port -notin $ports -or $State.Port -notin $ports) { throw 'Core does not own both loopback listeners' }
    $status = Invoke-NorainGuestCLI $cli $config @('proxy','list') | ConvertFrom-Json
    if ($status.IP -ne '10.66.0.1' -or $status.Version -ne 1 -or $status.System -or $status.Mode -or $status.Port) {
        throw 'Virtual IP, roster or userspace mode changed'
    }
    if ($Package.Version -eq '3.3.1') {
        $health = Invoke-NorainGuestCLI $cli $config @('upgrade','health','-pid',[string]$core[0].ProcessId,'-json','-timeout','20s') | ConvertFrom-Json
        if ($health.pid -ne $core[0].ProcessId -or $health.ip -ne $status.IP -or $health.verification -ne 'ready') {
            throw 'Installed core did not pass its independent heartbeat check'
        }
    }
    return [pscustomobject]@{ Desktop=$app[0].ProcessId; Frontend=$frontend[0].ProcessId; Core=$core[0].ProcessId }
}

function Stop-NorainGuestDesktop($State,$Chain) {
    Assert-NorainTestGuest
    if (!$?) { throw 'Missing or failed disposable guest check' }
    $ErrorActionPreference = 'Stop'
    $cli = Join-Path $State.Bin 'norain3.exe'
    $processes = @(Get-Process -Id $Chain.Desktop,$Chain.Frontend,$Chain.Core)
    try {
        $null = Invoke-NorainGuestCLI $cli $State.Config @('upgrade','stop','-pid',[string]$Chain.Core)
        foreach ($p in $processes) {
            if (!$p.WaitForExit(45000)) { throw "Desktop process did not exit PID $($p.Id)" }
        }
        if (Test-Path -LiteralPath (Join-Path $State.Config 'control.key')) { throw 'Core did not release its control endpoint' }
    } finally { foreach ($p in $processes) { $p.Dispose() } }
    Write-Output "PASS normal shutdown of verified desktop core PID $($Chain.Core), frontend and GUI"
}

function Test-NorainGuestInstallation([string]$Media,[string]$Work,[string]$Baseline,[switch]$PowerBaseline) {
    Assert-NorainTestGuest
    if (!$?) { throw 'Missing or failed disposable guest check' }
    $ErrorActionPreference = 'Stop'
    if ($Work -notmatch '^[a-z]:\\' -or [IO.DriveInfo]::new($Work.Substring(0,3)).DriveType -ne 'Fixed') {
        throw 'Expected local guest workspace'
    }
    if ($Baseline -notin '3.0.0','3.0.1','Unicode') { throw 'Unexpected Windows test' }
    $unicode = $Baseline -eq 'Unicode'
    if (!$unicode) { $old = Get-NorainGuestPackage $Media $Baseline }
    $new = Get-NorainGuestPackage $Media 'candidate'
    $firstPackage = if ($unicode) { $new } else { $old }
    foreach ($pkg in $old,$new) { if ($pkg) { Write-Output "Verified $($pkg.Version) setup SHA256 $($pkg.SetupHash) zip SHA256 $($pkg.ZipHash)" } }
    $Work = (Resolve-Path -LiteralPath $Work).Path
    # The original installers rely on WScript.Shell, which can reject paths
    # outside the guest ANSI code page. Keep spaces in the program directory
    # and exercise the Unicode configuration directory independently.
    $bin = if ($unicode) { Join-Path $Work '程序 bin' } else { Join-Path $Work 'Program bin' }
    $config = Join-Path $Work '设备 profile'
    $cli = Join-Path $bin 'norain3.exe'
    $stateFile = Join-Path $Work 'installed-guest.json'
    $desktopLink = Join-Path ([Environment]::GetFolderPath('DesktopDirectory')) 'Norain 3.lnk'
    $menuLink = Join-Path ([Environment]::GetFolderPath('Programs')) 'Norain 3.lnk'
    $install = 'Software\Norain\3'
    $other = 'Software\Microsoft\Windows\CurrentVersion\Uninstall\GuestOtherApp'
    $run = 'Software\Microsoft\Windows\CurrentVersion\Run'
    $hkcu = [Microsoft.Win32.Registry]::CurrentUser
    foreach ($path in $bin,$config,$stateFile,$desktopLink,$menuLink,"HKCU:\$install","HKCU:\$other") {
        if (Test-Path -LiteralPath $path) { throw "This test needs a clean per-baseline guest snapshot. Found $path" }
    }
    $startup = $hkcu.OpenSubKey($run)
    if ($startup) {
        try { if ('Norain3' -in $startup.GetValueNames()) { throw 'Existing login entry in guest' } }
        finally { $startup.Dispose() }
    }
    $key = $hkcu.CreateSubKey($other)
    try { $key.SetValue('DisplayName','Guest Other Application') } finally { $key.Dispose() }
    $key = $hkcu.CreateSubKey($install)
    try { $key.SetValue('GuestOtherSetting',117,[Microsoft.Win32.RegistryValueKind]::DWord) } finally { $key.Dispose() }
    $envKey = $hkcu.CreateSubKey('Environment')
    try {
        $raw = $envKey.GetValue('Path','',[Microsoft.Win32.RegistryValueOptions]::DoNotExpandEnvironmentNames).TrimEnd(';')
        $base = if ($raw) { $raw + ';' } else { '' }
        $base += '%LOCALAPPDATA%\Guest Other Application\bin'
        $envKey.SetValue('Path',$base,[Microsoft.Win32.RegistryValueKind]::ExpandString)
    } finally { $envKey.Dispose() }

    $service = Get-NorainGuestService
    $otherTCP = [Net.Sockets.TcpListener]::new([Net.IPAddress]::Loopback,0)
    $client = [Net.Sockets.TcpClient]::new()
    $server = $null
    try {
        $otherTCP.Start()
        $client.Connect($otherTCP.LocalEndpoint)
        $server = $otherTCP.AcceptTcpClient()
        $client.ReceiveTimeout = $server.ReceiveTimeout = 5000
        Invoke-NorainGuestSetup $firstPackage.Setup $bin $config 'Baseline'
        $reserved = [Net.Sockets.TcpListener]::new([Net.IPAddress]::Loopback,0)
        $reserved.Start()
        try { $port = $reserved.LocalEndpoint.Port } finally { $reserved.Stop() }
        $null = Invoke-NorainGuestCLI $cli $config @('network','create','-name','GuestOwner','-addr',"127.0.0.1:$port")
        $identity = Invoke-NorainGuestCLI $cli $config @('network','id')
        if ($identity -notmatch 'id=[0-9a-f]{64}$') { throw 'No initial guest device identity' }
        [IO.File]::WriteAllText((Join-Path $config 'desktop-reconnect'),'off')
        $files = @{}
        foreach ($name in 'device.key','network.nri','desktop-reconnect') {
            $files[$name] = (Get-FileHash -LiteralPath (Join-Path $config $name)).Hash
        }
        $state = [pscustomobject]@{
            Baseline=$Baseline; Candidate=$new.SetupHash; User=[Security.Principal.WindowsIdentity]::GetCurrent().User.Value
            Boot=(Get-CimInstance Win32_OperatingSystem).LastBootUpTime.ToUniversalTime().Ticks
            Bin=$bin; Config=$config; Identity=$identity; Protected=[pscustomobject]$files; Port=$port
            ExpectedPath=($base+';'+$bin); Service=$service; DesktopLink=$desktopLink; MenuLink=$menuLink
        }
        Assert-NorainGuestState $state $firstPackage $false
        if ($unicode) {
            $psi = [Diagnostics.ProcessStartInfo]::new($desktopLink)
            $psi.UseShellExecute = $true
            $opened = [Diagnostics.Process]::Start($psi)
            try {
                $first = Wait-NorainGuestDesktop $state $new
            } finally { if ($opened) { $opened.Dispose() } }
            Write-Output "PASS Unicode shortcut launched actual desktop=$($first.Desktop) core=$($first.Core)"
            Invoke-NorainGuestSetup $new.Setup $bin $config 'UpgradeNoLogin'
            $again = Wait-NorainGuestDesktop $state $new
            if ($again.Core -eq $first.Core -or $again.Desktop -eq $first.Desktop) { throw 'No desktop replacement for Unicode install' }
            Assert-NorainGuestState $state $new $false
            Stop-NorainGuestDesktop $state $again
            Write-Output 'PASS Unicode program folder, profile, both shell links, live reinstall and identity'
            return
        }
        if ($PowerBaseline) {
            # Reboot the intact old installation before attempting a power cut.
            $state | ConvertTo-Json -Depth 6 | Set-Content -LiteralPath $stateFile -Encoding UTF8
            return
        }

        # Start the unmodified old GUI with the exact shortcut arguments and
        # working directory. Direct CreateProcess preserves the installer's token.
        $shell = New-Object -ComObject WScript.Shell
        $link = $shell.CreateShortcut($desktopLink)
        $start = [Diagnostics.ProcessStartInfo]::new($link.TargetPath,$link.Arguments)
        $start.WorkingDirectory = $link.WorkingDirectory
        $start.UseShellExecute = $false
        $p = [Diagnostics.Process]::Start($start)
        try {
            $first = Wait-NorainGuestDesktop $state $old
            if ($first.Desktop -ne $p.Id) { throw 'Unexpected desktop owner' }
        } finally { $p.Dispose() }
        Write-Output "PASS original $Baseline desktop PID $($first.Desktop), core PID $($first.Core), virtual IP 10.66.0.1"

        # Force a real configure failure after writing the login command. The
        # previously missing desktop link is also recreated before the conflict.
        # Both old links were created and validated above in the disposable VM.
        $savedMenu = Join-Path $Work 'old-menu.lnk'
        $savedDesktop = Join-Path $Work 'old-desktop.lnk'
        Move-Item -LiteralPath $menuLink -Destination $savedMenu
        Move-Item -LiteralPath $desktopLink -Destination $savedDesktop
        $conflict = $shell.CreateShortcut($menuLink)
        $conflict.TargetPath = Join-Path $env:WINDIR 'System32\notepad.exe'
        $conflict.Description = 'Unrelated guest application'
        $conflict.Save()
        $before = (Get-FileHash -LiteralPath $menuLink).Hash
        Invoke-NorainGuestSetup $new.Setup $bin $config 'Conflict'
        if ((Get-FileHash -LiteralPath $menuLink).Hash -ne $before -or (Test-Path -LiteralPath $desktopLink)) {
            throw 'The new desktop link was not rolled back or the third-party menu link changed'
        }
        Move-Item -LiteralPath $menuLink -Destination (Join-Path $Work 'third-party.lnk')
        Move-Item -LiteralPath $savedMenu -Destination $menuLink
        Move-Item -LiteralPath $savedDesktop -Destination $desktopLink
        $rollback = Wait-NorainGuestDesktop $state $old
        if ($rollback.Core -eq $first.Core -or $rollback.Desktop -eq $first.Desktop) { throw 'Legacy desktop was not restarted after rollback' }
        $reports = @(Get-ChildItem -LiteralPath $bin -Filter 'norain-upgrade-*.json' -File)
        if ($reports.Count -ne 1) { throw 'Expected a single rollback report' }
        $r = [IO.File]::ReadAllText($reports[0].FullName) | ConvertFrom-Json
        if (!$r.running_before -or !$r.desktop -or $r.verification -ne 'rolled_back' -or $r.installer -ne $new.Version) { throw 'Invalid rollback report' }
        Assert-NorainGuestState $state $old $false
        $client.GetStream().WriteByte(27)
        if ($server.GetStream().ReadByte() -ne 27) { throw 'Original TCP connection lost during rollback' }
        Write-Output "PASS collision rolled back login and created link. Preserved unrelated link, TCP stream, old desktop PID $($rollback.Desktop), restored old core PID $($rollback.Core)"

        Invoke-NorainGuestSetup $new.Setup $bin $config 'Upgrade'
        $active = Wait-NorainGuestDesktop $state $new
        if ($active.Core -eq $rollback.Core -or $active.Desktop -eq $rollback.Desktop) { throw 'No live handoff to the candidate desktop' }
        $next = @(Get-ChildItem -LiteralPath $bin -Filter 'norain-upgrade-*.json' -File | Where-Object { $_.Name -ne $reports[0].Name })
        if ($next.Count -ne 1) { throw 'Expected one new successful upgrade report' }
        $r = [IO.File]::ReadAllText($next[0].FullName) | ConvertFrom-Json
        if (!$r.running_before -or !$r.desktop -or $r.verification -ne 'ready' -or $r.installer -ne $new.Version) { throw 'Invalid upgrade report' }
        Assert-NorainGuestState $state $new $true
        $server.GetStream().WriteByte(81)
        if ($client.GetStream().ReadByte() -ne 81) { throw 'Independent TCP stream lost during upgrade' }
        Write-Output "PASS $Baseline -> $($new.Version) live UI upgrade desktop PID $($active.Desktop) frontend PID $($active.Frontend) core PID $($active.Core) and independent TCP stream"
        Stop-NorainGuestDesktop $state $active

        # Exercise the installed shortcut itself through the Windows shell.
        $launch = [Diagnostics.ProcessStartInfo]::new($desktopLink)
        $launch.UseShellExecute = $true
        $started = [Diagnostics.Process]::Start($launch)
        if ($started) { $started.Dispose() }
        $normal = Wait-NorainGuestDesktop $state $new
        if ($normal.Core -eq $active.Core) { throw 'Shortcut did not start a new process' }
        Write-Output "PASS installed desktop shortcut started the original profile with core PID $($normal.Core)"
        Stop-NorainGuestDesktop $state $normal
        $state | ConvertTo-Json -Depth 6 | Set-Content -LiteralPath $stateFile -Encoding UTF8
        Write-Output "PASS $Baseline installation. Actual login verification requires a reboot by the guest harness."
    } finally {
        if ($server) { $server.Dispose() }
        $client.Dispose()
        $otherTCP.Stop()
    }
}

function Test-NorainGuestLogin([string]$Media,[string]$Work,[string]$Baseline) {
    Assert-NorainTestGuest
    if (!$?) { throw 'Missing or failed disposable guest check' }
    $ErrorActionPreference = 'Stop'
    if ($Work -notmatch '^[a-z]:\\' -or [IO.DriveInfo]::new($Work.Substring(0,3)).DriveType -ne 'Fixed') {
        throw 'Expected local guest workspace'
    }
    $Work = (Resolve-Path -LiteralPath $Work).Path
    $state = Get-Content -LiteralPath (Join-Path $Work 'installed-guest.json') -Encoding UTF8 -Raw | ConvertFrom-Json
    $new = Get-NorainGuestPackage $Media 'candidate'
    $boot = (Get-CimInstance Win32_OperatingSystem).LastBootUpTime.ToUniversalTime().Ticks
    if ($state.Baseline -ne $Baseline -or $state.Candidate -ne $new.SetupHash -or
        $state.User -ne [Security.Principal.WindowsIdentity]::GetCurrent().User.Value -or
        $state.Bin -ne (Join-Path $Work 'Program bin') -or $state.Config -ne (Join-Path $Work '设备 profile') -or
        $boot -le [long]$state.Boot) { throw 'Expected the same tested package, guest account and profile after a genuine reboot' }
    # Do not start or repair a missing process here. Observe Windows logon first.
    $login = Wait-NorainGuestDesktop $state $new -Login
    Assert-NorainGuestState $state $new $true -Rebooted
    $commands = @(Get-Command norain3.exe -CommandType Application -All)
    if ($commands.Count -ne 1 -or $commands[0].Source -ne (Join-Path $state.Bin 'norain3.exe')) {
        throw 'Fresh login did not resolve the installed CLI exactly once on PATH'
    }
    Write-Output "PASS $Baseline reboot and real HKCU Run login, desktop PID $($login.Desktop), frontend PID $($login.Frontend), singleton core PID $($login.Core), unchanged 10.66.0.1 and user PATH"
    Stop-NorainGuestDesktop $state $login
    $cli = Join-Path $state.Bin 'norain3.exe'
    $enabled = $true
    foreach ($op in 'status','off','status','on','status') {
        if ($op -ne 'status') { $enabled = ($op -eq 'on') }
        $expected = if ($enabled) { 'on' } else { 'off' }
        if ((Invoke-NorainGuestCLI $cli $state.Config @('startup',$op)) -cne $expected) {
            throw "Installed CLI startup $op returned an unexpected state"
        }
        if ($op -ne 'status') { Assert-NorainGuestState $state $new $enabled -Rebooted }
    }
    $null = Invoke-NorainGuestCLI $cli $state.Config @('networks','add','School')
    $rejected = $false
    try { $null = Invoke-NorainGuestCLI $cli $state.Config @('-network','School','startup','off') }
    catch {
        if ($_.Exception.Message -notmatch '子网络不能修改默认网络的登录启动项') { throw }
        $rejected = $true
    }
    if (!$rejected) { throw 'Additional network changed the primary startup entry' }
    Assert-NorainGuestState $state $new $true -Rebooted
    Write-Output 'PASS installed CLI disabled and restored login, child network could not overwrite the primary startup entry'
}
