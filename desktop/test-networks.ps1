#requires -Version 7.3
# Requires scripts/desktop.ps1 -UITest and a matching temporary CLI.
param([Parameter(Mandatory)][string]$Build)
$ErrorActionPreference='Stop'
$core=(Resolve-Path -LiteralPath "$Build/norain3.exe").Path
$ui=(Resolve-Path -LiteralPath "$Build/Norain-UITest.exe").Path
$root=[IO.Directory]::CreateTempSubdirectory('norain-multi-ui-').FullName
$cli=$window=$null
function Start-MeshFixture([string]$program,[string[]]$params){
    $info=[Diagnostics.ProcessStartInfo]::new($program)
    $info.WorkingDirectory=$root
    $info.UseShellExecute=$false
    $info.CreateNoWindow=$true
    $info.WindowStyle='Hidden'
    $info.Environment['NORAIN_UI_MULTI']='1'
    $info.Environment['NORAIN_UPGRADE_RESTORE']='tray'
    foreach($p in $params){$info.ArgumentList.Add($p)}
    [Diagnostics.Process]::Start($info)
}
function Invoke-TestMeshCLI([string[]]$params){
    $null=& $core -dir $root @params
    if($LASTEXITCODE){throw "Fixture CLI error $params"}
}
try {
    Invoke-TestMeshCLI @('network','create','-name','Primary')
    Invoke-TestMeshCLI @('networks','add','CLI')
    Invoke-TestMeshCLI @('-network','CLI','network','create','-name','Existing')
    $cli=Start-MeshFixture $core @('-dir',$root,'-network','CLI','up','-loopback','-family','4')
    for($i=0;$i -lt 100 -and !(Test-Path -LiteralPath "$root/networks/CLI/status.json");$i++){
        if($cli.HasExited){throw 'CLI startup failed'}
        Start-Sleep -Milliseconds 150
    }
    $window=Start-MeshFixture $ui @('-dir',$root,'-loopback','-family','4')
    if(!$window.WaitForExit(90000)){throw 'UI timeout'}
    for($i=0;$i -lt 120;$i++){
        $errors=Get-ChildItem -LiteralPath $root -Filter '*.fail'
        if($errors){throw (($errors|Get-Content -Raw) -join ' ')}
        if(@(Get-ChildItem -LiteralPath $root -Filter '*.pass').Count -eq 3 -and !(Test-Path -LiteralPath "$root/networks/校园/control.key")){break}
        Start-Sleep -Milliseconds 100
    }
    if($i -eq 120 -or $window.ExitCode -or $cli.HasExited -or (Test-Path -LiteralPath "$root/control.key") -or
       (Test-Path -LiteralPath "$root/networks/CLI/desktop-reconnect")){throw 'Independent windows or CLI did not remain isolated'}
    'PASS primary, shared Chinese alias and attached CLI with overlapping IPs, independent sessions and no automatic TUN switch'
} finally {
    [IO.File]::WriteAllText("$root/finish","ok")
    if($cli -and !$cli.HasExited){
        $null=& $core -dir $root -network CLI stop
        if(!$cli.WaitForExit(10000)){$cli.Kill($true);$cli.WaitForExit()}
    }
    if($window -and !$window.HasExited){$window.Kill($true);$window.WaitForExit()}
    $resolved=(Resolve-Path -LiteralPath $root).Path
    if($resolved -eq $root -and (Split-Path -Leaf $resolved) -like 'norain-multi-ui-*'){
        Remove-Item -LiteralPath $resolved -Recurse -Force
    }
}
