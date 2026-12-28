# Optional Windows TUN login for the portable .norain profile. Run as the user.
$ErrorActionPreference='Stop'
[Console]::OutputEncoding=[Text.UTF8Encoding]::new($false)
$dir=$PSScriptRoot
$node=Join-Path $dir 'norain3.exe'
$gui=Join-Path $dir 'Norain-Desktop.exe'
$state=Join-Path $dir '.norain'
$log=Join-Path $state 'login-status.txt'
$profileArgs=@('-dir',('"'+$state+'"'))
function Report-NorainLogin([string]$status) {
    Set-Content -LiteralPath $log -Value ("{0:s}  {1}" -f (Get-Date),$status) -Encoding UTF8
}
function Read-NorainStatus {
    $ErrorActionPreference='Continue'
    $json=& $node -dir $state proxy list 2>$null
    if($LASTEXITCODE -eq 0 -and $json){return (ConvertFrom-Json -InputObject ($json -join [Environment]::NewLine) -ErrorAction SilentlyContinue)}
}
function Enable-NorainRouting([string]$adapter) {
    $ErrorActionPreference='Continue'
    & $node -dir $state proxy use -exit auto -iface $adapter -mode enhanced 2>$null | Out-Null
    return ($LASTEXITCODE -eq 0)
}
function Start-NorainWindow([bool]$attach) {
    $options=@('-login')+$profileArgs
    if($attach){$options+='-attach'}
    Start-Process -FilePath $gui -WorkingDirectory $dir -ArgumentList $options
}
if(!(Test-Path -LiteralPath "$state\network.nri")) { Start-NorainWindow $false;return }
try {
    $s=Read-NorainStatus
    if(!$s) {
        Report-NorainLogin 'Waiting for Windows authorization to start the TUN.'
        try {
            $p=Start-Process -FilePath $node -WorkingDirectory $dir -ArgumentList ($profileArgs+@('start','-tun')) -Verb RunAs -WindowStyle Hidden -PassThru
            if(!$p.WaitForExit(30000) -or $p.ExitCode -ne 0){throw 'TUN startup failed'}
        } catch {
            Report-NorainLogin 'TUN was not started. Opening desktop in user mode.'
            Start-NorainWindow ([bool](Read-NorainStatus))
            return
        }
    }
    Report-NorainLogin 'Waiting for network and a working authorized exit.'
    $until=(Get-Date).AddMinutes(3)
    do {
        $s=Read-NorainStatus
        if($s){
            if(!$s.System){Report-NorainLogin 'No system tunnel available.';break}
            if($s.Mode){Report-NorainLogin ('Already active: '+$s.Mode);break}
            if(@($s.Exits|Where-Object State -eq 'ready').Count -gt 0){
                $route=Get-NetRoute -DestinationPrefix '0.0.0.0/0' -ErrorAction SilentlyContinue |
                    Where-Object { $s.Interfaces -contains $_.InterfaceAlias } |
                    Sort-Object { $_.RouteMetric + $_.InterfaceMetric } | Select-Object -First 1
                $adapter=$route.InterfaceAlias
                if(!$adapter -and @($s.Interfaces).Count -eq 1){$adapter=@($s.Interfaces)[0]}
                if($adapter -and (Enable-NorainRouting $adapter)){
                    $s=Read-NorainStatus
                    if($s.Mode -eq 'enhanced' -and $s.AutomaticExit){Report-NorainLogin 'Enhanced routing active, automatic exit.';break}
                }
            }
        }
        Start-Sleep -Seconds 3
    }while((Get-Date) -lt $until)
    if(!$s.Mode -and (Get-Date) -ge $until){Report-NorainLogin 'Routing not enabled after 3 minutes. Check network, exits and rules.'}
    Start-NorainWindow ([bool]$s)
} catch { Report-NorainLogin ('Login error at line '+$_.InvocationInfo.ScriptLineNumber+' '+$_.FullyQualifiedErrorId);exit 1 }
