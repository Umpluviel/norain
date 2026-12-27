$ErrorActionPreference='Stop'
$principal=[Security.Principal.WindowsPrincipal]::new([Security.Principal.WindowsIdentity]::GetCurrent())
if(-not $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)){
 Start-Process -FilePath ((Get-Process -Id $PID).Path) -Verb RunAs -ArgumentList @('-NoProfile','-File',('"'+$PSCommandPath+'"')) -WindowStyle Hidden
 exit
}
$secure='C:\Program Files\Norain3-dev8'
$base=Join-Path ([Environment]::GetFolderPath('LocalApplicationData')) 'Norain3\dev8'
try{
 if((Get-Acl -LiteralPath $secure).Owner -notmatch 'Administrators|S-1-5-32-544'){throw '受保护目录所有者不匹配'}
 $task=Get-ScheduledTask -TaskName 'Norain3-dev8-VirtualNetwork'
 if($task.Actions.Arguments -notlike ('*'+$secure+'\vnet-watch.ps1*')){throw '任务定义不匹配'}
 $watch=Join-Path $secure 'vnet-watch.ps1'
 $script=[IO.File]::ReadAllText($watch)
 # Eliminate all privileged configuration from user-editable managed.json.
 $start=$script.IndexOf('$config=Get-Content')
 $end=$script.IndexOf('$exe=Join-Path')
 if($start -ge 0 -and $end -gt $start){
  $virtualHome=(Join-Path $base 'VirtualClient').Replace("'","''")
  $fixed='$config=[pscustomobject]@{bin=''C:\Program Files\Norain3-dev8'';virtual_home='''+$virtualHome+''';interface=''WLAN'';virtual_name=''norain-vnet8'';virtual_address=''10.203.48.2/30'';allowed_ips=''10.203.48.1/32'';driver_sha256=''e5da8447dc2c320edc0fc52fa01885c103de8c118481f683643cacc3220dafce''}'
  $script=$script.Substring(0,$start)+$fixed+"`r`n"+$script.Substring($end)
 }
 $disabled='(Test-Path -LiteralPath (Join-Path $base ''DISABLED''))'
 $paused='('+ $disabled+' -or (Test-Path -LiteralPath (Join-Path $PSScriptRoot ''VIRTUAL_PAUSED'')))'
 if($script -notmatch 'VIRTUAL_PAUSED'){$script=$script.Replace($disabled,$paused)}
 [IO.File]::WriteAllText($watch,$script,[Text.UTF8Encoding]::new($true))
 $control=[IO.File]::ReadAllText((Join-Path $PSScriptRoot 'virtual-control.ps1'))
 [IO.File]::WriteAllText((Join-Path $secure 'virtual-control.ps1'),$control,[Text.UTF8Encoding]::new($true))
 foreach($name in @('maintain-client.ps1','bounded-process.ps1')){
  $content=[IO.File]::ReadAllText((Join-Path $PSScriptRoot $name))
  [IO.File]::WriteAllText((Join-Path $base $name),$content,[Text.UTF8Encoding]::new($true))
 }
 $maintenance=Get-ScheduledTask -TaskName 'Norain3-dev8-CertificateRefresh'
 $settings=$maintenance.Settings;$settings.ExecutionTimeLimit='PT3M'
 Set-ScheduledTask -TaskName $maintenance.TaskName -Settings $settings | Out-Null
 @{status='installed';checked_at_utc=[DateTime]::UtcNow.ToString('o')} | ConvertTo-Json | Set-Content -LiteralPath (Join-Path $base 'gui-control-install.json') -Encoding utf8
}catch{
 @{status='error';reason=$_.Exception.Message} | ConvertTo-Json | Set-Content -LiteralPath (Join-Path $base 'gui-control-install.json') -Encoding utf8
 exit 1
}
