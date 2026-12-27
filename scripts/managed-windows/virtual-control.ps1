param([Parameter(Mandatory=$true)][ValidateSet('connect','disconnect')][string]$Action)
$ErrorActionPreference='Stop'
[Console]::OutputEncoding=[Text.UTF8Encoding]::new($false)
$OutputEncoding=[Text.UTF8Encoding]::new($false)
$secure='C:\Program Files\Norain3-dev8'
$base=Join-Path ([Environment]::GetFolderPath('LocalApplicationData')) 'Norain3\dev8'
$exe=Join-Path $secure 'norain.exe'
$homePath=Join-Path $base 'VirtualClient'
$pausePath=Join-Path $secure 'VIRTUAL_PAUSED'
$taskName='Norain3-dev8-VirtualNetwork'
$statusPath=Join-Path $secure 'virtual-control-status.json'
$lock=[Threading.Mutex]::new($false,'Global\Norain3-dev8-VirtualControl')
if(-not $lock.WaitOne(0)){$lock.Dispose();exit 2}
function Save-Status([string]$State,[string]$Message){
 $temp=Join-Path $secure 'virtual-control-status.new'
 [ordered]@{action=$Action;state=$State;message=$Message;checked_at_utc=[DateTime]::UtcNow.ToString('o')} | ConvertTo-Json | Set-Content -LiteralPath $temp -Encoding utf8
 Move-Item -LiteralPath $temp -Destination $statusPath -Force
}
try{
 $principal=[Security.Principal.WindowsPrincipal]::new([Security.Principal.WindowsIdentity]::GetCurrent())
 if(-not $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)){throw '需要管理员权限操作专用虚拟网卡'}
 $task=Get-ScheduledTask -TaskName $taskName
 if($task.Actions.Arguments -notlike ('*'+$secure+'\vnet-watch.ps1*')){throw '任务路径不匹配，未执行'}
 Save-Status 'running' '正在操作独立虚拟网卡'
 if($Action -eq 'disconnect'){
  # A persistent pause prevents the login trigger from reconnecting. It does
  # not disable certificate refresh, revoke grants, or touch any old service.
  'paused by GUI' | Set-Content -LiteralPath $pausePath -Encoding utf8
  $raw=& $exe tun restore --home $homePath --name norain-vnet8 --dedicated --apply --json
  if($LASTEXITCODE -ne 0){throw '专用虚拟网卡恢复失败；暂停标记已保留，请检查日志'}
  Stop-ScheduledTask -TaskName $taskName
  & $exe stop --home $homePath --json | Out-Null
  if($LASTEXITCODE -ne 0){throw '虚拟组网控制节点未能停止'}
  $routes=@(Get-NetRoute -DestinationPrefix '10.203.48.0/30' -ErrorAction SilentlyContinue | Where-Object InterfaceAlias -eq 'norain-vnet8')
  if($routes.Count){throw '专用路由仍存在，请检查清理状态'}
  Save-Status 'done' '虚拟网络已断开；证书自动维护继续运行'
 }else{
  if(Test-Path -LiteralPath (Join-Path $base 'DISABLED')){throw '部署已手动停用，不会自动恢复授权'}
  # Remove only the fixed, owned pause marker; no user files are deleted.
  if(Test-Path -LiteralPath $pausePath){Remove-Item -LiteralPath $pausePath}
  $task=Get-ScheduledTask -TaskName $taskName
  if($task.State -ne 'Running'){Start-ScheduledTask -TaskName $taskName}
  $ready=$false
  for($i=0;$i -lt 30;$i++){
   Start-Sleep -Seconds 1
   $a=Get-NetAdapter -Name norain-vnet8 -ErrorAction SilentlyContinue
   $r=@(Get-NetRoute -DestinationPrefix '10.203.48.0/30' -ErrorAction SilentlyContinue | Where-Object {$_.InterfaceIndex -eq $a.ifIndex -and $_.NextHop -eq '0.0.0.0'})
   if($a.Status -eq 'Up' -and $r.Count){$ready=$true;break}
   if((Get-ScheduledTask -TaskName $taskName).State -ne 'Running'){throw '组网任务已停止，请检查身份、授权和连接日志'}
  }
  if(-not $ready){throw '连接尚未就绪；后台任务仍按原策略重试，可刷新状态或断开'}
  Save-Status 'done' '专用虚拟网卡和路由已就绪，正在检查虚拟链路'
 }
}catch{
 Save-Status 'error' $_.Exception.Message
 exit 1
}finally{
 $lock.ReleaseMutex();$lock.Dispose()
}
