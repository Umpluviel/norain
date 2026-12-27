$ErrorActionPreference='Stop'
[Console]::OutputEncoding=[Text.UTF8Encoding]::new($false)
$OutputEncoding=[Text.UTF8Encoding]::new($false)
$base=$PSScriptRoot
. (Join-Path $PSScriptRoot 'bounded-process.ps1')
$config=Get-Content -Raw -LiteralPath (Join-Path $base 'managed.json') | ConvertFrom-Json
if(Test-Path -LiteralPath (Join-Path $base 'DISABLED')){exit 0}
try{$guard=[IO.FileStream]::new((Join-Path $base 'maintenance.lock'),[IO.FileMode]::OpenOrCreate,[IO.FileAccess]::ReadWrite,[IO.FileShare]::None)}catch{exit 0}
try{
 $helper=Join-Path $config.bin 'norain-maintain.exe'
 $ssh=Join-Path $env:SystemRoot 'System32/OpenSSH/ssh.exe'
 $sshArgs=@('-T','-oBatchMode=yes','-oStrictHostKeyChecking=yes','-oClearAllForwardings=yes','-oForwardAgent=no','-oConnectTimeout=15','-oServerAliveInterval=10','-oServerAliveCountMax=2',$config.ssh_alias)
 $reply=Invoke-BoundedProcess -Executable $ssh -Arguments ($sshArgs+@('/usr/bin/python3 /opt/norain3-dev8/maintain.py bundle')) -ErrorFile (Join-Path $base 'ssh-maintenance-error.log')

 $bundle=$reply | ConvertFrom-Json
 $certPath=Join-Path $base 'received-device.crt';$caPath=Join-Path $base 'received-ca.crt'
 [IO.File]::WriteAllBytes($certPath,[Convert]::FromBase64String($bundle.cert))
 [IO.File]::WriteAllBytes($caPath,[Convert]::FromBase64String($bundle.ca))
 $results=@()
 foreach($homePath in @($config.client_home,$config.virtual_home)){
  $result=Invoke-BoundedProcess -Executable $helper -Arguments @('install','--home',$homePath,'--cert',$certPath,'--ca',$caPath) -TimeoutSeconds 15

  $results+=($result | ConvertFrom-Json)
 }
 # The mTLS server reports this physical TCP connection's source. This is
 # management metadata only; business traffic does not use SSH forwarding.
 $pathReply=Invoke-BoundedProcess -Executable $helper -Arguments @('path','--home',$config.client_home,'--peer',$config.peer,'--bind-interface',$config.interface) -TimeoutSeconds 20 -ErrorFile (Join-Path $base 'path-maintenance-error.log')
 $source=($pathReply | ConvertFrom-Json).observed_source
 $parsed=$null
 if($source -notmatch '^[0-9.]+$' -or -not [Net.IPAddress]::TryParse($source,[ref]$parsed) -or $parsed.AddressFamily -ne [Net.Sockets.AddressFamily]::InterNetwork){throw '服务器观察到的来源不是有效 IPv4'}
 $reply=Invoke-BoundedProcess -Executable $ssh -Arguments ($sshArgs+@('/usr/bin/python3 /opt/norain3-dev8/maintain.py source '+$source)) -ErrorFile (Join-Path $base 'ssh-maintenance-error.log')
 $sourceStatus=$reply | ConvertFrom-Json
 [ordered]@{checked_at_utc=[DateTime]::UtcNow.ToString('o');status='active';certificate_days=180;renew_before_days=30;certificates=$results;firewall=$sourceStatus;business_ssh_tunnels=0} | ConvertTo-Json -Depth 6 | Set-Content -LiteralPath (Join-Path $base 'maintenance-status.json') -Encoding utf8
}catch{
 [ordered]@{checked_at_utc=[DateTime]::UtcNow.ToString('o');status='attention';reason=$_.Exception.Message} | ConvertTo-Json | Set-Content -LiteralPath (Join-Path $base 'maintenance-status.json') -Encoding utf8
 exit 1
}finally{$guard.Dispose()}
