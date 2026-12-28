#requires -Version 7
param([string]$Program='build/norain3.exe')
$ErrorActionPreference='Stop'
$exe=(Resolve-Path -LiteralPath $Program).Path
$work=Join-Path ([IO.Path]::GetTempPath()) ("Norain CLI "+[guid]::NewGuid().ToString("N"))
function Invoke-NorainCheck([string]$name,[string[]]$params){
    $text=& $exe -dir "$work/$name" @params
    if($LASTEXITCODE){throw "CLI failed $name $params"}
    return $text
}
try{
    $l=[Net.Sockets.TcpListener]::new([Net.IPAddress]::Loopback,0);$l.Start();$port=$l.LocalEndpoint.Port;$l.Stop()
    $a=(Invoke-NorainCheck A @('network','create','-name','A','-addr',"127.0.0.1:$port"))[0].Split('=')[-1]
    $null=Invoke-NorainCheck B @('network','request','-name','B')
    $b=(Invoke-NorainCheck B @('network','id')).Split('=')[-1]
    $null=Invoke-NorainCheck A @('network','invite','-file',"$work/B/B.request",'-id',$b)
    $null=Invoke-NorainCheck B @('network','join','-file',"$work/A/network.nri",'-id',$a)
    foreach($n in 'A','B'){
        $msg=Invoke-NorainCheck $n @('start','-loopback','-family','4')
        if($msg -notmatch 'pid=(\d+)'){throw 'Missing PID'}
        if((Get-Process -Id $Matches[1]).MainWindowHandle -ne 0){throw 'unexpected window'}
        $snap=Invoke-NorainCheck $n @('status','-json')|ConvertFrom-Json
        if($snap.Version -ne 2){throw 'bad roster'}
    }
    'PASS background start, status -json and enrollment'
    $null=Invoke-NorainCheck A @('proxy','provide','-allow','B')
    for($i=0;$i -lt 22;$i++){
        $info=Invoke-NorainCheck B @('proxy','list')|ConvertFrom-Json
        if($info.Exits -and $info.Exits[0].State -eq 'ready'){break}
        Start-Sleep -Milliseconds 500
    }
    $null=Invoke-NorainCheck B @('proxy','export','-exit','A','-out',"$work/node.yaml")
    $null=Invoke-NorainCheck A @('proxy','withdraw')
    'PASS exit registration, discovery, export and withdrawal'
    'Headless file check' |Set-Content -LiteralPath "$work/report.txt" -Encoding utf8
    $id=Invoke-NorainCheck B @('file','send','-to','A',"$work/report.txt")
    for($i=0;$i -lt 25;$i++){
        $list=Invoke-NorainCheck A @('file','list')|ConvertFrom-Json
        if($list -and $list[0].State -eq 'pending'){break}
        Start-Sleep -Milliseconds 200
    }
    $null=Invoke-NorainCheck A @('file','accept',$id,"$work/received")
    for($i=0;$i -lt 25;$i++){
        $job=Invoke-NorainCheck B @('file','show',$id)|ConvertFrom-Json
        if($job.State -eq 'completed'){break}
        Start-Sleep -Milliseconds 250
    }
    if($job.State -ne 'completed' -or (Get-FileHash "$work/report.txt").Hash -ne (Get-FileHash "$work/received/Norain-$id/report.txt").Hash){throw 'incorrect file'}
    'PASS file send/list/accept/show and SHA-256'
}finally{
    foreach($n in 'B','A'){
        if(Test-Path -LiteralPath "$work/$n/control.key"){Invoke-NorainCheck $n @('stop')}
        foreach($file in 'provider.key','device.key'){
            $path=Join-Path $work "$n/$file"
            if(Test-Path -LiteralPath $path){Remove-Item -LiteralPath $path}
        }
    }
    if(Test-Path "$work/node.yaml"){Remove-Item -LiteralPath "$work/node.yaml"}
}
'PASS graceful stop'
