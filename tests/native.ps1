#requires -Version 7
$ErrorActionPreference='Stop'
Push-Location (Split-Path -Parent $PSScriptRoot)
$work=Join-Path ([IO.Path]::GetTempPath()) ("norain-test-"+[guid]::NewGuid().ToString("N"))
$null=New-Item -ItemType Directory -Path $work
$dir=(Resolve-Path build/native).Path
$exe=Join-Path $dir "norain3.exe"
$ui=Join-Path $dir "Norain-UITest.exe"
function Invoke-NorainCli([string]$id,[string[]]$params) {
    $txt=& $exe -dir "$work/$id" @params
    if($LASTEXITCODE){throw "command failed for $id"}
    $txt
}
function Start-NorainTest([string]$id,[string]$tag){
    $env:NORAIN_UI_CONNECTED=if($tag -eq 'connected'){'1'}else{'0'}
    $started=[datetime]::UtcNow.AddSeconds(-1)
    $proc=Start-Process -FilePath $ui -WorkingDirectory $work -ArgumentList @('-dir',$id,'-loopback','-family','4') -PassThru -WindowStyle Hidden
    $sent=$false
    for($i=0;$i -lt 130 -and !$proc.HasExited;$i++){
        if($id -eq 'Luna' -and !$sent){
            $jobs=Invoke-NorainCli Atlas @('file','list')|ConvertFrom-Json
            if($jobs -and $jobs[0].State -eq 'pending'){
                Invoke-NorainCli Atlas @('file','accept',$jobs[0].ID,"$work/received")
                $sent=$true
            }
        }
        Start-Sleep -Milliseconds 300
    }
    if(!$proc.HasExited){$null=$proc.CloseMainWindow();throw "Timed out $tag"}
    $result=Get-Item -LiteralPath "$dir/$tag.result"
    if($result.LastWriteTimeUtc -lt $started -or (Get-Content $result.FullName -Raw) -ne 'PASS'){throw (Get-Content $result.FullName -Raw)}
    if(Test-Path "$work/$id/control.key"){throw "GUI left its service running"}
    "PASS $tag UI and shutdown"
}
try {
    Start-NorainTest Blank first
    $l=[Net.Sockets.TcpListener]::new([Net.IPAddress]::Loopback,0);$l.Start();$port=$l.LocalEndpoint.Port;$l.Stop()
    $a=(Invoke-NorainCli Atlas @('network','create','-name','Atlas','-addr',"127.0.0.1:$port"))[0].Split('=')[-1]
    $b=(Invoke-NorainCli Luna @('network','request','-name','Luna'))[0].Split('=')[-1]
    $null=Invoke-NorainCli Atlas @('network','invite','-file',"$work/Luna/Luna.request",'-id',$b)
    $null=Invoke-NorainCli Luna @('network','join','-file',"$work/Atlas/network.nri",'-id',$a)
    $psi=[Diagnostics.ProcessStartInfo]::new($exe,"-dir Atlas desktop-host -loopback -family 4")
    $psi.WorkingDirectory=$work;$psi.UseShellExecute=$false;$psi.RedirectStandardInput=$true;$psi.CreateNoWindow=$true
    $psi.WindowStyle='Hidden';$psi.RedirectStandardOutput=$true
    $node=[Diagnostics.Process]::Start($psi)
    Start-Sleep -Seconds 1
    Invoke-NorainCli Atlas @('proxy','provide','-allow','Luna')
    Start-NorainTest Luna connected
    $path=Get-ChildItem -LiteralPath "$work/received" -Filter message.txt -Recurse -File
    if((Get-Content -LiteralPath $path.FullName -Raw) -ne 'Norain native test'){throw 'incorrect file'}
    'PASS desktop to native core transfer'
}finally{
    if($node -and !$node.HasExited){$node.StandardInput.Close();$null=$node.WaitForExit(6000)}
    foreach($id in 'Blank','Atlas','Luna'){
        foreach($name in 'device.key','provider.key','control.key'){
            $p=Join-Path $work "$id/$name"
            if(Test-Path -LiteralPath $p){Remove-Item -LiteralPath $p}
        }
    }
    Pop-Location
}
