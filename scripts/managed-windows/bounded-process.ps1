function Invoke-BoundedProcess {
 param([string]$Executable,[string[]]$Arguments,[int]$TimeoutSeconds=40,[string]$ErrorFile)
 $quoted=@($Arguments | ForEach-Object {'"'+(($_ -replace '(\\*)"','$1$1\"') -replace '(\\+)$','$1$1')+'"'})
 $start=[Diagnostics.ProcessStartInfo]::new()
 $start.FileName=$Executable
 $start.Arguments=$quoted -join ' '
 $start.UseShellExecute=$false;$start.CreateNoWindow=$true
 $start.RedirectStandardOutput=$true;$start.RedirectStandardError=$true
 $start.StandardOutputEncoding=[Text.UTF8Encoding]::new($false)
 $start.StandardErrorEncoding=[Text.UTF8Encoding]::new($false)
 $process=[Diagnostics.Process]::new();$process.StartInfo=$start
 try{
  if(-not $process.Start()){throw '维护子进程启动失败'}
  $stdout=$process.StandardOutput.ReadToEndAsync()
  $stderr=$process.StandardError.ReadToEndAsync()
  if(-not $process.WaitForExit($TimeoutSeconds*1000)){
   $process.Kill();$process.WaitForExit()
   throw ('维护命令执行超时（'+$TimeoutSeconds+' 秒），本次检查已停止，将按计划重试')
  }
  $output=$stdout.GetAwaiter().GetResult();$errorText=$stderr.GetAwaiter().GetResult()
  if($ErrorFile){[IO.File]::WriteAllText($ErrorFile,$errorText,[Text.UTF8Encoding]::new($true))}
  if($process.ExitCode -ne 0){throw ('维护命令未成功，退出码 '+$process.ExitCode+'；请检查本机维护日志')}
  return $output
 }finally{$process.Dispose()}
}
