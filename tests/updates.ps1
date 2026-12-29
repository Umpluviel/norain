#requires -Version 7
param([string]$PreviewDirectory)
$ErrorActionPreference='Stop'
$root=Split-Path -Parent $PSScriptRoot
$compiler=Join-Path $env:WINDIR 'Microsoft.NET/Framework64/v4.0.30319/csc.exe'
$test=Join-Path ([IO.Path]::GetTempPath()) ('norain-release-test-'+[guid]::NewGuid().ToString('N')+'.exe')
$src=(Get-ChildItem -LiteralPath "$root/desktop" -File -Filter '*.cs').FullName
$src+=Join-Path $PSScriptRoot 'UpdateTests.cs'
try {
    & $compiler /nologo /target:exe /main:Norain.UpdateTests /platform:x64 /codepage:65001 /nowarn:0649 /r:System.Net.Http.dll /r:System.Web.Extensions.dll /r:System.Drawing.dll /r:System.Windows.Forms.dll "/out:$test" $src
    if($LASTEXITCODE){throw 'Update check test compilation failed'}
    if($PreviewDirectory){
        $null=New-Item -ItemType Directory -Path $PreviewDirectory -Force
        & $test (Resolve-Path -LiteralPath $PreviewDirectory).Path
    }else{& $test}
    if($LASTEXITCODE){throw 'Update check test failed'}
}finally{
    if(Test-Path -LiteralPath $test -PathType Leaf){Remove-Item -LiteralPath $test}
}
