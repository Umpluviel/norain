#requires -Version 7
param([string]$OutDir='build', [switch]$UITest,[string]$Driver='build/driver/wintun')
$ErrorActionPreference='Stop'
Push-Location (Split-Path -Parent $PSScriptRoot)
try {
    $null=New-Item -ItemType Directory -Force -Path $OutDir
    $OutDir=(Resolve-Path -LiteralPath $OutDir).Path
    $compiler=Join-Path $env:WINDIR 'Microsoft.NET/Framework64/v4.0.30319/csc.exe'
    if(!(Test-Path -LiteralPath $compiler)){throw 'Requires Windows x64 with .NET Framework 4.8'}
    Add-Type -AssemblyName System.Drawing
    $logo=[Drawing.Bitmap]::new(128,128)
    $g=[Drawing.Graphics]::FromImage($logo)
    $g.SmoothingMode='AntiAlias'
    $mint=[Drawing.Color]::FromArgb(135,238,198)
    $p=[Drawing.Pen]::new([Drawing.Color]::White,10)
    $p.LineJoin='Round'
    $b=[Drawing.SolidBrush]::new($mint)
    $base=[Drawing.SolidBrush]::new([Drawing.Color]::FromArgb(12,112,96))
    $g.FillEllipse($base,0,0,128,128)
    $g.DrawLines($p,[Drawing.Point[]]@([Drawing.Point]::new(35,94),[Drawing.Point]::new(35,34),[Drawing.Point]::new(93,94),[Drawing.Point]::new(93,34)))
    $g.FillEllipse($b,24,23,22,22)
    $g.FillEllipse($b,82,83,22,22)
    $g.Dispose();$p.Dispose();$b.Dispose();$base.Dispose()
    $stream=[IO.MemoryStream]::new()
    $logo.Save($stream,[Drawing.Imaging.ImageFormat]::Png)
    $ico=Join-Path $OutDir 'norain.ico'
    $writer=[IO.BinaryWriter]::new([IO.File]::Create($ico))
    $writer.Write([byte[]]@(0,0,1,0,1,0,128,128,0,0,1,0,32,0))
    $writer.Write([int]$stream.Length);$writer.Write([int]22);$writer.Write($stream.ToArray())
    $writer.Dispose();$stream.Dispose();$logo.Dispose()
    $flags=@('/nologo','/target:winexe','/optimize+','/platform:x64','/codepage:65001','/r:System.Net.Http.dll','/r:System.Web.Extensions.dll','/r:System.Drawing.dll','/r:System.Windows.Forms.dll',"/win32icon:$ico",'/nowarn:0649')
    $flags+='/win32manifest:desktop/app.manifest'
    $name='Norain-Desktop.exe'
    $iconsDir=Join-Path $OutDir 'payload'
    $null=New-Item -Type Directory -Force -Path $iconsDir
    $frontend=Join-Path $iconsDir 'frontend.exe'
    $config=Join-Path $iconsDir 'sea.json'
    $nodeVersion=node -p 'process.versions.node'
    if($nodeVersion -ne '26.13.0'){throw 'Use Node.js 26.13.0 x64 for this build, including the matching license.'}
    @{main=(Resolve-Path 'desktop/frontend.cjs').Path;output=$frontend;disableExperimentalSEAWarning=$true;execArgvExtension='none';useCodeCache=$true} | ConvertTo-Json | Set-Content -LiteralPath $config -Encoding utf8
    node --build-sea=$config
    if($LASTEXITCODE){throw 'Node.js build failed'}
    foreach ($path in @($frontend,"$OutDir/norain3.exe",(Join-Path $Driver 'bin/amd64/wintun.dll'))){
        $path=(Resolve-Path -LiteralPath $path).Path
        $leaf=Split-Path -Leaf $path
        $hash=(Get-FileHash -LiteralPath $path).Hash
        $packed=Join-Path $iconsDir "$leaf.gz"
        $inputFile=[IO.File]::OpenRead($path)
        $gzip=[IO.Compression.GZipStream]::new([IO.File]::Create($packed),[IO.Compression.CompressionLevel]::Fastest)
        try{$inputFile.CopyTo($gzip)}finally{$inputFile.Dispose();$gzip.Dispose()}
        $flags+="/resource:$packed,$leaf.$hash"
    }
    if($UITest){$flags+='/define:UITEST';$name='Norain-UITest.exe'}
    $flags+="/resource:$Driver/LICENSE.txt,Wintun-LICENSE.txt"
    $flags+='/resource:desktop/Node-LICENSE.txt,Node-LICENSE.txt'
    $src=Get-ChildItem -LiteralPath desktop -File -Filter '*.cs'
    & $compiler @flags "/out:$OutDir\$name" $src.FullName
    if($LASTEXITCODE){throw 'Desktop build failed'}
} finally {Pop-Location}
