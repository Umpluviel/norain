#requires -Version 7.0
# Use an unpacked upstream Wintun 0.14.1 directory. The Windows package
# includes only the verified unmodified x64 DLL and its original license.
param(
    [string]$Driver = 'build/driver/wintun',
    [ValidateSet('required','optional')][string]$UpdatePolicy
)
$ErrorActionPreference = 'Stop'
Push-Location (Split-Path -Parent $PSScriptRoot)
$oldOS, $oldArch, $oldCGO = $env:GOOS, $env:GOARCH, $env:CGO_ENABLED
try {
    $dll = Join-Path $Driver 'bin/amd64/wintun.dll'
    if ((Get-FileHash -LiteralPath $dll).Hash -ne 'e5da8447dc2c320edc0fc52fa01885c103de8c118481f683643cacc3220dafce') {
        throw 'Unexpected Wintun build'
    }
    $env:GOARCH = 'amd64'
    $env:CGO_ENABLED = '0'
    $null = New-Item -ItemType Directory -Force -Path build/linux-amd64
    $modules = foreach ($os in 'linux', 'windows') {
        $env:GOOS = $os
        $bin = if ($os -eq 'linux') { 'build/linux-amd64/norain3' } else { 'build/norain3.exe' }
        go build -trimpath -buildvcs=false -ldflags='-s -w' -o $bin ./cmd/norain
        if ($LASTEXITCODE) { throw "Build failed for $os" }
        go list -deps -f '{{with .Module}}{{if not .Main}}{{.Path}} {{.Version}}|{{.Dir}}{{end}}{{end}}' ./cmd/norain
        if ($LASTEXITCODE) { throw "Could not list modules for $os" }
    }
    $program = & "$PWD/build/norain3.exe" version
    if ($LASTEXITCODE -or $program -notmatch '^Norain (\d+\.\d+\.\d+(?:-[a-z0-9.-]+)?)$') { throw 'Cannot determine package version' }
    $version = $Matches[1]
    go build -trimpath -buildvcs=false '-ldflags=-s -w -H=windowsgui' -o build/Norain-Recover.exe ./cmd/norain
    if ($LASTEXITCODE) { throw 'Repair build failed' }
    & "$PSScriptRoot/desktop.ps1" -OutDir build -Driver $Driver
    $notice = [System.Text.StringBuilder]::new()
    [void]$notice.AppendLine('Go toolchain and standard library')
    [void]$notice.AppendLine((Get-Content -LiteralPath "$(go env GOROOT)/LICENSE" -Raw))
    foreach ($m in ($modules | Sort-Object -Unique)) {
        if (!$m) { continue }
        $parts = $m.Split('|')
        [void]$notice.AppendLine("------ " + $parts[0] + " ------")
        [void]$notice.AppendLine((Get-Content -LiteralPath (Join-Path $parts[1] 'LICENSE') -Raw))
        foreach ($extra in 'NOTICE','NOTICE.txt','COPYRIGHT','PATENTS') {
            $path = Join-Path $parts[1] $extra
            if (Test-Path -LiteralPath $path -PathType Leaf) {
                [void]$notice.AppendLine((Get-Content -LiteralPath $path -Raw))
            }
        }
    }
    [void]$notice.AppendLine((Get-Content -LiteralPath 'internal/proxy/data/NOTICES.txt' -Raw))
    [void]$notice.AppendLine((Get-Content -LiteralPath 'desktop/Node-LICENSE.txt' -Raw))
    $notice.ToString() | Set-Content -LiteralPath build/THIRD-PARTY-NOTICES.txt -Encoding utf8
    $packages = @()
    foreach ($os in 'linux','windows') {
        $dest = "build/Norain3-$version-$os-amd64"
        $null = New-Item -ItemType Directory -Force -Path "$dest/docs"
        $files = @('README.md','Norain3.0开发目标.md','build/THIRD-PARTY-NOTICES.txt')
        if ($os -eq 'windows') {
            $files += @('build/norain3.exe','build/Norain-Recover.exe',$dll,'build/Norain-Desktop.exe','scripts/Norain3-Login.ps1')
            Copy-Item -LiteralPath (Join-Path $Driver 'LICENSE.txt') -Destination "$dest/Wintun-LICENSE.txt"
        } else { $files += 'build/linux-amd64/norain3' }
        Copy-Item -LiteralPath $files -Destination $dest
        $docs = @('docs/Norain3.3开发目标与验收标准.md','docs/组网Demo验收.md','docs/使用与验收.md','docs/Norain3-版本兼容与无损升级.md','docs/Norain3-兼容升级与多网络调研.md')
        Copy-Item -LiteralPath $docs -Destination "$dest/docs"
        # Never archive a whole destination folder. An existing user's
        # local state or exported subscriptions may be present in it.
        $paths = @($files | ForEach-Object { Split-Path -Leaf $_ }) + $docs
        if ($os -eq 'windows') { $paths += 'Wintun-LICENSE.txt' }
        $paths | ForEach-Object { "$((Get-FileHash -LiteralPath (Join-Path $dest $_)).Hash.ToLowerInvariant())  $_" } | Set-Content -LiteralPath "$dest/docs/Norain3-files.md" -Encoding utf8
        $paths += 'docs/Norain3-files.md'
        if (Test-Path -LiteralPath "$dest.zip") { Remove-Item -LiteralPath "$dest.zip" }
        $zip = [IO.Compression.ZipFile]::Open((Join-Path $PWD "$dest.zip"),'Create' -as [IO.Compression.ZipArchiveMode])
        try {
            foreach ($path in $paths) {
                $entry = [IO.Compression.ZipFileExtensions]::CreateEntryFromFile($zip,(Join-Path $PWD "$dest/$path"),$path)
                if ($path -eq 'norain3') { $entry.ExternalAttributes = 0x81ed0000 }
            }
        } finally { $zip.Dispose() }
        $packages += "$dest.zip"
    }
    $winPackage=(Resolve-Path "build/Norain3-$version-windows-amd64.zip").Path
    $hash=(Get-FileHash $winPackage).Hash
    $compiler=Join-Path $env:WINDIR 'Microsoft.NET/Framework64/v4.0.30319/csc.exe'
    $setupSources = (Get-ChildItem -LiteralPath installer/windows -Filter '*.cs' -File | Where-Object Name -NotLike '*Tests.cs').FullName
    & $compiler /nologo /target:winexe /optimize+ /platform:x64 /codepage:65001 /r:System.IO.Compression.dll /r:Microsoft.CSharp.dll /r:System.Management.dll /r:System.Web.Extensions.dll /r:System.Security.dll /win32manifest:desktop\app.manifest /win32icon:build\norain.ico "/resource:$winPackage,payload.$hash" /out:build\Norain3-Setup.exe @setupSources
    if ($LASTEXITCODE) { throw 'Windows setup build failed' }
    $packages += 'build/Norain3-Setup.exe','build/Norain-Recover.exe'
    $env:GOOS='linux'
    $payload='installer/linux/payload.zip'
    if (Test-Path -LiteralPath $payload) { throw "Unexpected existing $payload" }
    Copy-Item -LiteralPath "build/Norain3-$version-linux-amd64.zip" -Destination $payload
    try {
        $payloadHash=(Get-FileHash -LiteralPath $payload).Hash.ToLowerInvariant()
        go build -tags installer -trimpath -buildvcs=false "-ldflags=-s -w -X main.payloadSHA256=$payloadHash" -o build/Norain3-Setup-linux-amd64 ./installer/linux
        if ($LASTEXITCODE) { throw 'Linux setup build failed' }
    } finally { Remove-Item -LiteralPath $payload }
    $packages += 'build/Norain3-Setup-linux-amd64'
    $source = "build/Norain3-$version-source.zip"
    $include = @('README.md','Norain3.0开发目标.md','go.mod','go.sum','.gitignore','.gitattributes','build/THIRD-PARTY-NOTICES.txt') + $docs
    $include += 'internal/proxy/data/domains.gz','internal/proxy/data/cn.cidr','internal/proxy/data/NOTICES.txt','.github/workflows/go.yml'
    foreach ($file in Get-ChildItem -LiteralPath cmd,desktop,internal,scripts,tests,installer -File -Recurse) {
        if ($file.Extension -in '.go','.cs','.ps1','.sh','.cjs','.manifest' -or $file.Name -eq 'Node-LICENSE.txt' -or ($file.Name -eq 'README.md' -and $file.FullName.StartsWith((Join-Path $PWD 'tests\')))) {
            $include += [IO.Path]::GetRelativePath($PWD.Path,$file.FullName).Replace('\','/')
        }
    }
    if (Test-Path -LiteralPath $source) { Remove-Item -LiteralPath $source }
    $zip = [IO.Compression.ZipFile]::Open((Join-Path $PWD $source),'Create' -as [IO.Compression.ZipArchiveMode])
    try {
        foreach ($path in $include) {
            $null = [IO.Compression.ZipFileExtensions]::CreateEntryFromFile($zip,(Join-Path $PWD $path),$path)
        }
    } finally { $zip.Dispose() }
    $packages += $source
    Get-FileHash -LiteralPath $packages | ForEach-Object { "$($_.Hash.ToLowerInvariant())  $(Split-Path -Leaf $_.Path)" } | Set-Content -LiteralPath build/SHA256SUMS.txt -Encoding ascii
    Get-Content -LiteralPath build/SHA256SUMS.txt
    if ($UpdatePolicy) {
        & "$PSScriptRoot/release-notes.ps1" -Policy $UpdatePolicy -Path "build/Norain3-$version-release.md"
    }
} finally {
    $env:GOOS, $env:GOARCH, $env:CGO_ENABLED = $oldOS, $oldArch, $oldCGO
    Pop-Location
}
