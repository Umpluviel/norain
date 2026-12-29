#requires -Version 7.0
# Build the candidate CLI in a fresh temporary directory. Do not run Setup.Main.
$ErrorActionPreference = 'Stop'
$compiler = Join-Path $env:WINDIR 'Microsoft.NET/Framework64/v4.0.30319/csc.exe'
$temp = (New-Item -ItemType Directory -Path (Join-Path $PSScriptRoot ("NorainSetup-" + [Guid]::NewGuid().ToString('N')))).FullName
Push-Location (Join-Path $PSScriptRoot '../..')
try {
    $payload = Join-Path $temp payload
    $null = New-Item -ItemType Directory -Path "$payload/docs"
    go build -buildvcs=false -o "$payload/norain3.exe" ./cmd/norain
    if ($LASTEXITCODE) { throw 'Could not compile the candidate core' }
    & "$payload/norain3.exe" -dir "$temp/seed" network create -name SetupTest -addr 127.0.0.1:40660 | Out-Null
    if ($LASTEXITCODE) { throw 'Could not create the isolated test identity' }
    [IO.File]::WriteAllText("$payload/Norain-Desktop.exe", 'new')
    [IO.File]::WriteAllText("$payload/docs/guide.txt", 'new')
    $zip = Join-Path $temp test.zip
    [IO.Compression.ZipFile]::CreateFromDirectory($payload,$zip)
    $hash = (Get-FileHash -LiteralPath $zip).Hash
    $exe = Join-Path $temp Test.exe
    $setupSources = (Get-ChildItem -LiteralPath $PSScriptRoot -Filter '*.cs' -File | Where-Object Name -NotLike '*Tests.cs').FullName
    & $compiler /nologo /platform:x64 /codepage:65001 /r:System.IO.Compression.dll /r:Microsoft.CSharp.dll /r:System.Management.dll /r:System.Web.Extensions.dll /r:System.Security.dll "/resource:$zip,payload.$hash" "/out:$exe" /main:SetupTests @setupSources "$PSScriptRoot\SetupTests.cs"
    if ($LASTEXITCODE) { throw 'Could not compile setup tests' }
    & $exe $temp
    if ($LASTEXITCODE) { throw 'Setup tests failed' }
    & $compiler /nologo /platform:x64 /codepage:65001 "/out:$payload\Norain-Desktop.exe" "$PSScriptRoot\DesktopFixtureTests.cs"
    if ($LASTEXITCODE) { throw 'Could not compile isolated desktop fixture' }
    Copy-Item -LiteralPath "$payload/Norain-Desktop.exe" -Destination "$payload/frontend.exe"
    $zip = Join-Path $temp desktop.zip
    [IO.Compression.ZipFile]::CreateFromDirectory($payload,$zip)
    $hash = (Get-FileHash -LiteralPath $zip).Hash
    $exe = Join-Path $temp DesktopTest.exe
    & $compiler /nologo /platform:x64 /codepage:65001 /r:System.IO.Compression.dll /r:Microsoft.CSharp.dll /r:System.Management.dll /r:System.Web.Extensions.dll /r:System.Security.dll "/resource:$zip,payload.$hash" "/out:$exe" /main:DesktopHandoffTests @setupSources "$PSScriptRoot\DesktopHandoffTests.cs"
    if ($LASTEXITCODE) { throw 'Could not compile desktop handoff test' }
    & $exe $temp
    if ($LASTEXITCODE) { throw 'Desktop handoff test failed' }
} finally {
    Pop-Location
    $resolved = (Resolve-Path -LiteralPath $temp).Path
    if ((Split-Path -Parent $resolved) -eq $PSScriptRoot -and (Split-Path -Leaf $resolved) -match '^NorainSetup-[0-9a-f]{32}$') {
        Remove-Item -LiteralPath $resolved -Recurse -Force
    }
}
