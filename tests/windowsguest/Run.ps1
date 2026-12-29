#requires -Version 7.3
[CmdletBinding()]
param(
    [Parameter(Mandatory)][ValidateSet('Prepare','Test','Probe')][string]$Action,
    [Parameter(Mandatory)][string]$Output,
    [Parameter(Mandatory)][string]$Tools,
    [Parameter(Mandatory)][string]$ImageTool,
    [string]$InstallationISO,[switch]$AcceptEvaluation,[string]$ParentDirectory,
    [ValidateSet('3.0.0','3.0.1','Unicode')][string]$Baseline,
    [string]$Previous,[string]$Candidate,
    [ValidateRange(2048,6144)][int]$MemoryMB=3584,
    [ValidateSet('whpx','tcg')][string]$Accel='whpx',
    [ValidateRange(300,7200)][int]$TimeoutSeconds=2700,
    [int]$CutAt=0,[switch]$LoginUnit
)
$ErrorActionPreference = 'Stop'
if (!$IsWindows) { throw 'Windows x64 required' }
. "$PSScriptRoot\Media.ps1"
. "$PSScriptRoot\Boot.ps1"
. "$PSScriptRoot\Machine.ps1"
if ($Action -eq 'Prepare' -and (!$AcceptEvaluation -or !$InstallationISO)) {
    throw 'Use the official Windows Server 2025 English evaluation ISO only after accepting the evaluation license'
}
if ($Action -eq 'Test' -and (!$Baseline -or !($Previous -or $Baseline -eq 'Unicode') -or !$Candidate -or !$ParentDirectory -or
    $CutAt -notin 0,81,96 -or ($Baseline -eq 'Unicode' -and ($CutAt -or $LoginUnit)))) {
    throw 'Specify prepared base, baseline version, previous and candidate directories, and optional cut at 81 or 96'
}
$dir = New-NorainPrivateDirectory $Output
$argsForVM = @{
    Directory=$dir; QemuDirectory=(Join-Path $Tools 'qemu'); ImageTool=$ImageTool; MemoryMB=$MemoryMB
    TimeoutSeconds=$TimeoutSeconds; Accel=$Accel
}
if ($Action -eq 'Probe') {
    Start-NorainOfflineVM @argsForVM -Scenario Probe
    return
}
if ($Action -eq 'Prepare') {
    $iso = Assert-NorainLabFile $InstallationISO '7b052573ba7894c9924e3e87ba732ccd354d18cb75a883efa9b900ea125bfd51'
    $seven = Assert-NorainLabFile (Join-Path $Tools '7zip\7z.exe') 'dc0493429fe28136fcb177a0e77c9875cbb3b0bff5f2f8eeba4df302e98cef76'
    $null = Assert-NorainLabFile (Join-Path $Tools '7zip\7z.dll') '500db9eb17f3c21b729ba41dd02ecfe1823da05028c7e4ba129084cc74cc364e'
    $inspect = Join-Path $dir 'verify'
    & $seven x "-o$inspect" $iso 'setup.exe' 'sources\setup.exe' 'bootmgr.efi' 'sources\install.wim' | Out-File -LiteralPath "$dir\inspect.log"
    if ($LASTEXITCODE) { throw 'Failed to inspect the source ISO' }
    foreach ($file in 'setup.exe','sources\setup.exe','bootmgr.efi') {
        $signature = Get-AuthenticodeSignature -LiteralPath (Join-Path $inspect $file)
        "$file $($signature.Status) $($signature.SignerCertificate.Subject)" | Tee-Object -FilePath "$dir\signatures.log" -Append
        if ($file -like '*.exe' -and ($signature.Status -ne 'Valid' -or $signature.SignerCertificate.Subject -notmatch 'O=Microsoft Corporation')) {
            throw "Cannot confirm Microsoft setup signature $file"
        }
    }
    $image = Join-Path $inspect 'sources\install.wim'
    try {
        Assert-NorainServerEdition $image | Tee-Object -FilePath "$dir\signatures.log" -Append
    } finally { if (Test-Path -LiteralPath $image -PathType Leaf) { Remove-Item -LiteralPath $image } }
    try {
        New-NorainBootDisc $dir -AcceptEvaluation:$AcceptEvaluation
        Start-NorainOfflineVM @argsForVM -Scenario Prepare -InstallationISO $iso
    } finally {
        # The optical image contains the disposable administrator credential.
        $disc = Join-Path $dir 'boot.iso'
        if (Test-Path -LiteralPath $disc -PathType Leaf) { Remove-Item -LiteralPath $disc }
    }
    return
}

New-NorainTestDisc $dir $Baseline $Previous $Candidate $CutAt -LoginUnit:$LoginUnit
Start-NorainOfflineVM @argsForVM -Scenario $Baseline -ParentDirectory $ParentDirectory -CutAt $CutAt
if ($CutAt) {
    Start-NorainOfflineVM @argsForVM -Scenario $Baseline -ParentDirectory $ParentDirectory -CutAt $CutAt -AfterCut
}
$null = Assert-NorainLabFile (Join-Path $ParentDirectory 'system.qcow2') (Get-Content -LiteralPath (Join-Path $ParentDirectory 'system.sha256') -Raw).Trim()
'PASS base disk digest unchanged'
