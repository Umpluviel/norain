#requires -Version 7
# Offline builds use the checked-in files. Refresh only after reviewing the
# upstream commits, licenses and checksums, then run the routing tests.
param([string]$Cache = 'build/auto-data')
$ErrorActionPreference = 'Stop'
Push-Location (Split-Path -Parent $PSScriptRoot)
try {
    $null = New-Item -ItemType Directory -Force -Path $Cache,'internal/proxy/data'
    function Get-NorainDataFile([string]$Repo,[string]$Commit,[string]$File,[string]$Hash) {
        $path = Join-Path $Cache "$Hash.raw"
        if (!(Test-Path -LiteralPath $path)) {
            Invoke-WebRequest "https://raw.githubusercontent.com/$Repo/$Commit/$File" -OutFile $path -TimeoutSec 90
        }
        if ((Get-FileHash -LiteralPath $path).Hash -ne $Hash) { throw "Hash mismatch for $Repo/$File" }
        return (Resolve-Path -LiteralPath $path).Path
    }
    $ipSource = 'gaoyifan/china-operator-ip'
    $domainSource = 'felixonmars/dnsmasq-china-list'
    $ipRev = 'aacde8b11d4b545105e5257817d3e5be64f07b23'
    $domainRev = 'cec9ce1eb38bc8feced1282cf494a82e4e8b1e5f'
    $ips = Get-NorainDataFile $ipSource $ipRev china46.txt F45964F0A57A8CCCB3C149105120574A6198C527425374A03E6F7D0055B2F5C1
    $names = Get-NorainDataFile $domainSource $domainRev accelerated-domains.china.conf 480CB73504D5DE7FD02D697E7B861A2DE1E566F098666D1B23F40E88FA9DC300
    $ipLicense = Get-NorainDataFile $ipSource 74030c39ae554571790a62302d8e706cb2843d55 LICENSE 8F4D03A581484143945A9FAC471C3B669D5AADA68361FD1F25886C3DDBDD786A
    $domainLicense = Get-NorainDataFile $domainSource $domainRev LICENSE F9E00539C44942D94E3C6D20F0C90E63E810EA181B10F16A252C93E4EA5CEFD7
    $list = [Collections.Generic.SortedSet[string]]::new([StringComparer]::Ordinal)
    foreach ($line in [IO.File]::ReadLines($names)) {
        if (!$line -or $line.StartsWith('#')) { continue }
        if ($line -cnotmatch '^server=/([a-z0-9.-]+)/114\.114\.114\.114$') {throw 'Unexpected domain entry'}
        $null = $list.Add($Matches[1])
    }
    $root = (Resolve-Path 'internal/proxy/data').Path
    $buf = [Text.Encoding]::ASCII.GetBytes([string]::Join([char]10,[string[]]$list))
    $outFile = [IO.File]::Create((Join-Path $root 'domains.gz'))
    try {
        $zip = [IO.Compression.GZipStream]::new($outFile,[IO.Compression.CompressionLevel]::Optimal)
        try {$zip.Write($buf,0,$buf.Length)} finally {$zip.Dispose()}
    } finally {$outFile.Dispose()}
    Copy-Item -LiteralPath $ips -Destination "$root/cn.cidr"
    @("IP prefixes from https://github.com/$ipSource/blob/$ipRev/china46.txt", (Get-Content $ipLicense -Raw),
      "Domain suffixes extracted from https://github.com/$domainSource/blob/$domainRev/accelerated-domains.china.conf", (Get-Content $domainLicense -Raw)) |
        Set-Content -LiteralPath "$root/NOTICES.txt" -Encoding utf8
    "Bundled $($list.Count) suffixes"
} finally {Pop-Location}
