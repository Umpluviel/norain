#requires -Version 7.0
# Only local Markdown files in a disposable directory. No GitHub client.
$ErrorActionPreference='Stop'
$prepare=Join-Path $PSScriptRoot '../scripts/release-notes.ps1'
$folder=[IO.Directory]::CreateTempSubdirectory('norain-draft-').FullName
$file=Join-Path $folder '本次发布 notes.md'
try {
    $required='<!-- norain-update: required -->'
    $optional='<!-- norain-update: optional -->'
    & $prepare -Path $file -Policy optional
    if ([IO.File]::ReadAllText($file).TrimEnd() -cne $optional) { throw 'Missing optional header' }
    $body="## 更新说明`r`n`r`n保留正文和链接 [Norain](https://github.com/Umpluviel/norain)`r`n"
    [IO.File]::WriteAllText($file,$body,[Text.UTF8Encoding]::new($true))
    foreach ($choice in 'required','required','optional','required') {
        & $prepare -Path $file -Policy $choice
        $header=if ($choice -eq 'required') { $required } else { $optional }
        if ([IO.File]::ReadAllText($file) -cne "$header`r`n$body") { throw 'Policy replacement changed release text' }
    }
    foreach ($invalid in "$required`n$optional", "$body$required", '<!-- norain-update: invalid -->') {
        [IO.File]::WriteAllText($file,$invalid)
        $rejected=$false
        try { & $prepare -Path $file -Policy required } catch { $rejected=$true }
        if (!$rejected -or [IO.File]::ReadAllText($file) -cne $invalid) { throw 'Ambiguous notes were overwritten' }
    }
    Write-Host 'PASS release notes, policy changes, UTF-8, CRLF, conflicting and misplaced headers'
} finally {
    [IO.File]::Delete($file)
    [IO.Directory]::Delete($folder)
}
