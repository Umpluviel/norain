#requires -Version 7.0
# This prepares a local draft only. The complete file is the GitHub Release body.
[CmdletBinding()]
param(
    [ValidateSet('required','optional')][string]$Policy,
    [string]$Path
)
$ErrorActionPreference='Stop'
$root=Split-Path -Parent $PSScriptRoot
if (!$Path) {
    $source=Get-Content -LiteralPath (Join-Path $root 'cmd/norain/help.go') -Raw -Encoding utf8
    if ($source -cnotmatch '(?m)^const version = "([0-9]+\.[0-9]+\.[0-9]+(?:-[a-z0-9.-]+)?)"') {
        throw '无法读取源码版本。请用 -Path 指定发布说明文件。'
    }
    $Path=Join-Path $root "build/Norain3-$($Matches[1])-release.md"
}
$file=$ExecutionContext.SessionState.Path.GetUnresolvedProviderPathFromPSPath($Path)
if ([IO.Path]::GetExtension($file) -ne '.md') { throw '请指定 Markdown 发布说明文件（.md）。' }
if (!$Policy) {
    Write-Host "发布说明  $file"
    Write-Host '1  必要更新    关闭提示后返回托盘，后台节点继续运行'
    Write-Host '2  可选更新    允许暂不更新，继续使用管理窗口'
    $Policy=switch (Read-Host '请选择本次更新类型 [1/2]') {
        '1' { 'required' }
        '2' { 'optional' }
        default { throw '未选择有效类型，未写入发布说明。' }
    }
}
$Policy=$Policy.ToLowerInvariant()
$utf8=[Text.UTF8Encoding]::new($false,$true)
$body=''
if ([IO.File]::Exists($file)) {
    $body=[IO.File]::ReadAllText($file,$utf8)
    # Replace only a recognized first line. Keep the publisher's Markdown.
    $body=$body -creplace '\A\s*<!-- norain-update: (?:required|optional) -->[ \t]*(?:\r?\n|\z)',''
    if ($body -match 'norain-update:') { throw '发布说明中有重复或位置不正确的更新标记。请先核对，原文件未修改。' }
}
$header="<!-- norain-update: $Policy -->"
$newline=if ($body.Contains("`r`n")) { "`r`n" } else { "`n" }
$content=$header+$newline+$body
$directory=[IO.Path]::GetDirectoryName($file)
$null=[IO.Directory]::CreateDirectory($directory)
$tmp=Join-Path $directory ([IO.Path]::GetRandomFileName())
try {
    [IO.File]::WriteAllText($tmp,$content,$utf8)
    [IO.File]::Move($tmp,$file,$true)
} finally {
    if ([IO.File]::Exists($tmp)) { [IO.File]::Delete($tmp) }
}
$label=if ($Policy -eq 'required') { '必要更新' } else { '可选更新' }
Write-Host "已选择$label  $header"
Write-Host "本地草稿  $file"
Write-Host '请将完整内容用作 GitHub Release 正文，保留首行标记。没有上传或发布。'
