# Host-side ISO writer. Input directories are populated from explicit allowlists.
# Works without mounting volumes, host shares or a network for the guest.
function Assert-NorainServerEdition([string]$Image) {
    $ErrorActionPreference = 'Stop'
    # Query metadata from the original WIM read-only. Do not apply or mount an
    # image on the host. Setup must select exactly the desktop evaluation SKU.
    if (!('NorainLab.Wim' -as [type])) {
        Add-Type -TypeDefinition @'
using System;
using System.ComponentModel;
using System.Runtime.InteropServices;
namespace NorainLab {
    public static class Wim {
        [DllImport("wimgapi.dll", CharSet=CharSet.Unicode, ExactSpelling=true, SetLastError=true)]
        static extern IntPtr WIMCreateFile(string path, uint access, uint creation, uint flags, uint compress, out uint result);
        [DllImport("wimgapi.dll", ExactSpelling=true, SetLastError=true)]
        static extern bool WIMGetImageInformation(IntPtr handle, out IntPtr data, out uint size);
        [DllImport("wimgapi.dll", ExactSpelling=true)]
        static extern bool WIMCloseHandle(IntPtr handle);
        [DllImport("kernel32.dll")]
        static extern IntPtr LocalFree(IntPtr memory);
        public static string Read(string path) {
            uint result;
            IntPtr handle = WIMCreateFile(path, 0x80000000, 3, 0, 0, out result);
            if (handle == IntPtr.Zero || handle == new IntPtr(-1)) throw new Win32Exception(Marshal.GetLastWin32Error());
            try {
                uint size;
                IntPtr buffer;
                if (!WIMGetImageInformation(handle, out buffer, out size)) throw new Win32Exception(Marshal.GetLastWin32Error());
                try {
                    if (size == 0 || size > 16 * 1024 * 1024 || size % 2 != 0) throw new InvalidOperationException("Invalid WIM metadata size");
                    return Marshal.PtrToStringUni(buffer,(int)(size/2)).Trim('\0','\ufeff');
                } finally { LocalFree(buffer); }
            } finally { WIMCloseHandle(handle); }
        }
    }
}
'@
    }
    $xml = [xml][NorainLab.Wim]::Read((Get-Item -LiteralPath $Image).FullName)
    $index = @($xml.WIM.IMAGE | Where-Object { $_.INDEX -eq '2' })
    if ($index.Count -ne 1 -or $index[0].WINDOWS.EDITIONID -ne 'ServerStandardEval' -or
        $index[0].WINDOWS.INSTALLATIONTYPE -ne 'Server' -or $index[0].NAME -notmatch 'Windows Server 2025') {
        throw 'Image 2 is not Windows Server 2025 Standard Evaluation with Desktop Experience'
    }
    "Verified image 2 $($index[0].NAME) edition=$($index[0].WINDOWS.EDITIONID) type=$($index[0].WINDOWS.INSTALLATIONTYPE)"
}

function New-NorainTestISO([string]$Source,[string]$Path,[string]$Label) {
    $ErrorActionPreference = 'Stop'
    if ($Label -notin 'NORAINBOOT','NORAINTEST') { throw 'Unrecognized test volume' }
    if (!$IsWindows -or $PSVersionTable.PSVersion.Major -lt 7) { throw 'Requires Windows and PowerShell 7' }
    if (!('NorainLab.Media' -as [type])) {
        Add-Type -TypeDefinition @'
using System;
using System.IO;
using System.Runtime.InteropServices;
using System.Runtime.InteropServices.ComTypes;
namespace NorainLab {
    public static class Media {
        public static void Write(object source, string path, long size) {
            IStream stream = (IStream)source;
            IntPtr n = Marshal.AllocCoTaskMem(4);
            try {
                byte[] block = new byte[131072];
                using (FileStream file = new FileStream(path, FileMode.CreateNew, FileAccess.Write, FileShare.None)) {
                    while (size > 0) {
                        int want = (int)Math.Min(size, block.Length);
                        stream.Read(block, want, n);
                        int read = Marshal.ReadInt32(n);
                        if (read <= 0 || read > want) throw new EndOfStreamException("Optical image truncated");
                        file.Write(block, 0, read);
                        size -= read;
                    }
                    file.Flush(true);
                }
            } finally { Marshal.FreeCoTaskMem(n); }
        }
    }
}
'@
    }
    $tree = Get-Item -LiteralPath $Source
    if (!$tree.PSIsContainer -or ($tree.Attributes -band [IO.FileAttributes]::ReparsePoint) -or
        @(Get-ChildItem -LiteralPath $Source -Recurse -Force -Attributes ReparsePoint).Count) { throw 'Unsafe optical media input' }
    $image = New-Object -ComObject IMAPI2FS.MsftFileSystemImage
    try {
        $image.ChooseImageDefaultsForMediaType(6)
        $image.FileSystemsToCreate = 3
        $image.VolumeName = $Label
        $image.Root.AddTree($tree.FullName,$false)
        $result = $image.CreateResultImage()
        $stream = $result.ImageStream
        [NorainLab.Media]::Write($stream,$ExecutionContext.SessionState.Path.GetUnresolvedProviderPathFromPSPath($Path),[long]$result.TotalBlocks * $result.BlockSize)
    } finally {
        foreach ($item in $stream,$result,$image) {
            if ($null -ne $item -and [Runtime.InteropServices.Marshal]::IsComObject($item)) {
                $null = [Runtime.InteropServices.Marshal]::FinalReleaseComObject($item)
            }
        }
    }
}

function Copy-NorainTestPackage([string]$Source,[string]$Output,[string]$Release) {
    $ErrorActionPreference = 'Stop'
    $version = if ($Release -eq 'candidate') { '3.0.2-dev.2' } else { $Release }
    if ($Release -notin '3.0.0','3.0.1','candidate') { throw 'Unexpected release' }
    $null = New-Item -ItemType Directory -Path $Output
    $manifest = Get-Content -Encoding UTF8 -LiteralPath (Join-Path $Source 'SHA256SUMS.txt')
    $selected = foreach ($name in 'Norain3-Setup.exe',"Norain3-$version-windows-amd64.zip") {
        $file = Get-Item -LiteralPath (Join-Path $Source $name)
        if ($file.Attributes -band [IO.FileAttributes]::ReparsePoint) { throw 'Unexpected reparse point' }
        $sha = (Get-FileHash -LiteralPath $file.FullName).Hash.ToLowerInvariant()
        if (@($manifest -match ('^' + $sha + '\s+\*?' + [Regex]::Escape($name) + '$')).Count -ne 1) {
            throw "Manifest mismatch $name"
        }
        $target = Join-Path $Output $name
        [IO.File]::Copy($file.FullName,$target)
        if ((Get-FileHash -LiteralPath $target).Hash -ne $sha) { throw 'Media copy mismatch' }
        "$sha  $name"
    }
    Set-Content -LiteralPath (Join-Path $Output 'SHA256SUMS.txt') -Value $selected -Encoding Ascii
}

function New-NorainTestDisc([string]$Directory,[string]$Baseline,[string]$Previous,[string]$Candidate,[int]$CutAt=0,[switch]$LoginUnit) {
    $ErrorActionPreference = 'Stop'
    if ($Baseline -notin '3.0.0','3.0.1','Unicode' -or $CutAt -notin 0,81,96) { throw 'Unexpected baseline or power cut position' }
    $source = (New-Item -ItemType Directory -Path (Join-Path $Directory 'test-media')).FullName
    foreach ($script in 'Install.ps1','Network.ps1','Guest.ps1','Power.ps1') {
        Copy-Item -LiteralPath (Join-Path $PSScriptRoot $script) -Destination $source
    }
    Set-Content -LiteralPath (Join-Path $source 'NorainLab.txt') -Value $Baseline -Encoding Ascii
    Set-Content -LiteralPath (Join-Path $source 'CutAt.txt') -Value $CutAt -Encoding Ascii
    if ($Baseline -ne 'Unicode') { Copy-NorainTestPackage $Previous (Join-Path $source $Baseline) $Baseline }
    Copy-NorainTestPackage $Candidate (Join-Path $source 'candidate') 'candidate'
    if ($LoginUnit) {
        if ($CutAt) { throw 'Use the isolated login test with the normal matrix' }
        Push-Location (Join-Path $PSScriptRoot '../..')
        try {
            go test -c -buildvcs=false -trimpath -o (Join-Path $source 'login.test.exe') ./cmd/norain
            if ($LASTEXITCODE) { throw 'Could not compile supplementary isolated registry unit test' }
        } finally { Pop-Location }
    }
    New-NorainTestISO $source (Join-Path $Directory 'test.iso') 'NORAINTEST'
}
