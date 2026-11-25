# ============================================================================
# scripts/gen-icons.ps1 - generate the Tauri desktop icon set
# ============================================================================
#
# WHAT THIS DOES
#   Renders `milo.png` (4000x4000 source) into the exact file set that
#   `tauri build` requires, and writes them to
#   `apps/desktop/src-tauri/icons/`.
#
# WHY A SCRIPT INSTEAD OF HAND-MADE FILES
#   The icon set is a build input that Tauri *validates the existence of*
#   at bundle time. If a single file is missing, `tauri build` fails with an
#   opaque "icon not found" error on a machine that cannot regenerate it.
#   Keeping the generator in the repository makes the icons reproducible
#   from source on any Windows machine, which is what makes the desktop
#   build auditable rather than a binary blob nobody can verify.
#
# OUTPUT (Tauri v2 default `bundle.icon` set, plus extras)
#   32x32.png          16-32px taskbar / tray
#   128x128.png        Windows installer, Linux hicolor
#   128x128@2x.png     256px Retina
#   icon.png           512px generic fallback
#   Square*Logo.png    512px Windows tile logos (used by the MSI/installer)
#   StoreLogo.png      50px  Windows Store
#   icon.ico           multi-resolution 16/32/48/64/128/256
#   icon.icns          Apple, PNG-backed chunks ic07..ic14
#
# WHY .ico AND .icns ARE WRITTEN BY HAND HERE
#   System.Drawing can emit .ico but only from raw DIBs, which produces a
#   32-bit BMP payload with no alpha for the smaller sizes. Every current
#   Windows shell renders that badly. Windows Vista+ and every current macOS
#   both accept PNG-compressed icon entries, so both containers are written
#   directly. The result is smaller AND alpha-correct, which is why this is
#   not a naive `Image.Save(path)` call.
#
# USAGE
#   powershell -ExecutionPolicy Bypass -File scripts/gen-icons.ps1
#
# REQUIRES
#   Windows PowerShell 5.1 or PowerShell 7+ with System.Drawing available.
#   Output files are committed; contributors only need to re-run this after
#   the brand mark changes.
# ============================================================================

[CmdletBinding()]
param(
    # Source artwork. Must be square; it is centre-cropped if not.
    # Left null here because `$PSScriptRoot` is not yet bound while the
    # `param` block is being evaluated under `powershell -File`; the real
    # defaults are resolved in the body.
    [string]$Source,

    # Destination directory for the rendered icon set.
    [string]$OutDir
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

# `$PSScriptRoot` is the scripts/ directory; walk up to the repo root.
$RepoRoot = Split-Path -Parent $PSScriptRoot
if (-not $Source) { $Source = Join-Path $RepoRoot 'milo.png' }
if (-not $OutDir) { $OutDir = Join-Path $RepoRoot 'apps\desktop\src-tauri\icons' }

Add-Type -AssemblyName System.Drawing

# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------

# Render $Source into a square bitmap of $Size px, centre-cropped, then
# premultiplied onto transparency. Returns a new Bitmap the caller owns.
function New-SquareBitmap {
    param(
        [System.Drawing.Image]$Image,
        [int]$Size,
        [System.Drawing.Drawing2D.InterpolationMode]$Interpolation =
            [System.Drawing.Drawing2D.InterpolationMode]::HighQualityBicubic
    )

    # Centre-crop the source to a square so the mark is never distorted.
    $side = [Math]::Min($Image.Width, $Image.Height)
    $sx = [int](($Image.Width - $side) / 2)
    $sy = [int](($Image.Height - $side) / 2)

    $bmp = New-Object System.Drawing.Bitmap($Size, $Size,
        [System.Drawing.Imaging.PixelFormat]::Format32bppArgb)

    $g = [System.Drawing.Graphics]::FromImage($bmp)
    try {
        $g.Clear([System.Drawing.Color]::Transparent)
        $g.CompositingMode =
            [System.Drawing.Drawing2D.CompositingMode]::SourceCopy
        $g.CompositingQuality =
            [System.Drawing.Drawing2D.CompositingQuality]::HighQuality
        $g.InterpolationMode = $Interpolation
        $g.PixelOffsetMode =
            [System.Drawing.Drawing2D.PixelOffsetMode]::HighQuality
        $g.SmoothingMode =
            [System.Drawing.Drawing2D.SmoothingMode]::HighQuality
        $g.DrawImage($Image,
            (New-Object System.Drawing.Rectangle(0, 0, $Size, $Size)),
            $sx, $sy, $side, $side,
            [System.Drawing.GraphicsUnit]::Pixel)
    }
    finally {
        $g.Dispose()
    }

    return $bmp
}

# Encode a bitmap as PNG bytes. Caller disposes.
function Get-PngBytes {
    param([System.Drawing.Bitmap]$Bitmap)

    $ms = New-Object System.IO.MemoryStream
    try {
        # PNG encoder preserves the alpha channel, which is what keeps the
        # rounded corners of the mark crisp on light and dark shells.
        $Bitmap.Save($ms, [System.Drawing.Imaging.ImageFormat]::Png)

        # The unary comma is load-bearing. Without it PowerShell unrolls the
        # byte[] into the pipeline, the caller reassembles it as Object[], and
        # `BinaryWriter.Write(Object[])` silently binds to the wrong overload
        # and writes nothing. `,$array` emits the array as ONE object and
        # keeps the static type byte[] all the way to the container writer.
        return ,$ms.ToArray()
    }
    finally {
        $ms.Dispose()
    }
}

function Write-Bytes {
    param([string]$Path, [byte[]]$Bytes)
    [System.IO.File]::WriteAllBytes($Path, $Bytes)
    Write-Host ("  {0,-24} {1,7} bytes" -f (Split-Path $Path -Leaf), $Bytes.Length)
}

# A single-byte dimension field cannot hold 256, so the format reserves 0 as
# the sentinel meaning "256". Note it is 0 and NOT 0xFF: 0xFF means 255.
#
# The return type is [byte] on purpose. Returning a bare `0xFF` from an
# untyped function yields an Int32, and `BinaryWriter.Write(Int32)` emits
# FOUR bytes instead of one, which shifts every following field and silently
# corrupts the container. Forcing the type keeps the 1-byte write.
function Get-DimByte([int]$n) {
    if ($n -eq 256) { return [byte]0 }
    if ($n -lt 1 -or $n -gt 256) { throw "invalid icon dimension: $n" }
    return [byte]$n
}

# ---------------------------------------------------------------------------
# ICO container
# ---------------------------------------------------------------------------
# Layout:
#   ICONDIR          6 bytes  reserved(2)=0 type(2)=1 count(2)
#   ICONDIRENTRY    16 bytes  x  count
#   image data                PNG payloads
#
# The entry header needs the pixel size of each image, so the sizes travel
# alongside the payloads rather than being inferred.
# ---------------------------------------------------------------------------
function Write-IcoSized {
    param([string]$Path, [int[]]$Sizes, [System.Collections.Generic.List[byte[]]]$Images)

    if ($Sizes.Count -ne $Images.Count) {
        throw "Write-IcoSized: $($Sizes.Count) sizes vs $($Images.Count) images"
    }

    $count = $Sizes.Count
    $ms = New-Object System.IO.MemoryStream
    $w = New-Object System.IO.BinaryWriter($ms)
    try {
        $w.Write([UInt16]0)
        $w.Write([UInt16]1)
        $w.Write([UInt16]$count)

        $offset = 6 + (16 * $count)
        for ($i = 0; $i -lt $count; $i++) {
            $img = $Images[$i]
            $d = Get-DimByte $Sizes[$i]
            $w.Write([byte]$d)          # width
            $w.Write([byte]$d)          # height
            $w.Write([byte]0)            # palette size
            $w.Write([byte]0)            # reserved
            $w.Write([UInt16]1)          # planes
            $w.Write([UInt16]32)         # bpp
            $w.Write([UInt32]$img.Length)
            $w.Write([UInt32]$offset)
            $offset += $img.Length
        }
        foreach ($img in $Images) { $w.Write($img) }
    }
    finally { $w.Dispose() }

    Write-Bytes $Path $ms.ToArray()
    $ms.Dispose()
}

# ---------------------------------------------------------------------------
# ICNS container
# ---------------------------------------------------------------------------
# Layout:
#   'icns' + totalLength(4, big-endian, includes this 8-byte header)
#   then one or more chunks: type(4 ascii) length(4 BE, includes its own
#   8-byte header) payload
#
# The ic07..ic14 chunk types are defined to carry PNG data, so the same
# rendered PNG is reused rather than being re-encoded into raw ARGB.
# ---------------------------------------------------------------------------
function Write-Icns {
    param([string]$Path, [System.Collections.Generic.List[object]]$Chunks)

    # $Chunks entries are @{ Type = 'ic07'; Data = byte[] }
    $body = New-Object System.IO.MemoryStream
    $w = New-Object System.IO.BinaryWriter($body)
    try {
        foreach ($c in $Chunks) {
            $typeBytes = [System.Text.Encoding]::ASCII.GetBytes($c.Type)
            if ($typeBytes.Length -ne 4) { throw "bad icns type '$($c.Type)'" }
            $w.Write($typeBytes)
            $len = 8 + $c.Data.Length
            # Big-endian length.
            $w.Write([byte](($len -shr 24) -band 0xFF))
            $w.Write([byte](($len -shr 16) -band 0xFF))
            $w.Write([byte](($len -shr 8) -band 0xFF))
            $w.Write([byte]($len -band 0xFF))
            $w.Write($c.Data)
        }
    }
    finally { $w.Dispose() }

    $payload = $body.ToArray()
    $body.Dispose()

    $total = 8 + $payload.Length
    $out = New-Object System.IO.MemoryStream
    $ow = New-Object System.IO.BinaryWriter($out)
    try {
        $ow.Write([System.Text.Encoding]::ASCII.GetBytes('icns'))
        $ow.Write([byte](($total -shr 24) -band 0xFF))
        $ow.Write([byte](($total -shr 16) -band 0xFF))
        $ow.Write([byte](($total -shr 8) -band 0xFF))
        $ow.Write([byte]($total -band 0xFF))
        $ow.Write($payload)
    }
    finally { $ow.Dispose() }

    Write-Bytes $Path $out.ToArray()
    $out.Dispose()
}

# ---------------------------------------------------------------------------
# Main
# ---------------------------------------------------------------------------

if (-not (Test-Path $Source)) { throw "source artwork not found: $Source" }
if (-not (Test-Path $OutDir))  { New-Item -ItemType Directory -Force -Path $OutDir | Out-Null }

$Source = (Resolve-Path $Source).Path
$OutDir  = (Resolve-Path $OutDir).Path

Write-Host "source : $Source"
Write-Host "output : $OutDir"

$img = [System.Drawing.Image]::FromFile($Source)
$cache = @{}
try {
    function Get-Rendered([int]$size) {
        if (-not $script:cache.ContainsKey($size)) {
            $script:cache[$size] = New-SquareBitmap -Image $img -Size $size
        }
        return $script:cache[$size]
    }

    Write-Host ""
    Write-Host "raster PNGs:"

    # name -> pixel size
    $pngs = [ordered]@{
        '32x32.png'       = 32
        '128x128.png'     = 128
        '128x128@2x.png'  = 256
        'icon.png'        = 512
        'Square30x30Logo.png'      = 30
        'Square44x44Logo.png'      = 44
        'Square71x71Logo.png'      = 71
        'Square89x89Logo.png'      = 89
        'Square107x107Logo.png'    = 107
        'Square142x142Logo.png'    = 142
        'Square150x150Logo.png'    = 150
        'Square284x284Logo.png'    = 284
        'Square310x310Logo.png'    = 310
        'StoreLogo.png'            = 50
    }
    foreach ($name in $pngs.Keys) {
        $bmp = Get-Rendered $pngs[$name]
        Write-Bytes (Join-Path $OutDir $name) (Get-PngBytes $bmp)
    }

    Write-Host ""
    Write-Host "icon.ico:"

    # ICO resolution ladder. 256 is encoded as the 0x00 sentinel.
    $icoSizes = @(16, 32, 48, 64, 128, 256)
    $icoImages = New-Object 'System.Collections.Generic.List[byte[]]'
    foreach ($s in $icoSizes) {
        $icoImages.Add((Get-PngBytes (Get-Rendered $s)))
    }
    Write-IcoSized (Join-Path $OutDir 'icon.ico') $icoSizes $icoImages

    Write-Host ""
    Write-Host "icon.icns:"

    # ic07..ic14 are the PNG-backed Apple chunk types.
    $icnsMap = [ordered]@{
        'ic11' = 32     # 16x16  @2x
        'ic12' = 64     # 32x32  @2x
        'ic07' = 128    # 128x128
        'ic13' = 256    # 128x128 @2x
        'ic08' = 256    # 256x256
        'ic09' = 512    # 512x512
        'ic14' = 512    # 256x256 @2x
        'ic10' = 1024   # 1024x1024
    }
    $chunks = New-Object 'System.Collections.Generic.List[object]'
    foreach ($type in $icnsMap.Keys) {
        $chunks.Add(@{ Type = $type; Data = (Get-PngBytes (Get-Rendered $icnsMap[$type])) })
    }
    Write-Icns (Join-Path $OutDir 'icon.icns') $chunks
}
finally {
    foreach ($k in $cache.Keys) { $cache[$k].Dispose() }
    $img.Dispose()
}

Write-Host ""
Write-Host "icon set written to $OutDir"
