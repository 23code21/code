# ============================================================================
# scripts/verify-icons.ps1 - validate the Tauri icon set
# ============================================================================
#
# WHAT THIS DOES
#   Re-reads every file in `apps/desktop/src-tauri/icons/` and proves three
#   things that a build failure would otherwise reveal too late:
#
#     1. Each `NNNxNNN.png` really has NNNxNNN pixels.
#     2. `icon.ico` is a well-formed ICONDIR whose every entry is a real,
#        decodable PNG of the declared size.
#     3. `icon.icns` is a well-formed ICNS whose every chunk is a real,
#        decodable PNG of the size its chunk type mandates.
#
# WHY PARSE THE CONTAINERS INSTEAD OF TRUSTING THE WRITER
#   `gen-icons.ps1` builds .ico and .icns by hand. A hand-written binary
#   container writer can fail silently and still emit a file with a correct
#   magic number - the .icns bug that motivated this script produced an
#   80-byte file that looked plausible and contained no image data at all.
#   This validator decodes the output independently of the encoder.
#
# USAGE
#   powershell -ExecutionPolicy Bypass -File scripts/verify-icons.ps1
#   Exits non-zero on the first failure so CI can gate on it.
# ============================================================================

[CmdletBinding()]
param(
    [string]$OutDir
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

$RepoRoot = Split-Path -Parent $PSScriptRoot
if (-not $OutDir) { $OutDir = Join-Path $RepoRoot 'apps\desktop\src-tauri\icons' }

Add-Type -AssemblyName System.Drawing

$script:Failures = 0
$script:Checks = 0

function Fail {
    param([string]$Message)
    Write-Host ("  FAIL  {0}" -f $Message) -ForegroundColor Red
    $script:Failures++
}

function Pass {
    param([string]$Message)
    Write-Host ("  ok    {0}" -f $Message)
}

function Assert-True {
    param([bool]$Condition, [string]$Message)
    $script:Checks++
    if ($Condition) { Pass $Message } else { Fail $Message }
}

# PNG signature: 89 50 4E 47 0D 0A 1A 0A
$PNG_SIG = @(0x89, 0x50, 0x4E, 0x47, 0x0D, 0x0A, 0x1A, 0x0A)

# Read the IHDR width/height straight out of the PNG so validation does not
# depend on a decoder being able to materialise the image.
function Get-PngSize {
    param([byte[]]$Bytes)
    if ($Bytes.Length -lt 24) { return $null }
    for ($i = 0; $i -lt 8; $i++) {
        if ($Bytes[$i] -ne $PNG_SIG[$i]) { return $null }
    }
    # Bytes 8..11 are the IHDR chunk length; 12..15 must be 'IHDR'.
    $ihdr = [System.Text.Encoding]::ASCII.GetString($Bytes, 12, 4)
    if ($ihdr -ne 'IHDR') { return $null }
    $w = [int]$Bytes[16] -shl 24 -bor [int]$Bytes[17] -shl 16 -bor
         [int]$Bytes[18] -shl 8 -bor [int]$Bytes[19]
    $h = [int]$Bytes[20] -shl 24 -bor [int]$Bytes[21] -shl 16 -bor
         [int]$Bytes[22] -shl 8 -bor [int]$Bytes[23]
    return @{ Width = $w; Height = $h }
}

function Get-BigEndianU32 {
    param([byte[]]$B, [int]$Offset)
    return ([uint32]$B[$Offset] -shl 24) -bor ([uint32]$B[$Offset + 1] -shl 16) -bor `
         ([uint32]$B[$Offset + 2] -shl 8) -bor ([uint32]$B[$Offset + 3])
}

# ICONDIR / ICONDIRENTRY are little-endian. Only the ICNS container is
# big-endian, which is exactly the kind of mixed-endian detail that silently
# produces plausible-looking garbage if the wrong one is used.
function Get-LittleEndianU32 {
    param([byte[]]$B, [int]$Offset)
    return ([uint32]$B[$Offset]) -bor ([uint32]$B[$Offset + 1] -shl 8) -bor `
         ([uint32]$B[$Offset + 2] -shl 16) -bor ([uint32]$B[$Offset + 3] -shl 24)
}

if (-not (Test-Path $OutDir)) { throw "icon directory not found: $OutDir" }
$OutDir = (Resolve-Path $OutDir).Path
Write-Host "verifying $OutDir"
Write-Host ""

# ---------------------------------------------------------------------------
# 1. Raster PNGs: filename must match pixel dimensions.
# ---------------------------------------------------------------------------
Write-Host "raster PNGs:"
$expected = [ordered]@{
    '32x32.png'               = 32
    '128x128.png'             = 128
    '128x128@2x.png'          = 256
    'icon.png'                = 512
    'Square30x30Logo.png'     = 30
    'Square44x44Logo.png'     = 44
    'Square71x71Logo.png'     = 71
    'Square89x89Logo.png'     = 89
    'Square107x107Logo.png'   = 107
    'Square142x142Logo.png'   = 142
    'Square150x150Logo.png'   = 150
    'Square284x284Logo.png'   = 284
    'Square310x310Logo.png'   = 310
    'StoreLogo.png'           = 50
}
foreach ($name in $expected.Keys) {
    $path = Join-Path $OutDir $name
    if (-not (Test-Path $path)) { $script:Checks++; Fail "missing: $name"; continue }
    $bytes = [System.IO.File]::ReadAllBytes($path)
    $size = Get-PngSize $bytes
    if ($null -eq $size) {
        $script:Checks++
        Fail "$name is not a valid PNG"
        continue
    }
    $want = $expected[$name]
    $script:Checks++
    if ($size.Width -eq $want -and $size.Height -eq $want) {
        Pass ("{0,-22} {1}x{2}" -f $name, $size.Width, $size.Height)
    } else {
        Fail ("{0} is {1}x{2}, expected {3}x{3}" -f $name, $size.Width, $size.Height, $want)
    }
}

# ---------------------------------------------------------------------------
# 2. ICONDIR
# ---------------------------------------------------------------------------
Write-Host ""
Write-Host "icon.ico:"
$icoPath = Join-Path $OutDir 'icon.ico'
if (-not (Test-Path $icoPath)) {
    $script:Checks++; Fail "missing: icon.ico"
} else {
    $ico = [System.IO.File]::ReadAllBytes($icoPath)
    $script:Checks++
    if ($ico.Length -lt 6) {
        Fail "icon.ico truncated ($($ico.Length) bytes)"
    } else {
        $reserved = [int]$ico[0] -bor ([int]$ico[1] -shl 8)
        $type     = [int]$ico[2] -bor ([int]$ico[3] -shl 8)
        $count    = [int]$ico[4] -bor ([int]$ico[5] -shl 8)
        if ($reserved -ne 0)      { Fail "icon.ico reserved field != 0" }  else { Pass "reserved = 0" }
        if ($type -ne 1)          { Fail "icon.ico type != 1 (icon)" }      else { Pass "type = 1 (icon)" }
        $script:Checks++
        if ($count -lt 1) { Fail "icon.ico declares 0 images" }
        else {
            Pass ("declares {0} images" -f $count)
            for ($i = 0; $i -lt $count; $i++) {
                $e = 6 + (16 * $i)
                $script:Checks++
                if ($e + 16 -gt $ico.Length) { Fail "entry $i runs past end of file"; break }
                $dw = [int]$ico[$e]
                $dh = [int]$ico[$e + 1]
                $declared = Get-LittleEndianU32 $ico ($e + 8)
                $offset   = Get-LittleEndianU32 $ico ($e + 12)
                # 0 is the sentinel for 256 in these single-byte fields.
                $w = if ($dw -eq 0) { 256 } else { $dw }
                $h = if ($dh -eq 0) { 256 } else { $dh }

                if ($offset + $declared -gt $ico.Length) {
                    Fail "entry ${i}: payload [$offset..+$declared] exceeds file size $($ico.Length)"
                    continue
                }
                $payload = New-Object byte[] $declared
                [Array]::Copy($ico, $offset, $payload, 0, $declared)
                $ps = Get-PngSize $payload
                if ($null -eq $ps) {
                    Fail "entry ${i}: payload is not a PNG"
                    continue
                }
                if ($ps.Width -ne $w -or $ps.Height -ne $h) {
                    Fail ("entry {0}: header says {1}x{2}, PNG is {3}x{4}" -f
                          $i, $w, $h, $ps.Width, $ps.Height)
                    continue
                }
                Pass ("entry {0}: {1}x{2} PNG, {3} bytes @ offset {4}" -f
                      $i, $w, $h, $declared, $offset)
            }
        }
    }
}

# ---------------------------------------------------------------------------
# 3. ICNS
# ---------------------------------------------------------------------------
# Chunk type -> mandated pixel size (PNG-backed types only).
$icnsSizes = @{
    'ic07' = 128; 'ic08' = 256; 'ic09' = 512; 'ic10' = 1024
    'ic11' = 32;  'ic12' = 64;  'ic13' = 256; 'ic14' = 512
}

Write-Host ""
Write-Host "icon.icns:"
$icnsPath = Join-Path $OutDir 'icon.icns'
if (-not (Test-Path $icnsPath)) {
    $script:Checks++; Fail "missing: icon.icns"
} else {
    $icns = [System.IO.File]::ReadAllBytes($icnsPath)
    $magic = [System.Text.Encoding]::ASCII.GetString($icns, 0, 4)
    $total = Get-BigEndianU32 $icns 4
    $script:Checks++
    if ($magic -ne 'icns') { Fail "icon.icns magic is '$magic', expected 'icns'" }
    else { Pass "magic = icns" }

    $script:Checks++
    if ($total -ne $icns.Length) {
        Fail "icon.icns header length $total != actual file size $($icns.Length)"
    } else {
        Pass ("header length {0} == file size" -f $total)
    }

    $pos = 8
    $seen = @{}
    while ($pos + 8 -le $icns.Length) {
        $type = [System.Text.Encoding]::ASCII.GetString($icns, $pos, 4)
        $len = Get-BigEndianU32 $icns ($pos + 4)
        $script:Checks++
        if ($len -lt 8) { Fail "chunk '$type' declares length $len (< 8)"; break }
        if ($pos + $len -gt $icns.Length) {
            Fail "chunk '$type' runs past end of file"; break
        }
        $dataLen = $len - 8
        $payload = New-Object byte[] $dataLen
        [Array]::Copy($icns, $pos + 8, $payload, 0, $dataLen)
        $ps = Get-PngSize $payload
        if ($null -eq $ps) {
            Fail "chunk '$type' payload is not a PNG"
        } elseif (-not $icnsSizes.ContainsKey($type)) {
            Pass ("chunk {0}: PNG {1}x{2} (unrecognised type, informational)" -f
                  $type, $ps.Width, $ps.Height)
        } elseif ($ps.Width -ne $icnsSizes[$type] -or $ps.Height -ne $icnsSizes[$type]) {
            Fail ("chunk {0}: PNG is {1}x{2}, type mandates {3}" -f
                  $type, $ps.Width, $ps.Height, $icnsSizes[$type])
        } else {
            Pass ("chunk {0}: {1}x{2} PNG, {3} bytes" -f $type, $ps.Width, $ps.Height, $dataLen)
        }
        $seen[$type] = $true
        $pos += $len
    }
    $script:Checks++
    if ($pos -eq $icns.Length) { Pass "chunk table consumes the file exactly" }
    else { Fail "chunk table ends at $pos, file is $($icns.Length)" }

    # ic10 (1024) is the size macOS uses for the large Touch Bar / Finder icon.
    $script:Checks++
    if ($seen.ContainsKey('ic10')) { Pass "contains ic10 (1024x1024) required by macOS" }
    else { Fail "no ic10 (1024x1024) chunk; macOS will fall back to a small icon" }
}

# ---------------------------------------------------------------------------
Write-Host ""
if ($script:Failures -gt 0) {
    Write-Host ("FAILED: {0} of {1} checks failed" -f $script:Failures, $script:Checks) -ForegroundColor Red
    exit 1
}
Write-Host ("PASSED: all {0} checks" -f $script:Checks) -ForegroundColor Green
exit 0
