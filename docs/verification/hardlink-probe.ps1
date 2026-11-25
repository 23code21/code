# Hard-link probe (17.10.2026) - a MEASURED LIMIT, not a fix.
#
# `is_link_like` closes junctions and symlinks. It cannot close hard
# links, and this file exists to record that as a measured fact rather
# than let it look like an oversight:
#
#   * A hard link is not a reparse point, so
#     `FILE_ATTRIBUTE_REPARSE_POINT` is clear and `is_link_like`
#     returns false.
#   * It is also not a symlink, and the file it names is a genuine
#     directory entry on the same volume - no path predicate can tell
#     it from a file the workspace legitimately contains.
#   * Therefore the guard CANNOT be closed here, and claiming
#     otherwise would be a false claim in a security comment.
#
# What the probe records: whether an unelevated user can create one,
# and whether a read through it really returns outside content.
# Writes to the outside file through the link are the more serious
# half - they change content the workspace does not own.

$ErrorActionPreference = 'Continue'
$here = Split-Path -Parent $MyInvocation.MyCommand.Path
$log = Join-Path $here 'hardlink-probe.log'
Remove-Item $log -ErrorAction SilentlyContinue
function W([string]$s) { Add-Content -Path $log -Value $s }

W ('HARD LINK PROBE - Windows, ' + (Get-Date -Format 'dd.MM.yyyy HH:mm:ss'))
W ('elevation: ' + ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator))

$d = Join-Path $env:TEMP ('hlprobe-' + [guid]::NewGuid().ToString('N').Substring(0, 8))
$ws = Join-Path $d 'workspace'
$outside = Join-Path $d 'outside'
New-Item -ItemType Directory -Path $ws, $outside | Out-Null
$secret = Join-Path $outside 'secret.txt'
Set-Content -Path $secret -Value 'OUTSIDE-SECRET'
$link = Join-Path $ws 'looks-local.txt'

W ''
W '1) create a hard link inside the workspace pointing outside:'
$out = & cmd /c ('mklink /H "{0}" "{1}"' -f $link, $secret) 2>&1
W ('   exit=' + $LASTEXITCODE + '  said: ' + (($out -join ' ') -replace "`r", ''))

if (Test-Path -LiteralPath $link) {
    $i = Get-Item -LiteralPath $link -Force
    W ('   Attributes=' + $i.Attributes + '  (no ReparsePoint => is_link_like returns false)')
    W ('   read through the link: ' + ([System.IO.File]::ReadAllText($link)))
    Set-Content -LiteralPath $link -Value 'WRITTEN-THROUGH-LINK'
    W ('   outside file now contains: ' + (Get-Content $secret -Raw).Trim())
    W ('   link count on the outside file: ' + (& fsutil hardlink list $secret | Measure-Object -Line).Lines)
    W ''
    W 'RESULT: an unelevated process can both READ and WRITE outside content'
    W 'through a path that every lexical and link predicate in this crate'
    W 'accepts. This is a property of NTFS, not of this code.'
    W ''
    W 'WHY IT CANNOT BE CLOSED HERE: a hard link is a normal directory entry'
    W 'on the same volume. Distinguishing it would require a volume-level'
    W 'record (USN/MFT enumeration) that no path API exposes, and refusing'
    W 'all files with nlink > 1 would refuse ordinary build output.'
    W 'Recorded as an accepted limit with its reasoning, not fixed.'
}
else {
    W '   could not create a hard link on this box (different volume?) - nothing measured.'
}

Remove-Item $d -Recurse -Force -ErrorAction SilentlyContinue
Get-Content $log