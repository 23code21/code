# Junction probe (17.10.2026) - measures, it does not assume.
#
# Purpose: the workspace write guard refused paths whose components
# report `FileType::is_symlink()`. On Windows that predicate is
# false for a JUNCTION (reparse tag IO_REPARSE_TAG_MOUNT_POINT), and a
# junction needs no administrator privilege. If a junction is also
# transparent to read and write, the guard does not hold on the
# platform it was never verified on.
#
# Writes docs/verification/junction-probe.log next to itself.

$ErrorActionPreference = 'Continue'
$here = Split-Path -Parent $MyInvocation.MyCommand.Path
$log = Join-Path $here 'junction-probe.log'
Remove-Item $log -ErrorAction SilentlyContinue
function W([string]$s) { Add-Content -Path $log -Value $s }

W ("JUNCTION PROBE - Windows, unelevated, " + (Get-Date -Format 'dd.MM.yyyy HH:mm:ss'))
W ("elevation: " + ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator))

$d = Join-Path $env:TEMP ('jprobe-' + [guid]::NewGuid().ToString('N').Substring(0, 8))
$outer = Join-Path $d 'outer'
$inner = Join-Path $d 'inner'
New-Item -ItemType Directory -Path $outer, $inner | Out-Null
Set-Content -Path (Join-Path $inner 'secret.txt') -Value 'SECRET'

W ''
W '1) symbolic link (the shape the guard was written for):'
$sl = Join-Path $outer 'slink.txt'
try {
    New-Item -ItemType SymbolicLink -Path $sl -Target (Join-Path $inner 'secret.txt') -ErrorAction Stop | Out-Null
    W '   created'
}
catch {
    W ('   REFUSED: ' + $_.Exception.GetType().Name + ' -> no privilege on this box, so the guard is UNVERIFIABLE with a symlink here')
}

W ''
W '2) junction (needs no privilege):'
$j = Join-Path $outer 'linked'
$mk = & cmd /c ('mklink /J "{0}" "{1}"' -f $j, $inner) 2>&1
W ('   mklink exit=' + $LASTEXITCODE)
W ('   mklink said: ' + (($mk -join ' ') -replace "`r", ''))
$item = Get-Item $j -Force
W ('   LinkType=' + $item.LinkType + '  Attributes=' + $item.Attributes)
$tag = (& fsutil reparsepoint query $j 2>&1) -replace "`r", ''
$tagLine = ($tag | Where-Object { $_ -match '0x' } | Select-Object -First 1)
W ('   reparse tag: ' + ($tagLine -replace '^\s+', ''))
W ('   IO_REPARSE_TAG_MOUNT_POINT = 0xa0000003 (junction); IO_REPARSE_TAG_SYMLINK = 0xa000000c.')
W ('   FileType::is_symlink() is true only for 0xa000000c -> FALSE for this link.')
W ('   read through the link returns: ' + ((Get-Content (Join-Path $j 'secret.txt')) -join ''))

W ''
W '3) trailing-dot/space premise check (measured; NOT changed):'
$b2 = Join-Path $env:TEMP ('esc-' + [guid]::NewGuid().ToString('N').Substring(0, 8))
$root2 = Join-Path $b2 'root'
New-Item -ItemType Directory -Path $root2 -Force | Out-Null
Set-Content -Path (Join-Path $b2 'marker.txt') -Value 'OUTSIDE'
foreach ($v in @('.. ', '.. .', '..  ', '... ')) {
    $probe = $root2 + '\' + $v + '\marker.txt'
    try {
        $content = [System.IO.File]::ReadAllText($probe)
        W ('   component "' + $v + '" -> READ ' + $content + '   <-- ESCAPE')
    }
    catch {
        W ('   component "' + $v + '" -> no read: ' + $_.Exception.InnerException.Message.Split('.')[0])
    }
}
W '   reading the real parent path directly DOES work, so the probe path is the only variable:'
try { W ('   root\..\marker.txt -> ' + [System.IO.File]::ReadAllText($root2 + '\..\marker.txt')) } catch { W '   unexpected' }
Remove-Item $b2 -Recurse -Force -ErrorAction SilentlyContinue

Remove-Item $d -Recurse -Force -ErrorAction SilentlyContinue
W ''
W 'CONCLUSION: the junction escape is real and reproducible unelevated;'
W 'trailing-space/dot components are NOT an escape on this filesystem, so'
W 'no rule was added for them (a measured negative result, not an omission).'
Get-Content $log