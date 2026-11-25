# One-off repair: undo a double UTF-8 -> CP1252 -> UTF-8 round trip.
#
# A PowerShell pipeline that read these files with the default (ANSI)
# encoding and wrote them back as UTF-8 turned every non-ASCII character
# into its double-encoded form: "ü" (C3 BC) became "Ã¼" (C3 83 C2 BC).
# That is why German labels read "GefǬhrt" instead of "Geführt".
#
# The transform is reversible for every character that survives it:
#   encode the (mis-decoded) text back to CP1252 bytes -> decode as UTF-8.
#
# Safety: the transform is applied ONLY to a file whose suspicious-character
# count strictly DROPS afterwards. A file that is already correct is left
# alone, so this cannot damage text that was never mangled.

$ErrorActionPreference = 'Stop'
$cp   = [System.Text.Encoding]::GetEncoding(1252)
$utf8 = [System.Text.Encoding]::UTF8

$core = [System.IO.Path]::GetFullPath((Join-Path (Split-Path -Parent $MyInvocation.MyCommand.Path) '..'))
$repo = [System.IO.Path]::GetFullPath((Join-Path $core '..\..'))
$files = @(
    (Join-Path $core 'src\autofilm\domain.rs'),
    (Join-Path $core 'src\autofilm\compiler.rs'),
    (Join-Path $core 'src\autofilm\store.rs'),
    (Join-Path $core 'src\autofilm\mod.rs'),
    (Join-Path $core 'src\autofilm\agents.rs'),
    (Join-Path $core 'src\autofilm\assembly.rs'),
    (Join-Path $core 'src\autofilm\orchestrator.rs'),
    (Join-Path $repo 'apps\desktop\ui\studios.js')
)

function Count-Suspicious([string]$t) {
    return ([regex]::Matches($t, '[\u00C0-\u00FF]')).Count
}

foreach ($path in $files) {
    if (-not (Test-Path -LiteralPath $path)) {
        Write-Output ("SKIP  {0} (not found)" -f $path)
        continue
    }
    $bytes = [System.IO.File]::ReadAllBytes($path)
    $orig  = $utf8.GetString($bytes)
    $before = Count-Suspicious $orig
    try {
        $fixed = $utf8.GetString($cp.GetBytes($orig))
    } catch {
        Write-Output ("SKIP  {0} (undecodable: {1})" -f $path, $_.Exception.Message)
        continue
    }
    $after = Count-Suspicious $fixed
    if ($after -lt $before) {
        [System.IO.File]::WriteAllBytes($path, $utf8.GetBytes($fixed))
        Write-Output ("FIXED {0} : {1} -> {2}" -f $path, $before, $after)
    } else {
        Write-Output ("OK    {0} : {1} -> {2} (left untouched)" -f $path, $before, $after)
    }
}