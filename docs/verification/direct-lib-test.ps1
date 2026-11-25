# Run the milo-core lib test binary WITHOUT cargo (17.10.2026).
#
# Why this exists: on this box `cargo test` is frequently unusable, not
# because of the code but because of the machine - 8 to 33 foreign
# cargo/rustc processes held `Blocking waiting for file lock on build
# directory` for the whole session, several runs were killed mid-flight,
# and one spent 23 minutes compiling before it was cut off. The test
# binary that cargo already produced needs no lock at all, so every
# verification question can be answered by running it directly. This
# is how the full suite result in `lib-direct-stale2.log`
# (6086 passed / 2 failed / 15 ignored) was obtained.
#
# It is NOT a substitute for `cargo test`: it runs whatever was last
# linked, so it cannot see a source edit until cargo rebuilds. Check
# the binary timestamp against your newest `crates/core/src/*.rs`
# before trusting a result.
#
#   pwsh -File docs\verification\direct-lib-test.ps1
#   pwsh -File docs\verification\direct-lib-test.ps1 -Filter junction
#   pwsh -File docs\verification\direct-lib-test.ps1 -Threads 1 -Log my.log

param(
    [string]$Filter = '',
    [int]$Threads = 2,
    [string]$Log = '',
    [ValidateSet('core', 'cli', 'desktop')]
    [string]$Crate = 'core'
)

$ErrorActionPreference = 'Stop'
$repo = Split-Path -Parent (Split-Path -Parent $PSScriptRoot)

# Three crates produce test binaries, and the same "no lock, no cargo"
# trick applies to all of them - so they share one script rather than
# growing a near-identical one per crate. The desktop binary is what
# proved the staleness rule matters: its suite reported a failure the
# current source has already fixed, because the binary predated the
# edit.
$crateSpec = @{
    core    = @{ dir = 'crates\core';              bin = 'milo_core-*';    pkg = 'milo-core';    name = 'milo_core' }
    cli     = @{ dir = 'crates\cli';               bin = 'milo_cli-*';     pkg = 'milo-cli';     name = 'milo_cli' }
    desktop = @{ dir = 'apps\desktop\src-tauri';   bin = 'milo_desktop-*'; pkg = 'milo-desktop'; name = 'milo_desktop' }
}[$Crate]

# PowerShell variable names are case-insensitive, so a local named
# `$crate` IS the `-Crate` parameter, and assigning a path to it trips
# its ValidateSet ("the value ... is not a valid value for the Crate
# variable"). Hence `$crateDir`.
$crateDir = Join-Path $repo $crateSpec['dir']

$bin = Get-ChildItem (Join-Path $repo 'target\debug\deps') -Filter $crateSpec['bin'] -ErrorAction SilentlyContinue |
    Where-Object { $_.Extension -eq '.exe' } |
    Sort-Object LastWriteTime -Descending |
    Select-Object -First 1
if (-not $bin) {
    # Write-Error under $ErrorActionPreference='Stop' throws before the
    # `exit` runs, which would report 1 instead of the 2 this script
    # documents. Say it on stdout and leave cleanly.
    Write-Host ("no linked {0} test binary found - run cargo test -p {1} --no-run first" -f $Crate, $crateSpec['pkg'])
    exit 2
}

# The staleness check this script exists to make easy.
$newest = Get-ChildItem (Join-Path $crateDir 'src') -Filter *.rs -Recurse -ErrorAction SilentlyContinue |
    Sort-Object LastWriteTime -Descending |
    Select-Object -First 1
Write-Host ("binary : {0}  ({1})" -f $bin.Name, $bin.LastWriteTime)
Write-Host ("newest : {0}  ({1})" -f $newest.Name, $newest.LastWriteTime)
if ($newest.LastWriteTime -gt $bin.LastWriteTime) {
    Write-Warning 'SOURCE IS NEWER THAN THE BINARY - this run cannot see that edit'
}

# cargo sets these for `cargo test`; some tests read them at runtime.
$env:CARGO_MANIFEST_DIR = $crateDir
$env:CARGO_PKG_NAME = $crateSpec['pkg']
$env:CARGO_CRATE_NAME = $crateSpec['name']
$env:CARGO_PKG_VERSION = '0.1.0'
$env:CARGO_PKG_VERSION_MAJOR = '0'
$env:CARGO_PKG_VERSION_MINOR = '1'
$env:CARGO_PKG_VERSION_PATCH = '0'
$env:CARGO_PKG_VERSION_PRE = ''
$env:CARGO_PKG_AUTHORS = ''
$env:CARGO_PKG_DESCRIPTION = ''
$env:CARGO_PKG_HOMEPAGE = ''
$env:CARGO_PKG_REPOSITORY = ''
$env:CARGO_PKG_LICENSE = ''

if (-not $Log) {
    $Log = Join-Path $PSScriptRoot ("direct-" + (Get-Date -Format 'yyyyMMdd-HHmmss') + '.log')
}
elseif (-not [System.IO.Path]::IsPathRooted($Log)) {
    # A bare filename must land in this script's directory, not in the
    # process CWD. Launched from a scheduled task that CWD is
    # C:\Windows\System32, where the evidence file silently vanishes
    # from the bundle - the log is the proof, so it has to be findable.
    $Log = Join-Path $PSScriptRoot $Log
}

$argList = @('--test-threads=' + $Threads)
if ($Filter) { $argList = @($Filter) + $argList }

Push-Location $crateDir
try {
    # `$Log` is absolute by now, so the CWD set above cannot relocate the
    # evidence file. `Tee-Object` streams, which is what makes a 13-minute
    # suite survive a restart: the output is on disk while it runs.
    & $bin.FullName @argList *>&1 | Tee-Object -FilePath $Log
    $code = $LASTEXITCODE
}
finally {
    Pop-Location
}
Add-Content -Path $Log -Value "DIRECT_EXIT:$code"
Write-Host ("exit={0}  log={1}" -f $code, $Log)
exit $code