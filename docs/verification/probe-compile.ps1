# Compile-prove milo-core's TEST code without cargo. **NEGATIVE
# RESULT - this does not work here, and the reason is recorded below
# so nobody spends an hour rediscovering it.** (18.10.2026)
#
# The idea was sound and cheap: every dependency's rlib is already in
# target/debug/deps, so one `--test --emit=metadata` rustc invocation
# type-checks the crate INCLUDING #[cfg(test)] modules, emits no object
# code and needs no lock. It got all the way to the last two errors
# and could not resolve them:
#
#   * `base64` has THREE rlibs in deps/ right now (18.10. 05:46,
#     06:01:20, 06:01:39) - coexisting major versions. Picking "the
#     newest" per crate independently mixes versions across the graph,
#     and the one it picked has no `base64::engine`, so 34 unrelated
#     errors appeared that have nothing to do with base64.
#   * `rand_core` has NO rlib at all (only .d files): rand 0.9
#     re-exports it, so the source only ever sees it THROUGH `rand`.
#     A hand-built `--extern rand_core=NONE` breaks that path and the
#     `OsRng: CryptoRngCore` bound stops resolving.
#
# Both are the same defect: only cargo knows the resolved graph, and it
# keeps that in fingerprints, which were cleaned on this box. So the
# technique needs cargo's extern list, and needing cargo's extern list
# means needing cargo.
#
# The documented fallback also failed, and its failure mode is worth
# knowing: `cargo check` with a PRIVATE `CARGO_TARGET_DIR` does bypass
# the build-directory lock, but not the **package-cache** lock in
# ~/.cargo, which other sessions hold for their whole resolution phase
# (see check-core-private.cmd). On this box the package cache, not the
# build directory, is the real chokepoint.
#
# Kept, not deleted: the env!/extern plumbing is right, and on a box
# with one set of dependency versions this would work as written. Run
# it expecting it to fail, and read `probe-compile.log` for why.
#
# 19.10.: both reasons measured, so the negative result is specific
# rather than vague.
#   1. `base64` has SIX fingerprint directories and THREE coexisting
#      rlibs. "Newest wins" picks `libbase64-b89b10de0038885a.rlib`
#      (18.10. 06:01:39), which has NO `base64::engine`. A two-line probe
#      compiled against each candidate in turn:
#        libbase64-f869cd255ef876aa.rlib (06:01:20) -> exit 0, has engine
#        libbase64-b89b10de0038885a.rlib (06:01:39) -> exit 1, no engine
#        libbase64-59ba6475c3e234c2.rlib (05:46:03) -> exit 0, has engine
#      So the newest candidate is the wrong one, and mtime is not a
#      version ordering.
#   2. `rand_core` has NO rlib at all (only .d files). rand 0.9
#      re-exports it, so the source only ever sees it THROUGH `rand`;
#      an explicit `--extern rand_core=...` breaks that path.
#   3. Tried and rejected as a mapping: the fingerprint JSON's `deps`
#      carries a fingerprint hash, not the metadata hash that names the
#      rlib, and the `dep-lib-*` blobs start with a constant prefix
#      (0x000001ff00000001 for every crate measured), so neither is a
#      route from fingerprint to artifact.
# The conclusion is structural: resolving the extern list REQUIRES
# cargo's resolver, and needing cargo's resolver is what this probe
# exists to avoid.
#
# Scope, honestly: this checks ONE crate with DEFAULT features (core
# declares no `default`, so all 46 staged `mod-*` features stay off,
# which is what `cargo test -p milo-core` builds). It is not a
# substitute for the workspace check, and it does not run tests.
#
# NOTE: it is not a substitute for `cargo check` either - see the header
# for the two dependency-resolution failures that stop it on this tree.
#
# Usage: pwsh -File docs\verification\probe-compile.ps1 [crate-dir]

param(
    [string]$CrateDir = 'crates\core',
    [int]$MaxRounds = 8
)

$ErrorActionPreference = 'Continue'
# Deliberately NOT 'Stop'. This script drives rustc, and rustc writes its
# findings to stderr; under 'Stop' PowerShell turns the first stderr line
# into a terminating NativeCommandError, so a *failed* probe - which is
# the normal first round, because the --extern list starts incomplete -
# aborts the script instead of feeding its error text back in. The
# script decides its own exit code.
$repo = Split-Path -Parent (Split-Path -Parent $PSScriptRoot)
Push-Location $repo

$depsDir = Join-Path $repo 'target\debug\deps'
$tmp = Join-Path $env:TEMP 'opencode\milo-probe'
New-Item -ItemType Directory -Path $tmp -Force | Out-Null
$log = Join-Path $PSScriptRoot 'probe-compile.log'

# cargo hands these to rustc at compile time; the source calls env!().
$env:CARGO_MANIFEST_DIR = (Join-Path $repo $CrateDir)
$env:CARGO_PKG_NAME = Split-Path -Leaf $CrateDir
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
$env:CARGO_CRATE_NAME = ($env:CARGO_PKG_NAME -replace '-', '_')

# Seed: every dependency table in Cargo.toml.
$seed = @()
$section = ''
foreach ($line in Get-Content (Join-Path $CrateDir 'Cargo.toml')) {
    if ($line -match '^\[(.+)\]') { $section = $Matches[1]; continue }
    if ($section -in @('dependencies', 'dev-dependencies', 'build-dependencies')) {
        if ($line -match '^\s*([A-Za-z0-9_\-]+)\s*=') { $seed += $Matches[1] }
    }
}
$seed += @('serde', 'serde_json', 'anyhow', 'async_trait', 'thiserror', 'tracing')
$known = [System.Collections.Generic.HashSet[string]]::new()
foreach ($n in ($seed | Select-Object -Unique)) { [void]$known.Add($n) }

function Resolve-Extern([string]$name) {
    $u = $name -replace '-', '_'
    $hit = Get-ChildItem $depsDir -Filter "lib$u-*" -ErrorAction SilentlyContinue |
        Where-Object { $_.Extension -eq '.rlib' } |
        Sort-Object LastWriteTime -Descending | Select-Object -First 1
    if (-not $hit) {
        $hit = Get-ChildItem $depsDir -Filter "$u-*" -ErrorAction SilentlyContinue |
            Where-Object { $_.Extension -eq '.dll' } |
            Sort-Object LastWriteTime -Descending | Select-Object -First 1
    }
    if (-not $hit) {
        $hit = Get-ChildItem $depsDir -Filter "lib$u-*" -ErrorAction SilentlyContinue |
            Where-Object { $_.Extension -eq '.rmeta' } |
            Sort-Object LastWriteTime -Descending | Select-Object -First 1
    }
    return $hit
}

$libRs = Get-ChildItem (Join-Path $CrateDir 'src') -Filter lib.rs | Select-Object -First 1
$entry = $libRs.FullName

for ($round = 1; $round -le $MaxRounds; $round++) {
    $ext = @()
    $unresolved = @()
    foreach ($n in ($known | Sort-Object)) {
        $hit = Resolve-Extern $n
        if ($hit) { $ext += '--extern'; $ext += "$(($n -replace '-','_'))=$($hit.FullName)" }
        else { $unresolved += $n }
    }

    $argv = @(
        '--edition', '2021',
        '--crate-name', $env:CARGO_CRATE_NAME,
        '--test', $entry,
        '--emit=metadata',
        '--out-dir', $tmp,
        '-L', "dependency=$depsDir",
        '-C', 'extra-filename=-probe'
    ) + $ext

    & rustc @argv 2>&1 | Out-File -FilePath $log -Encoding utf8
    $code = $LASTEXITCODE
    Write-Host ("round {0}: rustc exit {1}; externs {2}; unresolved-in-deps {3}" -f $round, $code, ($ext.Count / 2), $unresolved.Count)

    if ($code -eq 0) {
        Write-Host 'PROBE_OK - the crate including its #[cfg(test)] modules type-checks'
        Pop-Location
        exit 0
    }

    # The compiler names the crates it wants; add them and go round again.
    $wanted = @()
    foreach ($m in [regex]::Matches((Get-Content $log -Raw), 'cannot find (?:module or )?crate(?:s)? `([A-Za-z0-9_]+)`')) {
        $wanted += $m.Groups[1].Value
    }
    $new = 0
    foreach ($w in ($wanted | Select-Object -Unique)) {
        if ($known.Add($w)) { $new++ }
    }
    if ($new -eq 0) {
        Write-Host "no new crates to resolve - these are real errors, see $log"
        Select-String -Path $log -Pattern '^error' | Select-Object -First 10 | ForEach-Object { Write-Host ("  " + $_.Line) }
        Pop-Location
        exit 1
    }
    Write-Host ("  compiler asked for {0} more crate(s); retrying" -f $new)
}

Write-Host "gave up after $MaxRounds rounds - see $log"
Pop-Location
exit 1