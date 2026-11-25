# Replay rustc for milo-core WITHOUT cargo.
#
# Why: on this box `cargo` cannot obtain the package-cache or build-directory
# lock (many parallel sessions plus editor LSPs queue indefinitely). But
# `target\debug\deps` already holds a complete, correctly-versioned set of
# dependency artifacts, because other sessions have built this crate here.
# rustc itself takes no locks.
#
# Modes:
#   (default)  type-check the crate            -> --emit=metadata
#   -Test      type-check the #[cfg(test)] tree -> --test --emit=metadata
#   -LinkTest  build AND run the test binary    -> --test --emit=link
#
# Run:
#   powershell -NoProfile -File scripts\replay-typecheck.ps1
#   powershell -NoProfile -File scripts\replay-typecheck.ps1 -Test
#   powershell -NoProfile -File scripts\replay-typecheck.ps1 -LinkTest
#
# See scripts/README-replay-typecheck.md for what this does and does not prove.

param(
    [string]$TargetDir = "$PSScriptRoot\..\target",
    [string]$OutDir    = "$env:TEMP\milo-typecheck",
    [switch]$Test,
    [switch]$LinkTest
)

$ErrorActionPreference = 'Stop'
$deps  = Join-Path $TargetDir 'debug\deps'
$build = Join-Path $TargetDir 'debug\build'
if (-not (Test-Path $deps)) { throw "no deps dir at $deps" }
New-Item -ItemType Directory -Force -Path $OutDir | Out-Null

# ---------------------------------------------------------------------------
# cargo injects these; rustc alone does not. Without them every
# `env!("CARGO_PKG_VERSION")` becomes a hard error that has nothing to do with
# the code under review, and a reader has to learn to ignore them.
# ---------------------------------------------------------------------------
$version = '0.0.0'
$rootVer = Select-String -Path "$PSScriptRoot\..\Cargo.toml" `
    -Pattern '^\s*version\s*=\s*"([^"]+)"' | Select-Object -First 1
if ($rootVer -and $rootVer.Matches.Count) { $version = $rootVer.Matches[0].Groups[1].Value }
$env:CARGO_PKG_VERSION = $version
$env:CARGO_PKG_NAME = 'milo-core'
$env:CARGO_PKG_VERSION_MAJOR = ($version -split '\.')[0]
$env:CARGO_PKG_VERSION_MINOR = ($version -split '\.')[1]
$env:CARGO_PKG_VERSION_PATCH = ($version -split '\.')[2]

# ---------------------------------------------------------------------------
# Version resolution.
#
# Picking "the newest artifact per crate name" picks the WRONG variant of any
# crate built under two feature sets, and the symptom is a wall of
# "there are multiple different versions of crate X in the dependency graph".
#
# The fix is available rather than guessed: every artifact has a dep-info
# `.d` SIBLING whose first field is its source path, and a registry source
# path carries the version (`...\rand_core-0.6.4\src\lib.rs`). So each
# artifact declares its own version, and Cargo.lock declares which versions
# exist. Matching the two removes the entire class of false errors.
# ---------------------------------------------------------------------------
$lockVersions = @{}
$inPkg = $false
foreach ($line in Get-Content "$PSScriptRoot\..\Cargo.lock") {
    if ($line -eq '[[package]]') { $inPkg = $false; continue }
    if ($line -match '^name\s*=\s*"(.+)"') { $script:curName = $Matches[1]; $inPkg = $true }
    if ($inPkg -and $line -match '^version\s*=\s*"(.+)"') {
        if (-not $lockVersions.ContainsKey($script:curName)) { $lockVersions[$script:curName] = @() }
        $lockVersions[$script:curName] += $Matches[1]
    }
}

# Versions milo-core asks for DIRECTLY win over transitive ones. `rand_core`
# is the concrete case: milo-core declares 0.6 and ed25519-dalek 2.2 needs
# 0.6, while the tree also builds 0.9 and 0.10 for other crates.
$directVersions = @{}
foreach ($line in Get-Content "$PSScriptRoot\..\crates\core\Cargo.toml") {
    if ($line -match '^([a-zA-Z0-9_-]+)\s*(?:\.workspace)?\s*=\s*(?:\{\s*version\s*=\s*")?([0-9][^",]*)') {
        $directVersions[$Matches[1]] = $Matches[2]
    }
}

function Get-ArtifactVersion([string]$artifactPath) {
    $stem = [System.IO.Path]::GetFileName($artifactPath)
    $stem = $stem -replace '^lib', '' -replace '\.(rmeta|rlib|so|dll)$', ''
    $dFile = Join-Path $deps ($stem + '.d')
    if (-not (Test-Path $dFile)) { return $null }
    $head = (Get-Content $dFile -Raw)
    if ($head -match '\\registry\\src\\[^\\]+\\' + [regex]::Escape($stem.Split('-')[0]) + '-([0-9][^\\]*)\\') {
        return $Matches[1]
    }
    return $null
}

# Direct dependencies of milo-core, from crates/core/Cargo.toml.
$externs = @(
    'anyhow', 'argon2', 'async_stream', 'async_trait', 'base64', 'bytes',
    'chacha20poly1305', 'chrono', 'ed25519_dalek', 'fastembed', 'futures',
    'git2', 'glob', 'hex', 'hmac', 'ipnet', 'once_cell', 'rand', 'rand_core',
    'regex', 'reqwest', 'serde', 'serde_json', 'sha2', 'similar', 'sqlx',
    'tempfile', 'thiserror', 'tokio', 'tokio_stream', 'tokio_util', 'toml',
    'tracing', 'tree_sitter', 'tree_sitter_python', 'tree_sitter_rust',
    'tree_sitter_typescript', 'url', 'windows_sys', 'zeroize', 'zip'
)

# Linking needs a real `.rlib`; metadata-only needs only `.rmeta`. A proc-macro
# crate is a loadable `.dll` on Windows either way, and has no `lib` prefix.
$exts = if ($LinkTest) { @('*.rlib', '*.dll', '$NAME-*.dll', '$NAME-*.so') }
        else           { @('*.rmeta', '*.dll', '$NAME-*.dll', '$NAME-*.so') }

# A pinned triple, produced by scripts/resolve-serde-triple.ps1.
#
# Without this the check is drowned in "multiple different versions of crate
# serde_core" noise, because serde/serde_json/serde_core each exist here in
# several `-C metadata` variants that are all the SAME version and differ
# only by feature set. Picking one of each arbitrarily makes rustc reject
# roughly 380 otherwise-real lines.
$pin = @{
    'serde'      = 'libserde-6ba6aa5b6c07fbfc.rmeta'
    'serde_json' = 'libserde_json-543d67f582f4811b.rmeta'
    'serde_core' = 'libserde_core-1c9b99fe51403ef4.rmeta'
}

function Find-Best([string]$name) {
    if ($pin.ContainsKey($name)) {
        $p = Join-Path $deps $pin[$name]
        if (Test-Path $p) { return (Get-Item $p) }
    }
    $cands = @()
    foreach ($e in $exts) {
        # `$NAME-*.dll` means "no `lib` prefix". Stripping the literal `$NAME`
        # by index is off by one (it keeps the `-`, producing
        # `async_trait--*.dll` and silently resolving nothing), so replace
        # the token instead of slicing around it.
        $pat = if ($e -like '$NAME*') { "$name" + $e.Replace('$NAME', '') } else { "lib$name-$e" }
        $cands += Get-ChildItem $deps -Filter $pat -File -ErrorAction SilentlyContinue
    }
    if ($cands.Count -eq 0) { return $null }

    $want = $directVersions[$name]
    if ($want) {
        $exact = $cands | Where-Object { (Get-ArtifactVersion $_.FullName) -eq $want } |
                 Select-Object -First 1
        if ($exact) { return $exact }
        $prefix = $cands | Where-Object { (Get-ArtifactVersion $_.FullName) -like "$want.*" } |
                  Select-Object -First 1
        if ($prefix) { return $prefix }
    }
    if ($lockVersions.ContainsKey($name)) {
        $locked = $cands | Where-Object { $lockVersions[$name] -contains (Get-ArtifactVersion $_.FullName) } |
                  Select-Object -First 1
        if ($locked) { return $locked }
    }
    return ($cands | Sort-Object LastWriteTime -Descending | Select-Object -First 1)
}

$resolved = @(); $missing = @()
foreach ($name in $externs) {
    $hit = Find-Best $name
    if ($hit) { $resolved += ,@($name, $hit.FullName) } else { $missing += $name }
}
Write-Host "externs resolved: $($resolved.Count)/$($externs.Count)"
if ($missing.Count) { Write-Warning "no artifact for: $($missing -join ', ')" }

# rustc rejects an `--extern` whose crate the source never names
# ("named argument never used"). Several deps are reachable only through
# feature-gated modules, so in a default build they are genuinely
# unreferenced. Derive the set from the source instead of maintaining it.
$corpus = (Get-ChildItem "$PSScriptRoot\..\crates\core\src" -Recurse -Filter '*.rs' -File |
           ForEach-Object { Get-Content $_.FullName -Raw }) -join "`n"
function Used([string]$n) {
    $e = [regex]::Escape($n)
    return ($corpus -match "(?<![\w])$e::") -or ($corpus -match "(?<![\w])use\s+$e(?![\w])") -or
           ($corpus -match "#\[$e(?![\w])")
}
$before = $resolved.Count
$resolved = @($resolved | Where-Object { Used $_[0] })
Write-Host "externs in use: $($resolved.Count) (dropped $($before - $resolved.Count) unused)"

# Native search paths for the -sys crates. Only the link mode needs them, but
# they are cheap to pass and a miss shows up as a confusing linker error.
$native = @()
foreach ($glob in @('*\out', '*\out\lib', '*\out\build', '*\out\include')) {
    $native += Get-ChildItem $build -Directory -Filter '*' -ErrorAction SilentlyContinue |
               ForEach-Object { Join-Path $_.FullName ($glob -replace '^\*\\', '') } |
               Where-Object { Test-Path $_ }
}
$native += (Get-ChildItem "$env:USERPROFILE\.cargo\registry\src" -Recurse -Directory `
    -Filter 'windows_x86_64_msvc-*' -ErrorAction SilentlyContinue |
    Select-Object -First 1 | ForEach-Object { Join-Path $_.FullName 'lib' })
$ort = Get-ChildItem "$env:LOCALAPPDATA\ort.pyke.io" -Recurse -Directory -Filter 'onnxruntime' `
       -ErrorAction SilentlyContinue | Select-Object -First 1 | ForEach-Object { Join-Path $_.FullName 'lib' }
if ($ort) { $native += $ort }
$native = $native | Where-Object { $_ -and (Test-Path $_) } | Select-Object -Unique
Write-Host "native search paths: $($native.Count)"

# `$args` is a PowerShell AUTOMATIC variable. Assigning to it corrupts the
# script's own argument handling in ways that surface far from the cause, so
# the rustc argument list gets its own name.
$rcArgs = @(
    '--edition', '2021', '--crate-name', 'milo_core', '--crate-type', 'lib',
    '-C', 'embed-bitcode=no', '-C', 'metadata=replayprobe',
    '-C', 'extra-filename=-replayprobe',
    '--out-dir', $OutDir,
    '-L', "dependency=$deps"
)
# A metadata check never links, so it is fast and needs no native libs.
# The test modes add `--test`, which compiles the `#[cfg(test)]` tree too.
if ($Test -or $LinkTest) { $rcArgs += @('--test') }
if ($LinkTest) {
    $rcArgs += @('-C', 'debuginfo=1', '--emit=link')
} else {
    $rcArgs += @('--emit=metadata')
}
foreach ($n in $native) { $rcArgs += @('-L', "native=$n") }
foreach ($pair in $resolved) { $rcArgs += @('--extern', "$($pair[0])=$($pair[1])") }

$src = (Resolve-Path "$PSScriptRoot\..\crates\core\src\lib.rs").Path
Write-Host "mode: $(if($LinkTest){'LINK+TEST'}elseif($Test){'TEST-TYPECHECK'}else{'TYPECHECK'})"

$stdout = Join-Path $OutDir 'rustc.out'
$stderr = Join-Path $OutDir 'rustc.err'
$proc = Start-Process -FilePath 'rustc' -ArgumentList (@($rcArgs) + @($src)) `
    -NoNewWindow -Wait -PassThru `
    -RedirectStandardOutput $stdout -RedirectStandardError $stderr
if (Test-Path $stdout) { Get-Content $stdout }
if (Test-Path $stderr) { Get-Content $stderr }
Write-Host "rustc exit: $($proc.ExitCode)"
exit $proc.ExitCode