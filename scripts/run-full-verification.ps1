# ============================================================================
# scripts/run-full-verification.ps1
# ============================================================================
#
# WHAT THIS DOES
#   The Windows counterpart of `scripts/run-full-verification.sh`. Runs the
#   complete Phase-1 exit gate, captures every stage's stdout, stderr, exit
#   code, and wall-clock time, and writes them into docs/verification/.
#
#   NINE STAGES, not eight. Stage 2 is the Node verification gate layer
#   (docs/verification/gates.txt, via scripts/run-gates.ps1). The other
#   eight are cargo stages. The Node layer cannot be reached from a cargo
#   invocation, and this wrapper did not run it, so "run the full
#   verification" meant "run the cargo half" — and the evidence bundle it
#   produced could be green with every Node gate red.
#
# WHY TWO SCRIPTS INSTEAD OF ONE
#   The .sh variant needs Git Bash on Windows and behaves differently
#   around exit codes and process trees. A maintainer on a Windows machine
#   without Git in PATH must still be able to produce the evidence bundle.
#   Both scripts write the same file layout so a reviewer cannot tell
#   which one produced a given docs/verification/ directory.
#
# FILE LAYOUT (identical to the .sh variant)
#   docs/verification/manifest-<UTC stamp>.txt   toolchain + tally
#   docs/verification/<stage>.out                stage stdout
#   docs/verification/<stage>.err                stage stderr
#
# USAGE
#   powershell -ExecutionPolicy Bypass -File scripts\run-full-verification.ps1 [-Quiet]
#
# EXIT CODE
#   0  every gate stage passed (clippy runs with -D warnings)
#   1  at least one gate stage failed
#
# NOTE ON MEMORY
#   The milo-core lib suite links the whole engine into one binary. On a
#   16 GB machine the default thread count can exhaust the commit charge
#   (Windows error 1455, "pagefile too small") and the harness then marks
#   tests FAILED for reasons that have nothing to do with the code. If the
#   lib stage fails that way, re-run just that stage bounded:
#
#     cargo test -p milo-core --lib --locked -- --test-threads=4
#
#   before concluding that a test is genuinely broken.
# ============================================================================

[CmdletBinding()]
param(
    # Log tails only; full output still lands in the evidence files.
    [switch]$Quiet,

    # Where the evidence bundle is written.
    [string]$VerifyDir = "",

    # Cargo binary. Rarely needs overriding.
    [string]$CargoBin = "cargo",

    # Parallelism for the two heavy test stages only. 0 = cargo default.
    # Bounded because of the commit-charge failure mode described above.
    [int]$TestThreads = 4
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

$RepoRoot = Split-Path -Parent $PSScriptRoot
Set-Location $RepoRoot

if (-not $VerifyDir) { $VerifyDir = Join-Path $RepoRoot 'docs\verification' }
if (-not (Test-Path $VerifyDir)) { New-Item -ItemType Directory -Force -Path $VerifyDir | Out-Null }
$VerifyDir = (Resolve-Path $VerifyDir).Path

$Stamp = (Get-Date).ToUniversalTime().ToString('yyyyMMddTHHmmssZ')
$Manifest = Join-Path $VerifyDir "manifest-$Stamp.txt"

# Stage results as a list of PSCustomObjects. A list, not a hashtable, so
# the manifest prints stages in execution order.
$Results = New-Object 'System.Collections.Generic.List[object]'

function Write-StageLog {
    param([string]$Message)
    if (-not $Quiet) { Write-Host $Message }
}

# Invoke one gate stage. Stdout and stderr go to separate files; the exit
# code is read from $LASTEXITCODE immediately, before any other native
# call can overwrite it.
function Invoke-VerifyStage {
    param(
        [string]$Label,
        [string]$OutFile,
        [string]$ErrFile,
        [string[]]$CargoArgs,
        [bool]$Gate = $true,
        # The program to run. Defaults to the cargo binary; the Node gate
        # stage passes the current PowerShell host instead. Keeping this
        # explicit is why a stage can never accidentally smuggle a
        # non-cargo command in through $CargoBin.
        [string]$Exe = ""
    )

    if (-not $Exe) { $Exe = $CargoBin }

    Write-StageLog ""
    Write-StageLog "=== STAGE: $Label ==="

    $outPath = Join-Path $VerifyDir $OutFile
    $errPath = Join-Path $VerifyDir $ErrFile

    $sw = [Diagnostics.Stopwatch]::StartNew()
    # `2>` on a native command redirects stderr; `*>&1`-style merging is
    # deliberately NOT used because the two streams must stay separable.
    & $Exe @CargoArgs > $outPath 2> $errPath
    $rc = $LASTEXITCODE
    $sw.Stop()
    $secs = [math]::Round($sw.Elapsed.TotalSeconds)

    $Results.Add([pscustomobject]@{
        Label   = $Label
        Exit    = $rc
        Seconds = $secs
        Gate    = $Gate
    })

    Write-StageLog ("    exit={0}  {1}s  ->  {2}" -f $rc, $secs, $OutFile)
    if ($rc -eq 0) { Write-StageLog "    PASS" } else { Write-StageLog "    FAIL" }
}

# ---------------------------------------------------------------------------
# Manifest header: without toolchain versions a log is not reproducible
# evidence, because the same output from two compilers is not the same
# result.
# ---------------------------------------------------------------------------
$rustcVer = try { (rustc --version 2>&1) } catch { "MISSING" }
$cargoVer = try { (& $CargoBin --version 2>&1) } catch { "MISSING" }
$toolchainPin = try {
    (Select-String -Path (Join-Path $RepoRoot 'rust-toolchain.toml') -Pattern '^channel').Line.Trim()
} catch { "no rust-toolchain.toml" }

$rsFiles = Get-ChildItem "$RepoRoot\crates", "$RepoRoot\apps" -Recurse -Include *.rs -File `
    | Where-Object { $_.FullName -notmatch '\\target\\' }
$rsLines = ($rsFiles | Get-Content | Measure-Object -Line).Lines
$targetSize = try {
    $t = Get-ChildItem "$RepoRoot\target" -Recurse -File -ErrorAction Stop
    "{0:N1} GB in {1} files" -f (($t | Measure-Object Length -Sum).Sum / 1GB), $t.Count
} catch { "absent" }

$header = @(
    "Milo verification manifest",
    "==========================",
    "generated:   $((Get-Date).ToUniversalTime().ToString('yyyy-MM-ddTHH:mm:ssZ'))",
    "repo root:   $RepoRoot",
    "script:      scripts/run-full-verification.ps1",
    "stamp:       $Stamp",
    "",
    "toolchain",
    "---------",
    "os:          $([Environment]::OSVersion.VersionString)",
    "cpus:        $([Environment]::ProcessorCount)",
    "rustc:       $rustcVer",
    "cargo:       $cargoVer",
    "pinned by:   $toolchainPin",
    "",
    "workspace",
    "---------",
    "rs files:    $($rsFiles.Count)",
    "rs lines:    $rsLines",
    "target dir:  $targetSize",
    ""
) -join "`r`n"
Set-Content -Path $Manifest -Value $header -Encoding utf8

Write-StageLog "Milo full verification"
Write-StageLog "evidence -> $VerifyDir"
Write-StageLog "manifest -> $Manifest"
if (-not $Quiet) { Write-Host $header }

# ---------------------------------------------------------------------------
# The gate. Cheap checks first so a formatting error costs seconds, not a
# thirty-minute compile.
# ---------------------------------------------------------------------------
$locked = @('--locked')

# `milo-core` gates its staged modules behind Cargo features, so a
# default-feature run would skip ~46 modules and their tests while still
# reporting green. Every stage that compiles or runs code asks for them.
$allFeatures = @('--all-features')

Write-StageLog ""
Write-StageLog "############ 1/9  cargo metadata ############"
Invoke-VerifyStage 'cargo-metadata' 'metadata.out' 'metadata.err' `
    @('metadata') + $locked + @('--format-version', '1', '--no-deps')

Write-StageLog ""
Write-StageLog "############ 2/9  node verification gates ############"
Write-StageLog "############     (docs/verification/gates.txt) ############"
# The eight cargo stages below are only half of this project's gate. The
# other half is the Node layer: the UI/IPC/CSP contracts, the audited unsafe
# allowlist, the module-surface ledger, the threat-model citations and the
# negative controls for the gates themselves. None of it is reachable from a
# cargo invocation, and this wrapper used to not run any of it - so "run the
# full verification" silently meant "run the cargo half" and produced an
# evidence bundle that could be green with every Node gate red.
#
# The gate list is read from docs/verification/gates.txt by
# scripts/run-gates.ps1, so this stage, the runner, the bash twin and CI all
# agree on what the gate layer contains.
# The current host, so the stage runs under pwsh.exe or powershell.exe
# depending on how this script was invoked.
$hostExe = (Get-Process -Id $PID).Path
if (-not $hostExe) { $hostExe = 'powershell.exe' }

Invoke-VerifyStage 'node-gates' 'node-gates.out' 'node-gates.err' `
    @('-NoProfile', '-ExecutionPolicy', 'Bypass', '-File', `
      (Join-Path $PSScriptRoot 'run-gates.ps1'), '-LogDir', (Join-Path $VerifyDir 'node-gates'),
      '-GateTimeoutSecs', '1200') `
    -Exe $hostExe

Write-StageLog ""
Write-StageLog "############ 3/9  cargo fmt --check ############"
Invoke-VerifyStage 'cargo-fmt-check' 'fmt-check.out' 'fmt-check.err' `
    @('fmt', '--all', '--', '--check')

Write-StageLog ""
Write-StageLog "############ 4/9  cargo check --workspace --all-targets ############"
Invoke-VerifyStage 'cargo-check-workspace' 'check.out' 'check.err' `
    @('check', '--workspace', '--all-targets') + $allFeatures + $locked

Write-StageLog ""
Write-StageLog "############ 5/9  cargo clippy -D warnings ############"
Invoke-VerifyStage 'cargo-clippy' 'clippy.out' 'clippy.err' `
    @('clippy', '--workspace', '--all-targets') + $allFeatures + $locked + @('--', '-D', 'warnings')

Write-StageLog ""
Write-StageLog "############ 6/9  cargo test --workspace --all-targets ############"
$testArgs = @('test', '--workspace', '--all-targets') + $allFeatures + $locked + @('--no-fail-fast')
if ($TestThreads -gt 0) { $testArgs += @('--', "--test-threads=$TestThreads") }
Invoke-VerifyStage 'cargo-test' 'test.out' 'test.err' $testArgs

Write-StageLog ""
Write-StageLog "############ 7/9  cargo test --workspace --doc ############"
Invoke-VerifyStage 'cargo-test-doc' 'test-doc.out' 'test-doc.err' `
    @('test', '--workspace', '--doc') + $allFeatures + $locked

Write-StageLog ""
Write-StageLog "############ 8/9  cargo build --workspace --release ############"
Invoke-VerifyStage 'cargo-build-release' 'build-release.out' 'build-release.err' `
    @('build', '--workspace', '--release') + $locked

Write-StageLog ""
Write-StageLog "############ 9/9  ignored / slow tests (informational) ############"
# Tagged non-gating: long-running fault-injection suites that CI runs on a
# schedule. A failure here is recorded, not fatal.
$ignoredArgs = @('test', '--workspace', '--tests') + $allFeatures + $locked + @('--', '--ignored', '--no-fail-fast')
if ($TestThreads -gt 0) { $ignoredArgs += "--test-threads=$TestThreads" }
Invoke-VerifyStage 'cargo-test-ignored' 'test-ignored.out' 'test-ignored.err' $ignoredArgs -Gate $false

# ---------------------------------------------------------------------------
# Verdict. One source of truth: the $Results list.
# ---------------------------------------------------------------------------
$failed = @($Results | Where-Object { $_.Gate -and $_.Exit -ne 0 })

# Cheapest honest health signal: warning count, read from the log rather
# than recompiled.
# The `@()` below is load-bearing. `Select-String` returns $null when a file
# matches nothing, and under `Set-StrictMode -Version Latest` a `$null.Count`
# member lookup raises PropertyNotFoundStrict - which aborts the script here,
# after all nine stages have already run, so the tally is never appended to
# the manifest and a fully green run exits 1. That failure mode is perverse:
# it fires precisely when the check stage emits zero warnings. Wrapping in
# @() yields a real array with a real Count of 0.
$warnCount = 0
foreach ($f in @('check.out', 'check.err')) {
    $p = Join-Path $VerifyDir $f
    if (Test-Path $p) { $warnCount += @(Select-String -Path $p -Pattern '^warning' -AllMatches).Count }
}

$tally = @("", "stage results", "-------------")
foreach ($r in $Results) {
    $tally += ("  {0,-28} exit={1,-4} {2}s" -f $r.Label, $r.Exit, $r.Seconds)
}
$tally += "  warnings emitted (check):     $warnCount"
$tally += ""
if ($failed.Count -eq 0) { $tally += "RESULT: PASS" }
else {
    $tally += "RESULT: FAIL ($($failed.Count) of $($Results.Count) gate stages)"
    $tally += "failing: $(($failed | ForEach-Object { $_.Label }) -join ' ')"
}
Add-Content -Path $Manifest -Value ($tally -join "`r`n") -Encoding utf8

Write-Host ""
foreach ($r in $Results) {
    Write-Host ("  {0,-28} {1,-4} {2,5}s" -f $r.Label, $r.Exit, $r.Seconds)
}
if ($failed.Count -eq 0) {
    Write-Host "ALL STAGES PASSED. Evidence in $VerifyDir"
    Write-Host "Manifest: $Manifest"
    exit 0
}
Write-Host ("FAILED STAGES: {0}" -f (($failed | ForEach-Object { $_.Label }) -join ' ')) -ForegroundColor Red
Write-Host "See $VerifyDir\*.err and $Manifest"
exit 1
