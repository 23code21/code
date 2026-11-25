# Long-form verification gate for the MYLO audit.
# Runs two things that were never established:
#   GATE-1: milo-desktop (Tauri) actually compiles with all features
#   GATE-2: the full milo-core lib test suite (6652 tests) actually passes
$ErrorActionPreference = "Continue"
$root = "C:\SYSTEME\MYLO"
$audit = Join-Path $root "docs\verification\audit"
Set-Location $root

# Isolated target dir + one consistent profile for every command in this script.
# Consistency matters: switching debug settings inside one target dir produces
# stale-artifact failures (E0460 "found possibly newer version").
$env:CARGO_TARGET_DIR = "C:\SYSTEME\MYLO\target-audit"
$env:CARGO_INCREMENTAL = "0"
$env:CARGO_PROFILE_DEV_DEBUG = "0"
$env:CARGO_PROFILE_TEST_DEBUG = "0"

function Stage($name, $log, [scriptblock]$body) {
    "`n=== STAGE $name START $(Get-Date -Format 'HH:mm:ss') ===" | Add-Content $log
    & $body 2>&1 | Add-Content $log
    $code = $LASTEXITCODE
    "=== STAGE $name END $(Get-Date -Format 'HH:mm:ss') EXITCODE=$code ===" | Add-Content $log
    Write-Output "STAGE $name -> EXITCODE=$code"
    return $code
}

$g1 = Join-Path $audit "gate-desktop.log"
$g2 = Join-Path $audit "gate-test-build.log"
$g3 = Join-Path $audit "gate-test-run.log"
Remove-Item $g1, $g2, $g3 -ErrorAction SilentlyContinue

$c1 = Stage "GATE-1-desktop-check" $g1 { cargo check -p milo-desktop --all-targets --all-features --locked -j 4 --message-format short }
$c2 = Stage "GATE-2-test-build"    $g2 { cargo test -p milo-core --lib --all-features --locked --no-run -j 4 --message-format short }
$c3 = Stage "GATE-3-test-run"      $g3 { cargo test -p milo-core --lib --all-features --locked -j 4 -- --test-threads=4 }

"`n=== SUMMARY $(Get-Date -Format 'HH:mm:ss') ===" | Add-Content $g3
"GATE-1-desktop-check  EXITCODE=$c1" | Add-Content $g3
"GATE-2-test-build     EXITCODE=$c2" | Add-Content $g3
"GATE-3-test-run       EXITCODE=$c3" | Add-Content $g3
Write-Output "SUMMARY GATE-1=$c1 GATE-2=$c2 GATE-3=$c3"
