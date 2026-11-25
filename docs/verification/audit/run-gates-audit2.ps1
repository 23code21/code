# Second pass: both gates failed for reasons that have since moved.
#   GATE-1 failed on a real source error (duplicate #[test] in
#     apps/desktop/src-tauri/src/main.rs:10312) that another session removed at 22:34.
#   GATE-3's single test failure was produced by a binary built at 21:41, i.e.
#     BEFORE the `experimental` escape hatch was added to module_registry.rs at 22:12,
#     so the binary did not contain that logic.
$ErrorActionPreference = "Continue"
$root = "C:\SYSTEME\MYLO"
$audit = Join-Path $root "docs\verification\audit"
Set-Location $root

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

$a = Join-Path $audit "gate2-desktop.log"
$b = Join-Path $audit "gate2-test-build.log"
$c = Join-Path $audit "gate2-module-registry.log"
$d = Join-Path $audit "gate2-test-run.log"
Remove-Item $a, $b, $c, $d -ErrorAction SilentlyContinue

# Rebuild the core test binary first: module_registry.rs changed after the last build.
$c2 = Stage "GATE-B-test-build" $b { cargo test -p milo-core --lib --all-features --locked --no-run -j 4 --message-format short }
$c3 = Stage "GATE-C-module-registry" $c { cargo test -p milo-core --lib --all-features --locked module_registry:: -- --test-threads=1 }
$c1 = Stage "GATE-A-desktop-check" $a { cargo check -p milo-desktop --all-targets --all-features --locked -j 4 --message-format short }
$c4 = Stage "GATE-D-full-test-run" $d { cargo test -p milo-core --lib --all-features --locked -j 4 -- --test-threads=2 }

"`n=== SUMMARY $(Get-Date -Format 'HH:mm:ss') ===" | Add-Content $d
"GATE-B-test-build        EXITCODE=$c2" | Add-Content $d
"GATE-C-module-registry   EXITCODE=$c3" | Add-Content $d
"GATE-A-desktop-check     EXITCODE=$c1" | Add-Content $d
"GATE-D-full-test-run     EXITCODE=$c4" | Add-Content $d
Write-Output "SUMMARY B=$c2 C=$c3 A=$c1 D=$c4"
