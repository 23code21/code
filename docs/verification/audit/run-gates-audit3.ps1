$ErrorActionPreference = "Continue"
$root = "C:\SYSTEME\MYLO"
$audit = Join-Path $root "docs\verification\audit"
Set-Location $root
$env:CARGO_TARGET_DIR = "C:\SYSTEME\MYLO\target-audit"
$env:CARGO_INCREMENTAL = "0"
$env:CARGO_PROFILE_DEV_DEBUG = "0"
$env:CARGO_PROFILE_TEST_DEBUG = "0"
function Stage($name, $log, [scriptblock]$body) {
    "`n=== STAGE $name START $(Get-Date -Format 'HH:mm:ss') ===" | Out-File $log -Append -Encoding utf8
    & $body 2>&1 | Out-File $log -Append -Encoding utf8
    $code = $LASTEXITCODE
    "=== STAGE $name END $(Get-Date -Format 'HH:mm:ss') EXITCODE=$code ===" | Out-File $log -Append -Encoding utf8
    Write-Output "STAGE $name -> EXITCODE=$code"
    return $code
}
$g = Join-Path $audit "gate5-ignored.log"
$f1 = Join-Path $audit "gate5-default-build.log"
$f2 = Join-Path $audit "gate5-default-suite.log"
Remove-Item $g,$f1,$f2 -ErrorAction SilentlyContinue
# G first: the all-features binary already exists, so this costs no rebuild.
$cG = Stage "GATE-G-ignored-allfeatures" $g { cargo test -p milo-core --lib --all-features --locked -- --ignored --test-threads=2 }
# Then switch to default features. This rebuilds; nothing is reused in the other direction.
$cE = Stage "E-default-build" $f1 { cargo test -p milo-core --lib --locked --no-run -j 4 --message-format short }
$cF = Stage "F-default-suite" $f2 { cargo test -p milo-core --lib --locked -j 4 -- --test-threads=2 }
"`n=== SUMMARY $(Get-Date -Format 'HH:mm:ss') ===" | Out-File $f2 -Append -Encoding utf8
"G-ignored EXITCODE=$cG" | Out-File $f2 -Append -Encoding utf8
"E-default-build EXITCODE=$cE" | Out-File $f2 -Append -Encoding utf8
"F-default-suite EXITCODE=$cF" | Out-File $f2 -Append -Encoding utf8
Write-Output "SUMMARY G=$cG E=$cE F=$cF"
