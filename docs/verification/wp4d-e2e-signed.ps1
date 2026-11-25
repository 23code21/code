# End-to-end proof for the SIGNED path (WP4d).
#
# Every other live script in this folder ends in `bundle verify: FAIL`
# with "1 signature(s) failed" - because the bundle is unsigned, and an
# unsigned bundle is not a weaker pass, it is not a pass. That is the
# correct answer, but it leaves one thing undemonstrated: a verifier
# that can say YES.
#
# This script closes that. It mints a key with the CLI's own keygen,
# puts the secret half in MILO_SIGNING_KEY, runs a REFUSED run and a
# CHARGED run against one ledger, and then asks the verifier about the
# bundle with the matching public key. The verdict must be OK.
#
# It also asks with the WRONG key, because a verifier that says yes to
# everything is not a verifier. The wrong key must be refused.
#
# The secret key never leaves the machine: it is generated here, used
# here, and thrown away with the temp directory.

param(
    [string]$Milo = "C:\SYSTEME\MYLO\target\debug\milo.exe",
    [string]$Root = "$env:TEMP\milo-e2e-signed"
)

$ErrorActionPreference = "Continue"

if (-not (Test-Path $Milo)) {
    Write-Output "MISSING BINARY: $Milo"
    exit 1
}

Remove-Item $Root -Recurse -Force -ErrorAction SilentlyContinue
$ledger = Join-Path $Root "ledger"
$ws = Join-Path $Root "workspace"
New-Item -ItemType Directory -Path $ledger -Force | Out-Null
New-Item -ItemType Directory -Path $ws -Force | Out-Null

$env:MILO_CREDITS_DIR = $ledger
$env:MILO_DEEPSEEK_KEY = "dummy-key-no-request-is-ever-made"
$env:MILO_DEEPSEEK_BASE_URL = "http://192.0.2.1:9/v1"
$env:MILO_METERING = "enforce"

function Section($t) {
    Write-Output ""
    Write-Output "=== $t ==="
}

Section "1. mint a signing key with the CLI's own keygen"
$outFile = Join-Path $Root "keygen.out"
$errFile = Join-Path $Root "keygen.err"
& $Milo release keygen 1>$outFile 2>$errFile
$public = (Get-Content $outFile | Select-Object -Last 1).Trim()
$secret = $null
foreach ($line in (Get-Content $errFile)) {
    if ($line -match "signing key \(secret\):\s*([0-9a-fA-F]{64})") {
        $secret = $Matches[1]
    }
}
if (-not $secret -or -not $public) {
    Write-Output "could not read the key pair out of keygen"
    Get-Content $outFile, $errFile | ForEach-Object { "  $_" }
    exit 1
}
Write-Output "  public key: $public"
Write-Output "  secret key:  (held in memory only, never printed)"

# From here on every attestation the CLI writes is signed with it.
$env:MILO_SIGNING_KEY = $secret

Section "2. a REFUSED run, recorded and signed"
& $Milo exec "say hello" --provider turbo --workspace $ws --sandbox off --max-cost-micros 100000 2>&1 |
    Select-String -Pattern "credits:|evidence:" | ForEach-Object { "  $($_.Line.Trim())" }
Write-Output "  exit=$LASTEXITCODE   (7 = refused, and the refusal is recorded)"

Section "3. fund the ledger and run a CHARGED run"
& $Milo credits --dir $ledger grant --micros 5000000 --reason "signed bundle proof" 2>&1 |
    ForEach-Object { "  $_" }
& $Milo exec "say hello" --provider turbo --workspace $ws --sandbox off --max-cost-micros 100000 --timeout-secs 45 2>&1 |
    Select-String -Pattern "credits:|evidence:" | ForEach-Object { "  $($_.Line.Trim())" }
Write-Output "  exit=$LASTEXITCODE"

Section "4. the bundle on disk"
Get-ChildItem (Join-Path $ledger "evidence") | ForEach-Object { "  $($_.Name)  ($($_.Length) bytes)" }

Section "5. verify WITH the matching public key: this must PASS"
& $Milo evidence verify --dir (Join-Path $ledger "evidence") --trust $public 2>&1 |
    ForEach-Object { "  $_" }
Write-Output "  exit=$LASTEXITCODE   (0 = VERIFIED)"

Section "6. verify with the WRONG key: this must be refused"
$wrong = [string]::new('1', 64)
& $Milo evidence verify --dir (Join-Path $ledger "evidence") --trust $wrong 2>&1 |
    ForEach-Object { "  $_" }
Write-Output "  exit=$LASTEXITCODE   (1 = not verified)"

Section "7. and the history still reads the same figures"
& $Milo credits --dir $ledger history 2>&1 | ForEach-Object { "  $_" }
