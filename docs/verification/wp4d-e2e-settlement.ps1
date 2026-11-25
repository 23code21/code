# End-to-end proof for the CHARGE side of the credit-metering evidence
# chain (WP4d, companion to wp4d-e2e-refusal.ps1).
#
# A funded ledger, a run that the meter allows, and the settlement
# record that the run leaves behind.
#
# No third party is contacted. The provider is pointed at 192.0.2.1,
# the RFC 5737 documentation range that is guaranteed never to be
# routed, so the request fails locally instead of reaching a real
# service. The URL is not a loopback address, and the metering code
# judges locality by the URL - so the run is treated as the REMOTE,
# metered call it claims to be. Pretending a local endpoint was remote
# to get a nicer demo would be exactly the kind of lie this subsystem
# exists to prevent.
#
# The run therefore fails at the provider, and the CLI settles anyway:
# "settled on every outcome, including a failed run". That is what
# makes a live charge record reachable without a key or a bill.
#
# Usage:
#   pwsh -File docs/verification/wp4d-e2e-settlement.ps1
#   pwsh -File docs/verification/wp4d-e2e-settlement.ps1 -Milo <path to milo.exe>

param(
    [string]$Milo = "C:\SYSTEME\MYLO\target\debug\milo.exe",
    [string]$Root = "$env:TEMP\milo-e2e-settlement"
)

$ErrorActionPreference = "Continue"

if (-not (Test-Path $Milo)) {
    Write-Output "MISSING BINARY: $Milo"
    Write-Output "Build it with: cargo build -p milo-cli --bin milo"
    exit 1
}

Remove-Item $Root -Recurse -Force -ErrorAction SilentlyContinue
$ledger = Join-Path $Root "ledger"
$ws = Join-Path $Root "workspace"
New-Item -ItemType Directory -Path $ledger -Force | Out-Null
New-Item -ItemType Directory -Path $ws -Force | Out-Null

$env:MILO_CREDITS_DIR = $ledger
$env:MILO_DEEPSEEK_KEY = "dummy-key-no-request-is-ever-made"
# RFC 5737 TEST-NET-1: reserved for documentation, never routed.
$env:MILO_DEEPSEEK_BASE_URL = "http://192.0.2.1:9/v1"
$env:MILO_METERING = "enforce"

function Section($t) {
    Write-Output ""
    Write-Output "=== $t ==="
}

Section "0. the ledger starts empty"
& $Milo credits --dir $ledger status 2>&1 | ForEach-Object { "  $_" }

Section "1. fund it: a grant needs BOTH an amount and a reason"
& $Milo credits --dir $ledger grant --micros 5000000 --reason "e2e settlement proof" 2>&1 |
    ForEach-Object { "  $_" }
Write-Output "  exit=$LASTEXITCODE"

Section "2. a run the meter ALLOWS, which then fails at the provider"
& $Milo exec "say hello" --provider turbo --workspace $ws --sandbox off --max-cost-micros 100000 --timeout-secs 45 2>&1 |
    ForEach-Object { "  $_" }
Write-Output "  exit=$LASTEXITCODE   (the run fails; the charge is still recorded)"

Section "3. the evidence the settlement wrote"
Get-ChildItem (Join-Path $ledger "evidence") -ErrorAction SilentlyContinue |
    ForEach-Object { "  $($_.Name)  ($($_.Length) bytes)" }

Section "4. the settlement document itself"
Get-ChildItem (Join-Path $ledger "evidence") -Filter "*credit_settlement*.json" -ErrorAction SilentlyContinue |
    ForEach-Object { Get-Content $_.FullName -Raw }

Section "5. history lists it, WITH a charge figure (this is a charge, not a refusal)"
& $Milo credits --dir $ledger history 2>&1 | ForEach-Object { "  $_" }
Write-Output "  exit=$LASTEXITCODE   (0 = ok)"

Section "6. history as JSON"
& $Milo credits --dir $ledger history --json 2>&1 | ForEach-Object { "  $_" }

Section "7. the balance the ledger actually holds now"
& $Milo credits --dir $ledger status 2>&1 | ForEach-Object { "  $_" }

Section "8. evidence verify: the bundle is still unsigned, so it is NOT verified"
$key = [string]::new('0', 64)
& $Milo evidence verify --dir (Join-Path $ledger "evidence") --trust $key 2>&1 |
    ForEach-Object { "  $_" }
Write-Output "  exit=$LASTEXITCODE   (1 = not verified)"
