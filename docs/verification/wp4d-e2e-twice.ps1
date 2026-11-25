# Does a second run drop the first run's credit attestation from the
# evidence chain?
#
# The writer appends the credit attestation to the CALLER'S in-memory
# chain and saves that chain over `evidence/attestation-chain.json`.
# The refusal path loads the existing chain first; the settlement path
# does not. If that is a real difference, the second run in a ledger
# overwrites the chain with its own entries and the first run's charge
# is orphaned: its settlement file stays on disk, but the chain no
# longer covers it.
#
# This script runs TWO metered runs against one ledger and then asks
# the chain what it covers.

param(
    [string]$Milo = "C:\SYSTEME\MYLO\target\debug\milo.exe",
    [string]$Root = "$env:TEMP\milo-e2e-twice"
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

Write-Output "=== fund the ledger ==="
& $Milo credits --dir $ledger grant --micros 5000000 --reason "two runs" 2>&1 |
    ForEach-Object { "  $_" }

foreach ($n in 1..2) {
    Write-Output ""
    Write-Output "=== run $n ==="
    & $Milo exec "run number $n" --provider turbo --workspace $ws --sandbox off --max-cost-micros 100000 --timeout-secs 45 2>&1 |
        Select-String -Pattern "credits:|evidence:" | ForEach-Object { "  $($_.Line.Trim())" }
}

Write-Output ""
Write-Output "=== what is on disk ==="
Get-ChildItem (Join-Path $ledger "evidence") | ForEach-Object { "  $($_.Name)  ($($_.Length) bytes)" }

Write-Output ""
Write-Output "=== what the CHAIN covers ==="
$chain = Get-Content (Join-Path $ledger "evidence" "attestation-chain.json") -Raw | ConvertFrom-Json
foreach ($a in $chain.attestations) {
    $names = ($a.artifacts | ForEach-Object { $_.path }) -join ", "
    Write-Output "  $($a.run_id): $names"
}

Write-Output ""
Write-Output "=== what the verifier says ==="
$key = [string]::new('0', 64)
& $Milo evidence verify --dir (Join-Path $ledger "evidence") --trust $key 2>&1 |
    ForEach-Object { "  $_" }
Write-Output "  exit=$LASTEXITCODE"

Write-Output ""
Write-Output "=== what history says ==="
& $Milo credits --dir $ledger history 2>&1 | ForEach-Object { "  $_" }
