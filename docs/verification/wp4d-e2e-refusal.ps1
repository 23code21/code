# End-to-end proof for the credit-metering evidence chain (WP4d).
#
# A REAL `milo exec` that the meter refuses, and the evidence that
# records the refusal.
#
# No model is called and no byte leaves the machine: the metering gate
# runs BEFORE the provider is built, so an unpayable run is refused
# without a single token being billed. That is the whole point of the
# gate, and it is what makes this test possible offline.
#
# Usage:
#   pwsh -File docs/verification/wp4d-e2e-refusal.ps1
#   pwsh -File docs/verification/wp4d-e2e-refusal.ps1 -Milo <path to milo.exe>
#
# What each step proves:
#   1. the gate refuses a run that cannot be paid for (exit 7)
#   2. a refusal artifact and a chain exist on disk
#   3. the artifact names the reason and does NOT report a balance it
#      never measured
#   4. `credits history` lists the refusal
#   5. the JSON form carries no charge figure for a refusal
#   6. `evidence verify` refuses to call an unsigned bundle verified
#      (exit 1) - an unsigned bundle is not a weaker pass, it is not a
#      pass

param(
    [string]$Milo = "C:\SYSTEME\MYLO\target\debug\milo.exe",
    [string]$Root = "$env:TEMP\milo-e2e-refusal"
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

# The ledger the run spends from, and the evidence directory beside it.
$env:MILO_CREDITS_DIR = $ledger
# A provider that is BILLED rather than local. The key is never used:
# the gate refuses before the provider is ever called, so no request is
# ever made and no secret ever leaves the process.
$env:MILO_DEEPSEEK_KEY = "dummy-key-no-request-is-ever-made"
# The accepted values are `enforce|warn|off`. `enforce` is the default,
# and it is the mode that refuses rather than records an unmeasured
# charge. The first run of this script used "block", which the policy
# parser rejects - correctly, because a policy that is not understood
# must not be guessed at.
$env:MILO_METERING = "enforce"

function Section($t) {
    Write-Output ""
    Write-Output "=== $t ==="
}

Section "1. a run the meter refuses"
& $Milo exec "say hello" --provider turbo --workspace $ws --sandbox off --max-cost-micros 100000 2>&1 |
    ForEach-Object { "  $_" }
Write-Output "  exit=$LASTEXITCODE   (7 = EXIT_CREDITS)"

Section "2. the evidence the refusal wrote"
Get-ChildItem (Join-Path $ledger "evidence") -ErrorAction SilentlyContinue |
    ForEach-Object { "  $($_.Name)  ($($_.Length) bytes)" }

Section "3. the refusal document itself"
Get-ChildItem (Join-Path $ledger "evidence") -Filter "*credit_refusal*.json" -ErrorAction SilentlyContinue |
    ForEach-Object { Get-Content $_.FullName -Raw }

Section "4. history lists it"
# `--dir` belongs to the `credits` command, not to its subcommands, so
# the flag goes BEFORE the subcommand name. `MILO_CREDITS_DIR` is set
# above and resolves to the same directory.
& $Milo credits --dir $ledger history 2>&1 | ForEach-Object { "  $_" }
Write-Output "  exit=$LASTEXITCODE   (0 = ok)"

Section "5. history as JSON"
& $Milo credits --dir $ledger history --json 2>&1 | ForEach-Object { "  $_" }

Section "6. evidence verify must refuse to call an unsigned bundle verified"
$key = [string]::new('0', 64)
& $Milo evidence verify --dir (Join-Path $ledger "evidence") --trust $key 2>&1 |
    ForEach-Object { "  $_" }
Write-Output "  exit=$LASTEXITCODE   (1 = not verified)"
