# Does a concurrent run LOSE a charge?
#
# The bundle's chain is loaded, extended and saved. The lock around
# that cycle is PROCESS-WIDE, which protects a process that runs many
# runs (the desktop) but NOT two processes writing the same bundle.
#
# That is not a hypothetical on this machine: the desktop app and a
# terminal `milo exec` share one ledger and one evidence directory.
# If the second writer's save drops the first writer's charge, a real
# charge disappears from the history - the same failure as the one the
# two-run script exposed, one level up.
#
# This script MEASURES it: two metered runs, started at the same time,
# against one ledger. Then it asks the chain and the history what they
# have.
#
# What it expects if the system is sound: TWO charges in the chain and
# TWO rows in the history.
# What it will show if it is not: ONE of each - the other charge is
# on disk as a file, but no chain covers it.

param(
    [string]$Milo = "C:\SYSTEME\MYLO\target\debug\milo.exe",
    [string]$Root = "$env:TEMP\milo-e2e-concurrent"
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
$env:MILO_DEEPSEEK_KEY = "local-stand-in-key"
$env:MILO_METERING = "enforce"

# The provider must be reached at a NON-loopback address, or the run is
# not metered at all: local inference is free by policy, and an
# unmetered run writes no settlement and proves nothing here. (The
# first draft of this script pointed at 127.0.0.1 and measured exactly
# nothing.)
$ip = Get-NetIPAddress -AddressFamily IPv4 -ErrorAction SilentlyContinue |
    Where-Object { $_.IPAddress -notmatch "^127\." -and $_.IPAddress -notmatch "^169\.254\." -and $_.IPAddress -notmatch "^0\." } |
    Sort-Object { if ($_.IPAddress -match "^192\.168\.") { 0 } else { 1 } } |
    Select-Object -First 1
if (-not $ip) {
    Write-Output "no non-loopback IPv4 address on this host"
    exit 1
}
$addr = $ip.IPAddress
$port = 8100
$env:MILO_DEEPSEEK_BASE_URL = "http://${addr}:$port/v1"

function Section($t) {
    Write-Output ""
    Write-Output "=== $t ==="
}

Section "1. start the local stand-in provider on $addr"
# A free port: a killed previous run can still hold the old one, and a
# server that cannot bind dies silently - which reads as "the provider
# did not come up" rather than as "the port was taken".
$chosen = $port
for ($p = $port; $p -lt ($port + 60); $p++) {
    $probe = New-Object System.Net.Sockets.TcpListener([System.Net.IPAddress]::Any, $p)
    try {
        $probe.Start()
        $probe.Stop()
        $chosen = $p
        break
    } catch { }
}
$serverErr = Join-Path $Root "provider.err"
$server = Start-Process -FilePath "py" -ArgumentList "C:\SYSTEME\MYLO\docs\verification\wp4d-local-provider.py", $addr, "$chosen" -WindowStyle Hidden -PassThru -RedirectStandardError $serverErr
$ready = $false
for ($i = 0; $i -lt 30; $i++) {
    Start-Sleep -Milliseconds 500
    try {
        $c = New-Object System.Net.Sockets.TcpClient
        $c.Connect($addr, $chosen)
        $c.Close()
        $ready = $true
        break
    } catch { }
}
if (-not $ready) {
    Write-Output "the stand-in provider did not come up on ${addr}:$chosen"
    Get-Content $serverErr -ErrorAction SilentlyContinue | ForEach-Object { "  provider: $_" }
    Stop-Process -Id $server.Id -Force -ErrorAction SilentlyContinue
    exit 1
}
$env:MILO_DEEPSEEK_BASE_URL = "http://${addr}:$chosen/v1"
Write-Output "  listening on http://${addr}:$chosen/v1"

try {
Section "2. fund the ledger"
& $Milo credits --dir $ledger grant --micros 20000000 --reason "concurrency proof" 2>&1 |
    ForEach-Object { "  $_" }

Section "3. TWO metered runs, started at the same time"
# Both processes do the same read-modify-write of the bundle chain: load
# it, append, save it. If the save is not serialised, the second save
# wins and the first charge is orphaned.
$jobs = @()
foreach ($n in 1..2) {
    # A single-word prompt: `Start-Process` does not quote arguments,
    # and a prompt with a space arrives at clap as two arguments.
    $jobs += Start-Process -FilePath $Milo -ArgumentList @(
            "exec", "concurrent$n", "--provider", "turbo",
            "--workspace", $ws, "--sandbox", "off",
            "--max-cost-micros", "100000", "--timeout-secs", "45"
        ) -WindowStyle Hidden -PassThru -RedirectStandardOutput "$Root\run$n.out" -RedirectStandardError "$Root\run$n.err"
}
foreach ($j in $jobs) { $j.WaitForExit() }
Write-Output "  both runs finished"
foreach ($n in 1..2) {
    Get-Content "$Root\run$n.err" -ErrorAction SilentlyContinue |
        Select-String -Pattern "usage:|credits:|metering:" | ForEach-Object { "  run${n}: $($_.Line.Trim())" }
}

Section "4. the settlement files on disk"
$files = Get-ChildItem (Join-Path $ledger "evidence") -Filter "*credit_settlement.json" -ErrorAction SilentlyContinue
foreach ($f in $files) { Write-Output "  $($f.Name)" }
Write-Output "  settlement files: $($files.Count)"

Section "5. what the CHAIN covers"
$chainPath = Join-Path $ledger "evidence" "attestation-chain.json"
$chainEntries = 0
if (Test-Path $chainPath) {
    $chain = Get-Content $chainPath -Raw | ConvertFrom-Json
    foreach ($a in $chain.attestations) {
        $names = ($a.artifacts | ForEach-Object { $_.path }) -join ", "
        Write-Output "  $($a.run_id): $names"
    }
    $chainEntries = $chain.attestations.Count
}
Write-Output "  chain entries: $chainEntries"

Section "6. what the verifier says"
$key = [string]::new('0', 64)
& $Milo evidence verify --dir (Join-Path $ledger "evidence") --trust $key 2>&1 |
    ForEach-Object { "  $_" }
Write-Output "  exit=$LASTEXITCODE"

Section "7. what the history says"
& $Milo credits --dir $ledger history 2>&1 | ForEach-Object { "  $_" }

Section "8. the verdict"
$historyRows = 0
try {
    $historyRows = (& $Milo credits --dir $ledger history --json 2>&1 | ConvertFrom-Json).entries.Count
} catch { }
Write-Output "  settlement files on disk : $($files.Count)"
Write-Output "  chain entries            : $chainEntries"
Write-Output "  history rows             : $historyRows"
if ($files.Count -eq 0) {
    Write-Output "  VERDICT: THE RUNS WROTE NOTHING. That is not a lost charge - the runs"
    Write-Output "  failed before they could settle. Read the run logs above."
} elseif ($files.Count -eq 2 -and $chainEntries -eq 2 -and $historyRows -eq 2) {
    Write-Output "  VERDICT: both charges survived - the concurrent writers did not lose one."
} else {
    Write-Output "  VERDICT: A CHARGE WAS LOST. The files are on disk, but the chain and the"
    Write-Output "  history do not cover them. The bundle's write cycle is not serialised"
    Write-Output "  across processes, and the process-wide lock cannot see the other process."
}
}
finally {
    Stop-Process -Id $server.Id -Force -ErrorAction SilentlyContinue
    Write-Output ""
    Write-Output "=== the stand-in provider is stopped ==="
}
