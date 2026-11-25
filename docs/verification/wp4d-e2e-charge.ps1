# End-to-end proof for the CHARGE path with a NON-ZERO amount.
#
# Every other live script in this folder charges 0.00 cr, because the
# provider was unreachable and no tokens came back. That proves the
# REFUSAL path and the plumbing, but not the money: a charge of zero
# and a charge that was never computed look the same on the wire.
#
# This script closes that gap. It runs a local stand-in provider
# (wp4d-local-provider.py) bound to one of this machine's own
# non-loopback addresses, so the metering classifies the run by the
# URL as a REMOTE, billable call - the same path a cloud provider
# takes. The stand-in returns a usage block with real token counts, the
# agent counts them, the price table prices them, and the settlement
# carries a NON-ZERO charge that the evidence bundle re-derives.
#
# What is genuinely exercised: the token accounting, the price table,
# the hold, the settlement, the charge figure, the evidence artifact,
# the history, the verifier.
#
# What is NOT exercised: a real provider's authentication, transport
# and error handling. Those belong to the cloud, and no local stand-in
# can stand in for them. The endpoint is a stand-in, and this script
# says so in its output rather than letting the number look like it
# came from a real bill.
#
# No third party is contacted: the server is this machine.

param(
    [string]$Milo = "C:\SYSTEME\MYLO\target\debug\milo.exe",
    [string]$Root = "$env:TEMP\milo-e2e-charge",
    [int]$Port = 8099
)

$ErrorActionPreference = "Continue"

if (-not (Test-Path $Milo)) {
    Write-Output "MISSING BINARY: $Milo"
    exit 1
}

# The address the stand-in provider is reached at. It must NOT be a
# loopback address: the metering treats a loopback endpoint as local
# inference, which is free by policy, and the run would then not be
# metered at all.
$ip = Get-NetIPAddress -AddressFamily IPv4 -ErrorAction SilentlyContinue |
    Where-Object { $_.IPAddress -notmatch "^127\." -and $_.IPAddress -notmatch "^169\.254\." -and $_.IPAddress -notmatch "^0\." } |
    Sort-Object { if ($_.IPAddress -match "^192\.168\.") { 0 } else { 1 } } |
    Select-Object -First 1
if (-not $ip) {
    Write-Output "no non-loopback IPv4 address on this host"
    exit 1
}
$addr = $ip.IPAddress

Remove-Item $Root -Recurse -Force -ErrorAction SilentlyContinue
$ledger = Join-Path $Root "ledger"
$ws = Join-Path $Root "workspace"
New-Item -ItemType Directory -Path $ledger -Force | Out-Null
New-Item -ItemType Directory -Path $ws -Force | Out-Null

$env:MILO_CREDITS_DIR = $ledger
$env:MILO_DEEPSEEK_KEY = "local-stand-in-key"
$env:MILO_METERING = "enforce"

function Section($t) {
    Write-Output ""
    Write-Output "=== $t ==="
}

Section "1. start the local stand-in provider on $addr"
# A free port: a previous run that was killed can leave the old one
# held, and a server that cannot bind dies silently - which reads as
# "the provider did not come up" rather than as "the port was taken".
$chosen = $Port
for ($p = $Port; $p -lt ($Port + 60); $p++) {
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
Write-Output "  listening on http://${addr}:$chosen/v1  (pid $($server.Id))"

try {
    Section "2. fund the ledger"
    & $Milo credits --dir $ledger grant --micros 5000000 --reason "charge path proof" 2>&1 |
        ForEach-Object { "  $_" }

    Section "3. a metered run that actually costs something"
    & $Milo exec "say hello and be billed for it" --provider turbo --workspace $ws --sandbox off --max-cost-micros 100000 --timeout-secs 60 2>&1 |
        Select-String -Pattern "usage:|credits:|metering:|\[provider\]|elapsed" | ForEach-Object { "  $($_.Line.Trim())" }
    Write-Output "  exit=$LASTEXITCODE"

    Section "4. the settlement document"
    $settlement = Get-ChildItem (Join-Path $ledger "evidence") -Filter "*credit_settlement.json" -ErrorAction SilentlyContinue | Select-Object -First 1
    if (-not $settlement) {
        Write-Output "  NO SETTLEMENT WAS WRITTEN"
    } else {
        Get-Content $settlement.FullName -Raw | ForEach-Object { "  $_" }
    }

    Section "5. the history, with the charge figure"
    & $Milo credits --dir $ledger history 2>&1 | ForEach-Object { "  $_" }
    Write-Output "  exit=$LASTEXITCODE"

    Section "6. the verifier re-derives the charge from the artifact"
    & $Milo evidence verify --dir (Join-Path $ledger "evidence") --trust ("0" * 64) 2>&1 |
        ForEach-Object { "  $_" }
    Write-Output "  exit=$LASTEXITCODE   (1 = unsigned, which is expected here)"

    Section "7. the ledger's own view of the spend"
    & $Milo credits --dir $ledger status 2>&1 | ForEach-Object { "  $_" }
}
finally {
    Stop-Process -Id $server.Id -Force -ErrorAction SilentlyContinue
    Write-Output ""
    Write-Output "=== the stand-in provider is stopped; no third party was ever contacted ==="
}
