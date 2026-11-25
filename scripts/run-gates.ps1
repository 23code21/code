# ============================================================================
# run-gates.ps1 — run the project's Node verification gates and report the
# REAL process exit code of each.
#
# Why this wrapper exists
# -----------------------
# `$LASTEXITCODE` after a PowerShell pipeline (`node x.js | Out-String`) does
# not reliably report the node process's exit code on Windows PowerShell, and a
# gate measurement that reports a failure the gate does not have is worse than
# no measurement: it sends the next agent to fix a non-existent bug.
#
# So every gate is launched through `System.Diagnostics.Process`, waited on, and
# its `ExitCode` read directly. A gate that fails here failed for real.
#
# Usage:
#     powershell -File scripts\run-gates.ps1
#     powershell -File scripts\run-gates.ps1 -Quiet        # only failures
#     powershell -File scripts\run-gates.ps1 -Gate <name> # one gate
#     powershell -File scripts\run-gates.ps1 -GateTimeoutSecs 1200
#
# Exit code: 0 when every gate passed, 1 when any gate failed.
#
# A TIMEOUT IS REPORTED AS A FAILURE, never as a pass. "The gate did not
# finish" is not evidence that the gate passed; on a loaded machine it is
# evidence that the gate could not be measured, and reporting that as green
# is precisely the substitution this project forbids.
# ============================================================================

[CmdletBinding()]
param(
    [string]$Gate = '',
    [switch]$Quiet,
    [string]$LogDir = '',
    # Per-gate wall clock limit in seconds. 0 disables the bound.
    #
    # 1200, not 300: boundary-selftest.js runs the real gate 26 times
    # (one per synthetic violation), and measured 563 s on a loaded
    # Windows host. A 300 s bound would report a timeout for a healthy
    # gate, which is the same false-red failure this runner exists to
    # prevent. The bound still catches a genuinely hung gate.
    [int]$GateTimeoutSecs = 1200
)

$ErrorActionPreference = 'Stop'

$repoRoot = Split-Path -Parent $PSScriptRoot
if (-not $LogDir) {
    $LogDir = Join-Path ([System.IO.Path]::GetTempPath()) ('milo-gates-' + [Guid]::NewGuid().ToString('N'))
}
New-Item -ItemType Directory -Force -Path $LogDir | Out-Null

# ---------------------------------------------------------------------------
# The gate list is NOT written here.
#
# It is `docs/verification/gates.txt`, which this runner, its bash twin
# (`scripts/run-gates.sh`) and the `desktop-surface` job in
# `.github/workflows/ci.yml` all read. One rule, one list.
#
# It used to be a literal array in this file, and the verification wrappers
# (`run-full-verification.{ps1,sh}`) did not run it at all — so the whole Node
# gate layer was missing from the thing the project documents as its gate,
# and the same list had to be kept correct in two more places by hand.
#
# Each line is `<script>.js[ <arg> ...]`; `#` starts a comment.
# ---------------------------------------------------------------------------
$GateListPath = Join-Path $repoRoot 'docs\verification\gates.txt'

if (-not (Test-Path $GateListPath)) {
    Write-Error "gate list not found: $GateListPath"
    exit 2
}

$gates = @()
foreach ($raw in Get-Content -LiteralPath $GateListPath) {
    $line = $raw.Trim()
    if ($line -eq '' -or $line.StartsWith('#')) { continue }

    $parts = $line -split '\s+'
    $script = $parts[0]
    $argv = @()
    if ($parts.Count -gt 1) { $argv = $parts[1..($parts.Count - 1)] }

    $gates += @{ n = $script; a = $argv }
}

if ($gates.Count -eq 0) {
    Write-Error "gate list is empty: $GateListPath"
    exit 2
}

# A gate that is listed but not on disk is a gate that silently does not run.
# The runners must fail on that, not skip past it.
foreach ($g in $gates) {
    $p = Join-Path $repoRoot "docs\verification\$($g.n)"
    if (-not (Test-Path $p)) {
        Write-Error "gate listed in gates.txt but not found on disk: docs/verification/$($g.n)"
        exit 2
    }
}

function Invoke-Gate {
    param([string]$Script, [string[]]$Argv)

    $abs = Join-Path $repoRoot "docs\verification\$Script"
    if (-not (Test-Path $abs)) {
        return @{ code = 127; out = "gate script not found: $Script"; log = '' }
    }

    # `WorkingDirectory` is the repo root, so the argument must be the path
    # RELATIVE TO THE REPO ROOT — passing the bare file name makes node resolve
    # it against the repo root and every gate fails with MODULE_NOT_FOUND.
    $rel = 'docs/verification/' + ($Script -replace '\\', '/')

    $psi = New-Object System.Diagnostics.ProcessStartInfo
    $psi.FileName  = 'node'
    $psi.Arguments = (@($rel) + $Argv) -join ' '
    $psi.WorkingDirectory = $repoRoot
    $psi.RedirectStandardOutput = $true
    $psi.RedirectStandardError  = $true
    $psi.UseShellExecute = $false

    $proc = [System.Diagnostics.Process]::Start($psi)

    # Drain both streams asynchronously. Reading them sequentially can
    # deadlock: a gate that fills the stdout pipe blocks on write while we
    # block reading stderr.
    $soTask = $proc.StandardOutput.ReadToEndAsync()
    $seTask = $proc.StandardError.ReadToEndAsync()

    $timedOut = $false
    if ($GateTimeoutSecs -gt 0) {
        if (-not $proc.WaitForExit($GateTimeoutSecs * 1000)) {
            $timedOut = $true
            try { $proc.Kill($true) } catch { try { $proc.Kill() } catch { } }
            try { $proc.WaitForExit(5000) | Out-Null } catch { }
        }
    } else {
        $proc.WaitForExit()
    }

    $stdout = $soTask.GetAwaiter().GetResult()
    $stderr = $seTask.GetAwaiter().GetResult()

    $logName = ($Script -replace '\.js$', '') + '.log'
    $logPath = Join-Path $LogDir $logName

    if ($timedOut) {
        $text = "TIMEOUT after $GateTimeoutSecs s (process killed).`n" + $stdout
        if ($stderr) { $text += "`n--- stderr ---`n" + $stderr }
        Set-Content -LiteralPath $logPath -Value $text -Encoding UTF8
        # Exit code 124 is `timeout(1)`'s code for "the deadline passed", so
        # the two runners report an unmeasured gate identically.
        return @{ code = 124; out = $text; log = $logPath }
    }

    $text = $stdout
    if ($stderr) { $text += "`n--- stderr ---`n" + $stderr }
    Set-Content -LiteralPath $logPath -Value $text -Encoding UTF8

    return @{ code = $proc.ExitCode; out = $text; log = $logPath }
}

$selected = $gates
if ($Gate) {
    $selected = $gates | Where-Object { $_.n -like "*$Gate*" }
    if (-not $selected) {
        Write-Error "no gate matches '$Gate'"
        exit 2
    }
}

Write-Host "Milo gate run"
Write-Host "  repo : $repoRoot"
Write-Host "  logs : $LogDir"
Write-Host "  node : $(& node --version)"
Write-Host ''

$failed = @()
$i = 0
foreach ($g in $selected) {
    $i++
    $r = Invoke-Gate -Script $g.n -Argv $g.a
    $status = if ($r.code -eq 0) { 'PASS' } else { "FAIL($($r.code))" }
    Write-Host ("  [{0,2}/{1}] {2,-46} {3}" -f $i, $selected.Count, $g.n, $status)
    if ($r.code -ne 0) {
        $failed += $g.n
        if (-not $Quiet) {
            Write-Host ''
            Write-Host '  --- output -------------------------------------------------------'
            $r.out -split "`r?`n" | Select-Object -First 60 | ForEach-Object { Write-Host "  $_" }
            Write-Host '  -----------------------------------------------------------------------'
        }
    }
}

Write-Host ''
if ($failed.Count -eq 0) {
    Write-Host "All $($selected.Count) gate(s) passed."
    exit 0
}

Write-Host "FAILED ($($failed.Count)/$($selected.Count)):"
$failed | ForEach-Object { Write-Host "  - $_" }
Write-Host "Logs: $LogDir"
exit 1
