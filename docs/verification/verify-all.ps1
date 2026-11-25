#Requires -Version 5.1
<#
.SYNOPSIS
  verify-all.ps1 - one verification pass over the whole repository, in one run.

.DESCRIPTION
  WHAT THIS IS. A single entry point that drives everything this repository
  can answer "is it still true?" about, and then prints ONE honest summary.
  It runs, in this order:

    1. the parse gate            (every Rust file in crates/ and apps/ parses)
    2. the parse gate's selftest (that gate can actually go red)
    3. the encoding gate         (no U+FFFD in the sources)
    4. the roster                (docs/verification/run-gates.js, 69 gates)
    5. the standalone harnesses  (rustc, no cargo: build + run)
    6. optionally, the cargo suites (only with -WithCargo)

  WHY THE ORDER. The cheap, global gates come first: a tree that does not
  parse cannot be meaningfully gated, and a gate that cannot speak cannot
  be believed. The roster runs after its own negative control, so "the
  roster is green" is never "the roster is silent".

  THE HONESTY RULES. This script never decides a step's verdict from an
  expectation. A step is green if and only if the process it started exited
  with code 0, and the script exits non-zero if any mandatory step was not
  green. The one documented exception is the roster's own handling of
  `check-c08-reachability.js`, which is EXPECTED to fail (it proves that
  C08 is unreachable, and a non-zero exit is the correct answer today).
  The roster treats that gate as green-while-non-zero, so this script
  treats the roster as green; and it NAMES that gate in the summary, so
  nobody reads it as a failure.

  NO CARGO BY DEFAULT. The cargo suites are optional and are never started
  without -WithCargo. Even with -WithCargo, the script first checks whether
  another build is running on this machine; if one is, it says so and skips
  the cargo suites instead of piling a second build onto a memory-limited
  box. Use -ForceCargo to override that check (know what you are doing).

  NO VCS. This repository is not a git repository and this script does not
  pretend otherwise.

.PARAMETER WithCargo
  Also run the three cargo suites (milo-core, milo-cli, milo-desktop).
  Off by default. Never started implicitly.

.PARAMETER ForceCargo
  Run the cargo suites even though another build is running on this
  machine. Off by default.

.PARAMETER FailFast
  Stop after the first red mandatory step. Off by default: the default
  run continues so that the report is complete, and every step that was
  started is listed in it.

.PARAMETER LogDir
  Where to write the full transcript. Default: %TEMP%\opencode\milo-verify-all

.EXAMPLE
  powershell -ExecutionPolicy Bypass -File docs\verification\verify-all.ps1

.EXAMPLE
  powershell -ExecutionPolicy Bypass -File docs\verification\verify-all.ps1 -WithCargo
#>
[CmdletBinding()]
param(
  [Alias('with-cargo', 'with_cargo')]
  [switch]$WithCargo,
  [Alias('force-cargo', 'force_cargo')]
  [switch]$ForceCargo,
  [Alias('fail-fast', 'fail_fast')]
  [switch]$FailFast,
  [string]$LogDir
)

$ErrorActionPreference = 'Stop'
Set-StrictMode -Version 2.0

# --------------------------------------------------------------------------
# paths
# --------------------------------------------------------------------------
$Root = (Resolve-Path (Join-Path $PSScriptRoot '..\..')).Path
$Ver = $PSScriptRoot
if (-not $LogDir) {
  $LogDir = Join-Path $env:TEMP 'opencode\milo-verify-all'
}
if (-not (Test-Path $LogDir)) { New-Item -ItemType Directory -Force -Path $LogDir | Out-Null }
$WorkDir = Join-Path $LogDir 'harness'
if (-not (Test-Path $WorkDir)) { New-Item -ItemType Directory -Force -Path $WorkDir | Out-Null }

$Stamp = (Get-Date).ToString('yyyyMMdd-HHmmss')
$LogFile = Join-Path $LogDir ("verify-all-$Stamp.log")

# --------------------------------------------------------------------------
# reporting helpers
# --------------------------------------------------------------------------
$script:Steps = New-Object System.Collections.ArrayList
$script:Transcript = New-Object System.Text.StringBuilder
$script:TranscriptFlushed = 0
$script:Halt = $false

function Write-Line {
  param([string]$Text = '', [string]$Color = '')
  if ($Color -and $Host.UI.SupportsVirtualTerminal) { Write-Host $Text -ForegroundColor $Color }
  else { Write-Host $Text }
  [void]$script:Transcript.AppendLine($Text)
}

# The log is written while the run goes on, not at the end. A script that
# dies half way must still leave a trace of what it had already proven.
function Flush-Transcript {
  try {
    $all = $script:Transcript.ToString()
    if ($all.Length -le $script:TranscriptFlushed) { return }
    $chunk = $all.Substring($script:TranscriptFlushed)
    [System.IO.File]::AppendAllText($LogFile, $chunk, (New-Object System.Text.UTF8Encoding($false)))
    $script:TranscriptFlushed = $all.Length
  } catch { }
}

function Write-Section {
  param([string]$Title)
  Write-Line ''
  Write-Line ('=' * 78) 'DarkGray'
  Write-Line $Title 'Cyan'
  Write-Line ('=' * 78) 'DarkGray'
}

function Get-FirstLine {
  param([string]$Text)
  if (-not $Text) { return '' }
  foreach ($line in ($Text -split "`r?`n")) {
    $t = $line.Trim()
    if ($t -ne '') { return $t }
  }
  return ''
}

# Status is derived from the EXIT CODE of the process, never from an
# expectation. 'skipped' means: a prerequisite of this step was red, so
# the step could not prove anything. That is NOT green.
function Add-Step {
  param(
    [string]$Name,
    [int]$Code,
    [double]$Seconds,
    [string]$Output,
    [string]$Kind = 'mandatory',
    [string]$Note = '',
    [string]$Status = ''
  )
  if (-not $Status) {
    if ($Code -eq 0) { $Status = 'green' }
    elseif ($Code -eq 125) { $Status = 'skipped' }
    else { $Status = 'red' }
  }
  $rec = [pscustomobject]@{
    Name = $Name
    Kind = $Kind
    Code = $Code
    Seconds = [math]::Round($Seconds, 1)
    Status = $Status
    FirstLine = (Get-FirstLine $Output)
    Note = $Note
    Output = $Output
  }
  [void]$script:Steps.Add($rec)
  return $rec
}

function Show-Step {
  param($Rec, [int]$Index, [int]$Total)
  $color = switch ($Rec.Status) { 'green' { 'Green' } 'skipped' { 'Yellow' } default { 'Red' } }
  $head = ('[{0,3}/{1,-3}] {2,-42} exit {3,-5} {4,7}s' -f $Index, $Total, $Rec.Name, $Rec.Code, $Rec.Seconds)
  Write-Line $head $color
  if ($Rec.Status -ne 'green') {
    if ($Rec.FirstLine) { Write-Line ('          reason: ' + $Rec.FirstLine) 'DarkYellow' }
    if ($Rec.Note) { Write-Line ('          note  : ' + $Rec.Note) 'DarkYellow' }
  } elseif ($Rec.Note) {
    Write-Line ('          note  : ' + $Rec.Note) 'DarkGray'
  }
  # The console line goes into the log first, the step's full output
  # right after it. A log that interleaves the two is a log nobody reads.
  Flush-Transcript
  try {
    $detail = ('===== ' + $Rec.Name + '  exit=' + $Rec.Code + '  ' + $Rec.Seconds + 's  ' + $Rec.Status + '  (' + $Rec.Kind + ')') + "`r`n"
    if ($Rec.Note) { $detail += ('note: ' + $Rec.Note) + "`r`n" }
    $detail += $Rec.Output + "`r`n`r`n"
    [System.IO.File]::AppendAllText($LogFile, $detail, (New-Object System.Text.UTF8Encoding($false)))
  } catch { }
  # -FailFast: the first red mandatory step stops the run. The step that
  # failed is already in the report; the steps after it are simply not
  # started, and the report says so.
  if ($FailFast -and $Rec.Status -eq 'red' -and $Rec.Kind -eq 'mandatory') {
    $script:Halt = $true
    Write-Line '          halted: -FailFast, the first red mandatory step stops the run' 'DarkYellow'
  }
}

# --------------------------------------------------------------------------
# process runner
#
# Everything goes through this one function, so every step in the report
# carries the real exit code of the process it started. A process that the
# OS killed reports a negative exit code; that is reported as such and
# never as "green".
# --------------------------------------------------------------------------
function Quote-NativeArg {
  param([string]$Value)
  if ($null -eq $Value) { return '""' }
  if ($Value -notmatch '[\s"]') { return $Value }
  $sb = New-Object System.Text.StringBuilder
  [void]$sb.Append('"')
  $backslashes = 0
  foreach ($ch in $Value.ToCharArray()) {
    if ($ch -eq '\') { $backslashes++ }
    elseif ($ch -eq '"') {
      [void]$sb.Append('\', ($backslashes * 2) + 1)
      [void]$sb.Append('"')
      $backslashes = 0
    }
    else {
      if ($backslashes -gt 0) { [void]$sb.Append('\', $backslashes); $backslashes = 0 }
      [void]$sb.Append($ch)
    }
  }
  if ($backslashes -gt 0) { [void]$sb.Append('\', $backslashes * 2) }
  [void]$sb.Append('"')
  return $sb.ToString()
}

function Invoke-Native {
  param(
    [string]$File,
    [string[]]$Arguments = @(),
    [string]$WorkingDirectory = $Root,
    [hashtable]$EnvVars = $null,
    [int]$TimeoutSec = 0
  )
  $psi = New-Object System.Diagnostics.ProcessStartInfo
  $psi.FileName = $File
  $psi.Arguments = (($Arguments | ForEach-Object { Quote-NativeArg $_ }) -join ' ')
  $psi.UseShellExecute = $false
  $psi.RedirectStandardOutput = $true
  $psi.RedirectStandardError = $true
  $psi.CreateNoWindow = $true
  if ($WorkingDirectory) { $psi.WorkingDirectory = $WorkingDirectory }
  if ($EnvVars) {
    foreach ($k in $EnvVars.Keys) { $psi.EnvironmentVariables[$k] = [string]$EnvVars[$k] }
  }
  $proc = New-Object System.Diagnostics.Process
  $proc.StartInfo = $psi
  $sw = [System.Diagnostics.Stopwatch]::StartNew()
  try { [void]$proc.Start() } catch {
    $sw.Stop()
    return @{ Code = 127; Out = ('could not start ' + $File + ': ' + $_.Exception.Message); Seconds = $sw.Elapsed.TotalSeconds; TimedOut = $false }
  }
  $tOut = $proc.StandardOutput.ReadToEndAsync()
  $tErr = $proc.StandardError.ReadToEndAsync()
  $timedOut = $false
  if ($TimeoutSec -gt 0) {
    if (-not $proc.WaitForExit($TimeoutSec * 1000)) {
      $timedOut = $true
      try { $proc.Kill() } catch { }
    }
  } else { $proc.WaitForExit() }
  $sw.Stop()
  $stdout = ''; $stderr = ''
  try { $stdout = $tOut.Result } catch { }
  try { $stderr = $tErr.Result } catch { }
  $code = -1
  if (-not $timedOut) { try { $code = $proc.ExitCode } catch { $code = -1 } }
  return @{ Code = $code; Out = ($stdout + $stderr); Seconds = $sw.Elapsed.TotalSeconds; TimedOut = $timedOut }
}

function Get-ToolPath {
  param([string]$Name)
  $cmd = Get-Command $Name -ErrorAction SilentlyContinue
  if ($cmd) { return $cmd.Source }
  return $null
}

# --------------------------------------------------------------------------
# the gate steps
# --------------------------------------------------------------------------
$script:StepIndex = 0
$script:TotalSteps = 0

function Invoke-Gate {
  param(
    [string]$Name,
    [string]$Tool,
    [string[]]$Arguments,
    [string]$Kind = 'mandatory',
    [string]$Note = '',
    [int]$TimeoutSec = 0
  )
  if ($script:Halt) { return $null }
  $script:StepIndex++
  $exe = Get-ToolPath $Tool
  if (-not $exe) {
    $rec = Add-Step -Name $Name -Code 127 -Seconds 0 -Output ("$Tool is not on PATH") -Kind $Kind -Note "$Tool not found"
    Show-Step $rec $script:StepIndex $script:TotalSteps
    return $rec
  }
  $r = Invoke-Native -File $exe -Arguments $Arguments -WorkingDirectory $Root -TimeoutSec $TimeoutSec
  $note = $Note
  if ($r.TimedOut) { $note = ($note + ' | timed out after ' + $TimeoutSec + 's').Trim(' ', '|') }
  if ($r.Code -lt 0) { $note = ($note + ' | the OS ended the process (exit ' + $r.Code + ') - not a green').Trim(' ', '|') }
  $rec = Add-Step -Name $Name -Code $r.Code -Seconds $r.Seconds -Output $r.Out -Kind $Kind -Note $note
  Show-Step $rec $script:StepIndex $script:TotalSteps
  return $rec
}

# --------------------------------------------------------------------------
# the standalone harnesses (rustc, no cargo)
#
# The harnesses are compiled against the rlibs that other lanes' builds
# already left behind, so this whole section needs no cargo and no build
# lock. The dependency directory is chosen per harness and the choice is
# printed, because "which rlib did this proof run against" is part of the
# claim.
# --------------------------------------------------------------------------

# Dependency directories, in the order they are tried. One directory at a
# time: a directory that holds several builds of the same crate holds
# several mutually incompatible versions of it, and mixing the newest of
# one with the newest of another produces "multiple different versions of
# crate" errors that look like source errors.
#
# The order matches the order the other standalone builders in this
# directory use (`build-memory-harness.js`, `build-registry-wire-harness.js`),
# so every harness in this repository is built against the same lane.
$DepDirSets = @(
  (Join-Path $Root 'target-verify\debug\deps'),
  (Join-Path $Root 'target-i2pr\debug\deps'),
  (Join-Path $Root 'target\debug\deps')
)

# A build that is running RIGHT NOW may be writing an rlib while we read
# it. Rlibs younger than this are skipped: an unfinished rlib is a broken
# proof, and a broken proof must not be reported as a green one.
$FreshSeconds = 45

function Get-RlibCandidates {
  param([string]$Crate, [string]$Dir)
  if (-not (Test-Path $Dir)) { return @() }
  $now = Get-Date
  $all = @(Get-ChildItem $Dir -Filter ("lib" + $Crate + "-*.rlib") -ErrorAction SilentlyContinue |
    Sort-Object LastWriteTime -Descending)
  $out = @()
  foreach ($f in $all) {
    if (($now - $f.LastWriteTime).TotalSeconds -lt $FreshSeconds) { continue }
    $out += $f.FullName
  }
  return $out
}

# Two ways to pick one rlib per crate out of a directory:
#   'newest'  - the newest one that is not currently being written
#   'aligned' - the one whose build time is closest to the newest serde
#               rlib in the same directory. Two crates that were compiled
#               in the same cargo invocation belong together; two crates
#               from different invocations do not, even when both are
#               "the newest".
function Resolve-Externs {
  param([string[]]$Crates, [string]$Dir, [string]$Mode, [int]$Depth)
  $pick = @{}
  $reference = $null
  if ($Mode -eq 'aligned' -and ($Crates -contains 'serde')) {
    $s = @(Get-RlibCandidates 'serde' $Dir)
    if ($s.Count -gt 0) { $reference = (Get-Item $s[0]).LastWriteTime }
  }
  foreach ($c in $Crates) {
    $cands = @(Get-RlibCandidates $c $Dir)
    if ($cands.Count -eq 0) { return $null }
    if ($Mode -eq 'aligned' -and $reference) {
      $best = $null; $bestDelta = [double]::MaxValue
      foreach ($p in $cands) {
        $delta = [math]::Abs(((Get-Item $p).LastWriteTime - $reference).TotalSeconds)
        if ($delta -lt $bestDelta) { $bestDelta = $delta; $best = $p }
      }
      $pick[$c] = $best
    } else {
      $idx = [math]::Min($Depth, $cands.Count - 1)
      $pick[$c] = $cands[$idx]
    }
  }
  return $pick
}

function Invoke-Harness {
  param(
    [string]$Name,
    [string]$SourceRel,
    [string]$Generator = '',
    [string[]]$Crates = @(),
    [string[]]$RustcMode = @(),
    [string[]]$RunArgs = @(),
    [string]$Note = ''
  )

  # ---- 1. the generator (optional) ---------------------------------------
  if ($script:Halt) { return }
  if ($Generator) {
    $g = Invoke-Gate -Name ("harness/" + $Name + "/generate") -Tool 'node' `
      -Arguments @((Join-Path $Ver $Generator)) -Note $Generator
    if ($g.Status -ne 'green') {
      foreach ($part in @('build', 'run')) {
        $script:StepIndex++
        $rec = Add-Step -Name ("harness/" + $Name + "/" + $part) -Code 125 -Seconds 0 `
          -Output ('the generator ' + $Generator + ' failed (exit ' + $g.Code + '), so this step could not run') `
          -Note 'skipped: a prerequisite was red'
        Show-Step $rec $script:StepIndex $script:TotalSteps
      }
      return
    }
  }

  # ---- 2. the build ------------------------------------------------------
  $src = Join-Path $Root $SourceRel
  if (-not (Test-Path $src)) {
    $script:StepIndex++
    $rec = Add-Step -Name ("harness/" + $Name + "/build") -Code 127 -Seconds 0 `
      -Output ("source not found: " + $SourceRel) -Note 'the harness source is missing'
    Show-Step $rec $script:StepIndex $script:TotalSteps
    return
  }

  $exe = Join-Path $WorkDir (($Name -replace '[^A-Za-z0-9_.-]', '_') + '.exe')
  $rustc = Get-ToolPath 'rustc'
  if (-not $rustc) {
    $script:StepIndex++
    $rec = Add-Step -Name ("harness/" + $Name + "/build") -Code 127 -Seconds 0 `
      -Output 'rustc is not on PATH' -Note 'rustc not found'
    Show-Step $rec $script:StepIndex $script:TotalSteps
    return
  }

  $buildCode = 127
  $buildOut = ''
  $buildSec = 0
  $buildNote = ''
  $usedCrates = @($Crates)
  $usedDir = ''
  $usedMode = ''

  $dirSets = @($DepDirSets)
  $modes = @(
    @{ mode = 'newest'; depth = 0 },
    @{ mode = 'aligned'; depth = 0 },
    @{ mode = 'newest'; depth = 1 }
  )

  $attempts = 0
  foreach ($dir in $dirSets) {
    if (-not (Test-Path $dir)) { continue }
    foreach ($m in $modes) {
      $pick = Resolve-Externs -Crates $usedCrates -Dir $dir -Mode $m.mode -Depth $m.depth
      if ($null -eq $pick) { continue }
      $rustcArgs = @('--edition', '2021') + $RustcMode + @($src)
      foreach ($c in $usedCrates) {
        $rustcArgs += '--extern'
        $rustcArgs += ($c + '=' + $pick[$c])
      }
      $rustcArgs += '-L'
      $rustcArgs += ('dependency=' + $dir)
      $rustcArgs += '-o'
      $rustcArgs += $exe
      $r = Invoke-Native -File $rustc -Arguments $rustcArgs -WorkingDirectory $Root
      $attempts++
      $buildCode = $r.Code; $buildOut = $r.Out; $buildSec = $r.Seconds
      $usedDir = $dir; $usedMode = $m.mode
      if ($r.Code -eq 0) { break }
      # rustc says which crate it could not find. Add it and try again -
      # the harness list below is a floor, not a ceiling.
      $miss = [regex]::Match($r.Out, "(?:can't find crate for|cannot find module or crate|undeclared crate or module)\s*``([A-Za-z0-9_]+)``")
      if ($miss.Success -and ($usedCrates -notcontains $miss.Groups[1].Value)) {
        $usedCrates += $miss.Groups[1].Value
        $attempts--
        continue
      }
    }
    if ($buildCode -eq 0) { break }
  }
  if ($buildCode -eq 0) {
    $buildNote = 'compiled against ' + $usedDir + ' (' + $usedMode + ' pick)'
  } else {
    $buildNote = 'rustc exit ' + $buildCode + ' after ' + $attempts + ' attempt(s)'
  }

  $script:StepIndex++
  $brec = Add-Step -Name ("harness/" + $Name + "/build") -Code $buildCode -Seconds $buildSec `
    -Output $buildOut -Note $buildNote
  Show-Step $brec $script:StepIndex $script:TotalSteps

  if ($buildCode -ne 0) {
    $script:StepIndex++
    $rec = Add-Step -Name ("harness/" + $Name + "/run") -Code 125 -Seconds 0 `
      -Output ('the harness did not compile (rustc exit ' + $buildCode + '), so it could not run') `
      -Note 'skipped: the build was red'
    Show-Step $rec $script:StepIndex $script:TotalSteps
    return
  }

  # ---- 3. the run --------------------------------------------------------
  $script:StepIndex++
  $rr = Invoke-Native -File $exe -Arguments $RunArgs -WorkingDirectory $Root
  $runNote = $Note
  if ($rr.Code -lt 0) { $runNote = ($runNote + ' | the OS ended the process (exit ' + $rr.Code + ') - not a green').Trim(' ', '|') }
  $rec = Add-Step -Name ("harness/" + $Name + "/run") -Code $rr.Code -Seconds $rr.Seconds -Output $rr.Out -Note $runNote
  Show-Step $rec $script:StepIndex $script:TotalSteps
}

# ==========================================================================
# THE RUN
# ==========================================================================
Write-Section ('milo verify-all - started ' + (Get-Date).ToString('yyyy-MM-dd HH:mm:ss'))
Write-Line ('repo      : ' + $Root)
Write-Line ('log       : ' + $LogFile)
Write-Line ('cargo     : ' + $(if ($WithCargo) { 'requested (-WithCargo)' } else { 'NOT requested - the default run uses no cargo at all' }))
Write-Line 'mode      : every step is judged by the EXIT CODE of the process it started.'
Write-Line '            the only expected non-zero is inside the roster and is named in the summary.'

$script:TotalSteps = 31
if ($WithCargo) { $script:TotalSteps += 4 } else { $script:TotalSteps += 1 }

# ---- 1. the parse gate ---------------------------------------------------
Write-Section '1. the parse gate'
Invoke-Gate -Name 'parse-gate' -Tool 'node' -Arguments @((Join-Path $Ver 'check-rust-parses.js')) `
  -Note 'every Rust file under crates/ and apps/ must parse' | Out-Null

# ---- 2. the parse gate's negative control --------------------------------
Write-Section '2. the parse gate selftest (the gate can actually go red)'
Invoke-Gate -Name 'parse-selftest' -Tool 'node' -Arguments @((Join-Path $Ver 'check-rust-parses-selftest.js')) `
  -Note 'a gate that has only ever been green has shown that it can stay quiet, not that it can speak' | Out-Null

# ---- 3. the encoding gate ------------------------------------------------
Write-Section '3. the encoding gate'
Invoke-Gate -Name 'encoding-gate' -Tool 'node' -Arguments @((Join-Path $Ver 'encoding-check.js')) `
  -Note 'no U+FFFD in the sources' | Out-Null

# ---- 4. the roster -------------------------------------------------------
Write-Section '4. the roster (docs/verification/run-gates.js)'
$expectedGates = @()
$rosterSummary = ''
$roster = Invoke-Gate -Name 'roster' -Tool 'node' -Arguments @((Join-Path $Ver 'run-gates.js')) `
  -Note 'the roster counts its own expected non-zero gate as green-while-non-zero'

# The roster prints the gates that are expected to be non-zero. They are
# named here so that nobody reads them as a failure.
if ($roster) {
  foreach ($line in ($roster.Output -split "`r?`n")) {
    if ($line -match '^(gates run:.*expected non-zero:.*)$') { $rosterSummary = $Matches[1] }
    if ($line -match '^EXPECTED\s+(\S+)') { $expectedGates += $Matches[1] }
  }
}

# ---- 5. the standalone harnesses -----------------------------------------
Write-Section '5. the standalone harnesses (rustc, no cargo)'
Write-Line 'each harness is compiled against rlibs that already exist in a target directory.'
Write-Line 'no cargo, no build lock, no workspace - that is the whole point of them.' 'DarkGray'

Invoke-Harness -Name 'command-registry' -SourceRel 'docs\verification\command-registry-harness-main.rs' `
  -Crates @('serde', 'serde_json') -RustcMode @('--test') -RunArgs @('--test-threads=1') `
  -Note 'the canonical command registry, compiled from the shipped source'

Invoke-Harness -Name 'command-registry-count' -SourceRel 'docs\verification\command-registry-harness-main.rs' `
  -Crates @('serde', 'serde_json') -RustcMode @('--cfg', 'count_main') `
  -Note 'the partition of the registry, printed from entries() and not from a prose count'

Invoke-Harness -Name 'simulate-core' -SourceRel 'docs\verification\simulate-core-harness-main.rs' `
  -Crates @('serde', 'serde_json', 'anyhow', 'sha2', 'tokio', 'tracing', 'toml', 'tempfile', 'git2', 'hex') `
  -Note 'the core half of /simulate: bounded.rs, test_graph.rs and test_impact.rs, compiled real'

Invoke-Harness -Name 'simulate-renderer' -SourceRel 'docs\verification\simulate-renderer-harness-main.rs' `
  -Generator 'build-simulate-renderer-harness.js' `
  -Crates @('serde', 'serde_json', 'anyhow', 'sha2', 'tokio', 'tracing', 'toml', 'git2', 'hex') `
  -Note 'the desktop half of /simulate, sliced verbatim out of the shipped main.rs'

Invoke-Harness -Name 'replay-renderer' -SourceRel 'docs\verification\replay-renderer-harness-main.rs' `
  -Generator 'build-replay-renderer-harness.js' `
  -Crates @('serde', 'serde_json', 'anyhow') `
  -Note 'the desktop half of /replay, sliced verbatim out of the shipped main.rs'

Invoke-Harness -Name 'export-renderer' -SourceRel 'docs\verification\export-renderer-harness-main.rs' `
  -Generator 'build-export-renderer-harness.js' `
  -Crates @('serde', 'serde_json', 'anyhow', 'sha2', 'tokio', 'hex') `
  -Note 'the desktop half of /export, sliced verbatim out of the shipped main.rs'

Invoke-Harness -Name 'compare-renderer' -SourceRel 'docs\verification\compare-renderer-harness-main.rs' `
  -Generator 'build-compare-renderer-harness.js' `
  -Crates @('serde', 'serde_json', 'anyhow', 'sha2', 'tokio', 'hex') `
  -Note 'the desktop half of /compare, sliced verbatim out of the shipped main.rs'

Invoke-Harness -Name 'renderer' -SourceRel 'docs\verification\renderer-harness-main.rs' `
  -Note 'the search/audit renderer arithmetic (caps, marker survival, redaction call sites)'

Invoke-Harness -Name 'ledger-parity' -SourceRel 'target-milo-studio\ledger-parity-harness.rs' `
  -Generator 'build-ledger-parity.js' -RustcMode @('--test') `
  -Note 'the SQL state lists against the predicates that decide the money'

Invoke-Harness -Name 'memory' -SourceRel 'docs\verification\memory-harness-main.rs' `
  -Crates @('anyhow', 'serde', 'serde_json', 'sha2', 'tokio', 'tracing', 'hex', 'tempfile') `
  -Note 'the core memory store: what it writes, what it reloads, and what it refuses'

Invoke-Harness -Name 'registry-wire' -SourceRel 'docs\verification\registry-wire-harness-main.rs' `
  -Crates @('serde', 'serde_json') `
  -Note 'the wire form of the command registry, run over the real front end'

# ---- 5b. is there a harness this script does not drive? --------------------
#
# The tree grows while this script is written: another session added two
# harnesses in the middle of this one. A harness that nobody drives is a
# harness nobody trusts, so the gap is named instead of ignored.
Write-Section '5b. harnesses in this directory that this script does not drive'
$driven = @(
  'command-registry-harness-main.rs',
  'compare-renderer-harness-main.rs',
  'export-renderer-harness-main.rs',
  'memory-harness-main.rs',
  'registry-wire-harness-main.rs',
  'renderer-harness-main.rs',
  'replay-renderer-harness-main.rs',
  'simulate-core-harness-main.rs',
  'simulate-renderer-harness-main.rs'
)
# `ledger-parity-harness-main.rs` is a COPY of the file that
# `build-ledger-parity.js` writes into target-milo-studio/. The fresh
# copy is the one that was compiled above; this copy is stale by
# construction and must not be compiled in its place.
$excluded = @{
  'ledger-parity-harness-main.rs' = 'a copy of target-milo-studio\ledger-parity-harness.rs - the FRESH copy was compiled, not this one'
}
$notDriven = @(Get-ChildItem $Ver -Filter '*-harness-main.rs' -ErrorAction SilentlyContinue |
  ForEach-Object { $_.Name } | Where-Object { $driven -notcontains $_ })
if ($notDriven.Count -eq 0) {
  Write-Line 'every *-harness-main.rs in this directory is driven by this script' 'Green'
} else {
  foreach ($f in $notDriven) {
    if ($excluded.ContainsKey($f)) {
      Write-Line ('  * ' + $f + '  -  deliberately not driven: ' + $excluded[$f]) 'Yellow'
    } else {
      Write-Line ('  * ' + $f + '  -  NOT driven by this script') 'Yellow'
    }
  }
  Write-Line '    a harness that this script does not drive proves nothing in this report.' 'Yellow'
}

# ---- 6. the cargo suites (optional) --------------------------------------
Write-Section '6. the cargo suites (optional)'
if ($script:Halt) {
  Write-Line 'halted by -FailFast: the cargo suites were not started' 'DarkYellow'
} elseif (-not $WithCargo) {
  $script:StepIndex++
  $rec = Add-Step -Name 'cargo/suites' -Code 125 -Seconds 0 `
    -Output 'the cargo suites were not requested' -Kind 'optional' `
    -Note 'skipped on purpose: the default run uses no cargo. Add -WithCargo to run them.'
  Show-Step $rec $script:StepIndex $script:TotalSteps
} else {
  # Another build on this machine means another agent's cargo is using
  # the target directory and the memory. A second cargo here does not
  # produce a second answer, it produces a stalled machine.
  $busy = @()
  try {
    $busy = @(Get-CimInstance Win32_Process -ErrorAction SilentlyContinue |
      Where-Object { $_.Name -match '^(cargo|rustc|cargo-clippy)' })
  } catch { }
  $busyNames = @($busy | ForEach-Object { $_.Name } | Sort-Object -Unique) -join ', '

  if ($busy.Count -gt 0 -and -not $ForceCargo) {
    $script:StepIndex++
    $rec = Add-Step -Name 'cargo/preflight' -Code 125 -Seconds 0 `
      -Output ('another build is running on this machine: ' + $busyNames + ' (' + $busy.Count + ' processes)') `
      -Kind 'optional' `
      -Note 'skipped on purpose: piling a second cargo onto a memory-limited box. Use -ForceCargo to override.'
    Show-Step $rec $script:StepIndex $script:TotalSteps
    foreach ($suite in @('milo-core', 'milo-cli', 'milo-desktop')) {
      $script:StepIndex++
      $rec = Add-Step -Name ('cargo/test-' + $suite) -Code 125 -Seconds 0 `
        -Output 'not started: the preflight found another build running' -Kind 'optional' `
        -Note 'skipped: a prerequisite was red'
      Show-Step $rec $script:StepIndex $script:TotalSteps
    }
  } else {
    $script:StepIndex++
    $rec = Add-Step -Name 'cargo/preflight' -Code 0 -Seconds 0 `
      -Output ('no other cargo/rustc process found' + $(if ($ForceCargo) { ' (overridden with -ForceCargo)' } else { '' })) `
      -Kind 'optional' -Note 'the machine was free'
    Show-Step $rec $script:StepIndex $script:TotalSteps

    $cargoEnv = @{
      CARGO_INCREMENTAL            = '0'
      CARGO_PROFILE_DEV_DEBUG      = '0'
      CARGO_PROFILE_TEST_DEBUG     = '0'
      CARGO_PROFILE_DEV_CODEGEN_UNITS  = '16'
      CARGO_PROFILE_TEST_CODEGEN_UNITS = '16'
    }
    foreach ($suite in @('milo-core', 'milo-cli', 'milo-desktop')) {
      $cargo = Get-ToolPath 'cargo'
      if (-not $cargo) {
        $script:StepIndex++
        $rec = Add-Step -Name ('cargo/test-' + $suite) -Code 127 -Seconds 0 -Output 'cargo is not on PATH' -Kind 'optional'
        Show-Step $rec $script:StepIndex $script:TotalSteps
        continue
      }
      $script:StepIndex++
      $cargoArgs = @('test', '-p', $suite, '--locked', '--offline', '-j1', '--', '--test-threads=1')
      $r = Invoke-Native -File $cargo -Arguments $cargoArgs -WorkingDirectory $Root -EnvVars $cargoEnv -TimeoutSec 14400
      $note = 'CARGO_INCREMENTAL=0, debug=0, codegen-units=16'
      $code = $r.Code
      # Exit -1 means the OS ended the process: the machine ran out of
      # memory, not that the suite failed. That is not a green, and it is
      # not a red finding either - so it is retried once and then
      # reported for what it is.
      if ($code -lt 0) {
        Write-Line ('          the OS ended cargo (exit ' + $code + '); retrying once' ) 'DarkYellow'
        $r2 = Invoke-Native -File $cargo -Arguments $cargoArgs -WorkingDirectory $Root -EnvVars $cargoEnv -TimeoutSec 14400
        $code = $r2.Code
        $r = $r2
        if ($code -lt 0) { $note = 'the OS ended the process again (exit ' + $code + ') - killed, not green' }
      }
      $rec = Add-Step -Name ('cargo/test-' + $suite) -Code $code -Seconds $r.Seconds -Output $r.Out -Kind 'optional' -Note $note
      Show-Step $rec $script:StepIndex $script:TotalSteps
    }
  }
}

# ==========================================================================
# THE REPORT
# ==========================================================================
Write-Section 'SUMMARY'

$all = @($script:Steps)
$green = @($all | Where-Object { $_.Status -eq 'green' })
$red = @($all | Where-Object { $_.Status -eq 'red' })
$skipped = @($all | Where-Object { $_.Status -eq 'skipped' })
$mandatory = @($all | Where-Object { $_.Kind -eq 'mandatory' })
$mandatoryBad = @($mandatory | Where-Object { $_.Status -ne 'green' })
$optionalRun = @($all | Where-Object { $_.Kind -eq 'optional' -and $_.Status -ne 'skipped' })
$optionalBad = @($optionalRun | Where-Object { $_.Status -ne 'green' })

Write-Line ('steps run   : ' + $all.Count)
Write-Line ('green       : ' + $green.Count)
Write-Line ('red         : ' + $red.Count)
Write-Line ('skipped     : ' + $skipped.Count + '   (a red prerequisite, or an optional suite that was not requested - NOT green)')
Write-Line ''
Write-Line ('mandatory   : ' + $mandatory.Count + ' steps, ' + ($mandatory.Count - $mandatoryBad.Count) + ' green, ' + $mandatoryBad.Count + ' not green')
if ($optionalRun.Count -gt 0) {
  Write-Line ('optional    : ' + $optionalRun.Count + ' steps requested, ' + ($optionalRun.Count - $optionalBad.Count) + ' green, ' + $optionalBad.Count + ' not green')
}

Write-Line ''
Write-Line 'EXPECTED NON-ZERO (a documented finding - NOT a failure):' 'Yellow'
if ($expectedGates.Count -gt 0) {
  foreach ($g in $expectedGates) {
    Write-Line ('  * ' + $g) 'Yellow'
  }
  Write-Line '  The roster proves this defect is still open: the gate exits non-zero on purpose.'
  Write-Line '  The roster counts it as green-while-non-zero, and so does this report.' 'Yellow'
  Write-Line '  If it ever exits ZERO, the defect may be fixed - the roster says so and turns red.' 'Yellow'
} else {
  Write-Line '  (the roster did not list one - check whether the C08 finding is still open)' 'Yellow'
}
if ($rosterSummary) { Write-Line ('  roster said: ' + $rosterSummary) 'DarkGray' }

if ($red.Count -gt 0) {
  Write-Line ''
  Write-Line 'RED STEPS:' 'Red'
  foreach ($s in $red) {
    Write-Line ('  ' + $s.Name + '  exit=' + $s.Code + '  (' + $s.Seconds + 's)') 'Red'
    if ($s.FirstLine) { Write-Line ('      ' + $s.FirstLine) 'DarkYellow' }
    if ($s.Note) { Write-Line ('      note: ' + $s.Note) 'DarkGray' }
  }
}
if ($skipped.Count -gt 0) {
  Write-Line ''
  Write-Line 'SKIPPED STEPS (not green - nothing was proven by them):' 'Yellow'
  foreach ($s in $skipped) {
    Write-Line ('  ' + $s.Name + '  ' + $s.Note) 'Yellow'
  }
}

$allGreen = ($mandatoryBad.Count -eq 0) -and ($optionalBad.Count -eq 0)
Write-Line ''
if ($allGreen -and $skipped.Count -eq 0) {
  Write-Line 'RESULT: all steps green' 'Green'
} elseif ($allGreen) {
  Write-Line ('RESULT: all mandatory steps green, ' + $skipped.Count + ' step(s) skipped (nothing was proven by them)') 'Green'
} else {
  Write-Line ('RESULT: NOT all green - ' + $mandatoryBad.Count + ' mandatory step(s) and ' + $optionalBad.Count + ' requested optional step(s) failed') 'Red'
}
if ($script:Halt) {
  Write-Line 'the run was stopped early by -FailFast; the steps after the red one were not started' 'Yellow'
}

# The full transcript goes to the log file, so a long red output can be
# read afterwards without scrolling.
Flush-Transcript
Write-Line ('full transcript: ' + $LogFile) 'DarkGray'
Flush-Transcript

if ($allGreen) { exit 0 } else { exit 1 }
