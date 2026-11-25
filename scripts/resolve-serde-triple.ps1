# Resolve ONE mutually-consistent set of the serde-family artifacts.
#
# WHY THIS EXISTS
# ---------------
# `serde`, `serde_json` and `serde_core` each exist in `target\debug\deps` as
# several `-C metadata` variants that are all the SAME VERSION and differ only
# by feature set. Hand any crate one variant of each and rustc reports
#
#     there are multiple different versions of crate `serde_core` in the
#     dependency graph
#
# while printing the SAME registry path for both the "found" and the
# "expected" trait - so the diagnostic does not say which artifact is wrong,
# and `Cargo.lock` cannot help (it lists one version of each).
#
# Trying candidates against the real crate costs a ~10-minute full compile
# each. A PROBE CRATE costs about a second, and the answer is the same: if
# serde and serde_json agree on one serde_core, the probe compiles; if not,
# it does not. So brute-force the probe, then hand the winner to the real
# check.
#
# This is a harness limitation, not a repository defect. `cargo` resolves it
# trivially; it is only unreachable here because cargo cannot take its locks.

param(
    [string]$Deps = "$PSScriptRoot\..\target\debug\deps",
    [string]$Work = "$env:TEMP\probe"
)

$ErrorActionPreference = 'Stop'
New-Item -ItemType Directory -Force -Path $Work | Out-Null

$src = @'
#[derive(serde::Deserialize, serde::Serialize)]
pub struct P { pub a: u32 }
pub fn go() -> bool {
    let v: serde_json::Value = serde_json::from_str("{}").unwrap();
    let _ = serde_json::to_string(&P { a: 1 }).unwrap();
    v.is_object()
}
'@
$probe = Join-Path $Work 'probe.rs'
Set-Content -Path $probe -Value $src -Encoding utf8

function Variants([string]$name) {
    @(Get-ChildItem $Deps -Filter "lib$name-*.rmeta" -File |
      Sort-Object LastWriteTime | ForEach-Object { $_.FullName })
}

$serde      = Variants 'serde'
$serdeJson  = Variants 'serde_json'
$serdeCore  = Variants 'serde_core'
Write-Host "candidates: serde=$($serde.Count) serde_json=$($serdeJson.Count) serde_core=$($serdeCore.Count)"

$env:CARGO_PKG_NAME = 'probe'
$env:CARGO_PKG_VERSION = '0.0.0'

$tried = 0
foreach ($sj in $serdeJson) {
    foreach ($s in $serde) {
        foreach ($sc in $serdeCore) {
            $tried++
            $out = Join-Path $Work 'out'
            New-Item -ItemType Directory -Force -Path $out | Out-Null
            $p = Start-Process -FilePath 'rustc' -NoNewWindow -Wait -PassThru `
                -ArgumentList @(
                    '--edition', '2021', '--crate-type', 'lib',
                    '--emit=metadata', '--out-dir', $out,
                    "-L", "dependency=$Deps",
                    '--extern', "serde=$s",
                    '--extern', "serde_json=$sj",
                    '--extern', "serde_core=$sc",
                    $probe
                ) -RedirectStandardOutput "$Work\o.txt" -RedirectStandardError "$Work\e.txt"
            if ($p.ExitCode -eq 0) {
                Write-Host ""
                Write-Host "CONSISTENT SET found after $tried attempts:"
                Write-Host "  serde       = $s"
                Write-Host "  serde_json  = $sj"
                Write-Host "  serde_core  = $sc"
                exit 0
            }
        }
    }
}
Write-Host ""
Write-Host "no consistent set found in $tried attempts."
exit 1