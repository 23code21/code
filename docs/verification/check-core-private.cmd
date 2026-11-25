@echo off
REM Type-check milo-core (lib + tests) in a PRIVATE target directory
REM (18.10.2026).
REM
REM Why a private target dir: the shared one is permanently locked by
REM other sessions - `cargo check --workspace --all-targets` sat in the
REM queue for four hours without starting. The build lock is per target
REM directory, so a private one needs no queue; only the package-cache
REM lock is shared, and that is held briefly during resolution.
REM
REM Why this exists at all: the hand-rolled extern list in
REM probe-compile.ps1 cannot work here (three coexisting `base64`
REM builds, and `rand_core` reachable only through `rand`), so the
REM cheap trick was abandoned. A real `cargo check` is the honest
REM fallback, and it fits: 37 GB free at the time of writing, and
REM `--emit=metadata` costs a fraction of a full build.
REM
REM Usage: check-core-private.cmd <logfile> [attempts]

setlocal EnableExtensions EnableDelayedExpansion
set LOG=%~1
if "%LOG%"=="" set LOG=docs\verification\check-core-private.log
set N=%~2
if "%N"=="" set N=4

cd /d C:\SYSTEME\MYLO
set CARGO_TARGET_DIR=C:\SYSTEME\MYLO\target-probe

for /l %%i in (1,1,%N%) do (
  echo ==== attempt %%i/%N% !DATE! !TIME! >> %LOG%
  cargo check -p milo-core --lib --tests --locked --offline >> %LOG% 2>&1
  if !ERRORLEVEL!==0 (
    echo CHECK_OK attempt %%i >> %LOG%
    exit /b 0
  )
  echo attempt %%i failed, waiting 60s >> %LOG%
  timeout /t 60 /nobreak >nul 2>&1
)
echo CHECK_GAVE_UP >> %LOG%
exit /b 1