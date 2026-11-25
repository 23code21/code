@echo off
REM Retry the milo-core lib-test build until it succeeds or the
REM attempt budget runs out (17.10.2026).
REM
REM Why: the box is shared, `cargo test` loses the build lock over and
REM over, and the parallel session periodically lands a tree that does
REM not compile. Both are transient, so retrying beats re-issuing the
REM command by hand after every interruption.
REM
REM Usage: build-retry.cmd <logfile> [attempts]

setlocal EnableExtensions EnableDelayedExpansion
set LOG=%~1
if "%LOG%"=="" set LOG=docs\verification\build-retry.log
set N=%~2
if "%N%"=="" set N=12

cd /d C:\SYSTEME\MYLO
for /l %%i in (1,1,%N%) do (
  echo ==== attempt %%i/%N% !DATE! !TIME! ==== >> %LOG%
  cargo test -p milo-core --lib --locked --no-run >> %LOG% 2>&1
  if !ERRORLEVEL!==0 (
    echo BUILD_OK attempt %%i >> %LOG%
    exit /b 0
  )
  echo attempt %%i failed, waiting 90s >> %LOG%
  timeout /t 90 /nobreak >nul
)
echo BUILD_GAVE_UP >> %LOG%
exit /b 1