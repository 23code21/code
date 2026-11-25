@echo off
REM The last two workspace-level gaps, queued with retries (18.10.2026):
REM   1. cargo check --workspace --all-targets --locked
REM   2. cargo test  --workspace --doc --locked
REM
REM Both are still unproven for this lane even though the core lib suite
REM is green, because every cargo invocation spent the day queued behind
REM other sessions' builds. The core suite was obtained WITHOUT cargo (the
REM linked test binary needs no lock); these two cannot be, they need a
REM compile.
REM
REM Order matters: the check comes first because it is the cheaper of the
REM two and it is the one that would fail loudly on a compile error, which
REM would then be worth knowing before spending the doc-test build.
REM
REM Usage: workspace-final.cmd <logfile> [attempts]

setlocal EnableExtensions EnableDelayedExpansion
set LOG=%~1
if "%LOG%"=="" set LOG=docs\verification\workspace-final.log
set N=%~2
if "%N"=="" set N=10

cd /d C:\SYSTEME\MYLO

for /l %%i in (1,1,%N%) do (
  echo ==== check attempt %%i/%N% !DATE! !TIME! >> %LOG%
  cargo check --workspace --all-targets --locked >> %LOG% 2>&1
  if !ERRORLEVEL!==0 (
    echo CHECK_OK attempt %%i >> %LOG%
    goto :docs
  )
  echo check attempt %%i failed, waiting 60s >> %LOG%
  timeout /t 60 /nobreak >nul 2>&1
)

:docs
for /l %%i in (1,1,%N%) do (
  echo ==== doctest attempt %%i/%N% !DATE! !TIME! >> %LOG%
  cargo test --workspace --doc --locked >> %LOG% 2>&1
  if !ERRORLEVEL!==0 (
    echo DOCTEST_OK attempt %%i >> %LOG%
    exit /b 0
  )
  echo doctest attempt %%i failed, waiting 60s >> %LOG%
  timeout /t 60 /nobreak >nul 2>&1
)
echo BOTH_GAVE_UP >> %LOG%
exit /b 1