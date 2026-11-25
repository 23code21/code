@echo off
REM Workspace-wide verification, with retries (17.10.-18.10.2026).
REM
REM Why a wrapper: on this shared box `cargo` spends most of its life
REM blocked on the build lock, a run gets cut off when the harness
REM restarts, and the tree periodically does not compile because the
REM parallel session is mid-edit. None of that is a property of the
REM code under test, and all three make a single hand-issued command
REM useless. So: run it from a scheduled task, retry, and keep every
REM attempt in one log so "it failed" can be told apart from "it never
REM got to run".
REM
REM Usage: workspace-verify.cmd <logfile> [attempts]

setlocal EnableExtensions EnableDelayedExpansion
set LOG=%~1
if "%LOG%"=="" set LOG=docs\verification\workspace-verify.log
set N=%~2
if "%N%"=="" set N=8

cd /d C:\SYSTEME\MYLO
for /l %%i in (1,1,%N%) do (
  echo ==== attempt %%i/%N% !DATE! !TIME! ==== >> %LOG%
  cargo check --workspace --all-targets --locked >> %LOG% 2>&1
  if !ERRORLEVEL!==0 (
    echo CHECK_OK attempt %%i >> %LOG%
    exit /b 0
  )
  echo attempt %%i failed, waiting 120s >> %LOG%
  timeout /t 120 /nobreak >nul 2>&1
)
echo CHECK_GAVE_UP >> %LOG%
exit /b 1