@echo off
REM Run the already-linked milo-core lib test binary, detached, with
REM retries (17.10.-18.10.2026).
REM
REM Two things force the wrapper. First, `cargo test` is unusable here:
REM the box is shared, a run spends most of its life blocked on the
REM build lock, and the harness kills interactive shells on restart.
REM The linked binary needs no lock. Second, the binary itself gets
REM interrupted - a run on 18.10. ended with 0xC000013A
REM (CTRL_C_EVENT) after 817 of ~6,100 tests, which is a console
REM control event reaching a process it had no business reaching.
REM So: scheduled task (outlives a restart) plus a retry loop, with an
REM attempt marker per run so "it failed" stays distinguishable from
REM "it never got to start".
REM
REM Usage: run-lib-suite.cmd <logfile> [attempts] [threads]
REM
REM Threads default to 1, not 2, and that default is a measured one:
REM a two-thread run on 18.10. died with "memory allocation of
REM 134217728 bytes failed" - the Argon2 KDF's 128 MiB request, the
REM known failure class on this 16 GB box when the suite is not alone
REM on the machine. One thread is slower and finishes.

setlocal EnableExtensions EnableDelayedExpansion
set LOG=%~1
if "%LOG%"=="" set LOG=docs\verification\lib-suite.log
set N=%~2
if "%N"=="" set N=6
set T=%~3
if "%T"=="" set T=1

cd /d C:\SYSTEME\MYLO
if exist "%LOG%" del "%LOG%"

for /f "delims=" %%b in ('dir /b /o-d target\debug\deps\milo_core-*.exe 2^>nul') do (
  set BIN=C:\SYSTEME\MYLO\target\debug\deps\%%b
  goto :have
)
:have
if not defined BIN (
  echo NO_BINARY > "%LOG%"
  exit /b 2
)

set CARGO_MANIFEST_DIR=C:\SYSTEME\MYLO\crates\core
set CARGO_PKG_NAME=milo-core
set CARGO_CRATE_NAME=milo_core

cd /d C:\SYSTEME\MYLO\crates\core

for /l %%i in (1,1,%N%) do (
  echo ==== attempt %%i/%N% !DATE! !TIME! > "C:\SYSTEME\MYLO\%LOG%"
  "%BIN%" --test-threads=%T% >> "C:\SYSTEME\MYLO\%LOG%" 2>&1
  echo ATTEMPT_%%i_EXIT:!ERRORLEVEL! >> "C:\SYSTEME\MYLO\%LOG%"
  findstr /C:"test result:" "C:\SYSTEME\MYLO\%LOG%" >nul && (
    echo SUITE_COMPLETE >> "C:\SYSTEME\MYLO\%LOG%"
    exit /b 0
  )
  echo attempt %%i did not finish, waiting 30s >> "C:\SYSTEME\MYLO\%LOG%"
  timeout /t 30 /nobreak >nul 2>&1
)
echo SUITE_NEVER_FINISHED >> "C:\SYSTEME\MYLO\%LOG%"
exit /b 1