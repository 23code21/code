#!/usr/bin/env node
/*
 * batch-errorlevel-selftest (18.10.2026) - pins the batch bug that made
 * this lane report a green `cargo check` on a tree that does not
 * compile.
 *
 * The bug: inside `for /l %%i in (1,1,N) do ( ... )` the whole body is
 * parsed as ONE block before it runs, so `%ERRORLEVEL%` is substituted
 * with whatever it was *before* the loop - usually 0. The wrapper then
 * printed `CHECK_OK` for a command that had just exited 101 with 365
 * compiler errors. The fix is `setlocal EnableDelayedExpansion` plus
 * `!ERRORLEVEL!`.
 *
 * Why a selftest and not a comment: the failure mode is a *false
 * success*, which is the one thing a verification wrapper must never
 * produce, and a comment does not keep anyone from reintroducing it.
 *
 * The cases run a command that exits 7 and ask whether the wrapper
 * noticed. `exit 0` from the fixture means "the wrapper behaved".
 */
'use strict';

const fs = require('fs');
const os = require('os');
const path = require('path');
const { execFileSync } = require('child_process');

function tmpCmd(name, body) {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'errlevel-' + name + '-'));
  const p = path.join(dir, 'w.cmd');
  fs.writeFileSync(p, body);
  return p;
}

function run(cmdPath) {
  let out = '';
  try {
    out = execFileSync('cmd.exe', ['/c', cmdPath], { encoding: 'utf8' });
  } catch (e) {
    out = (e.stdout || '') + (e.stderr || '');
  }
  return out;
}

// The shape the wrappers used: one for-loop iteration, a failing command,
// and a verdict keyed on ERRORLEVEL.
function wrapper(setlocalLine, expansion) {
  return [
    '@echo off',
    setlocalLine,
    'for /l %%i in (1,1,1) do (',
    '  cmd /c exit /b 7',
    `  if ${expansion}==0 ( echo VERDICT_OK & exit /b 0 )`,
    '  echo VERDICT_FAIL',
    '  exit /b 0',
    ')',
  ].join('\r\n') + '\r\n';
}

const cases = [];

{
  // The bug as it was: must still mis-report, or the test proves nothing.
  const out = run(tmpCmd('old', wrapper('setlocal', '%ERRORLEVEL%')));
  cases.push({
    name: 'the old %ERRORLEVEL% form really does mis-report success',
    pass: /VERDICT_OK/.test(out) && !/VERDICT_FAIL/.test(out),
    detail: out.trim().replace(/\s+/g, ' '),
  });
}

{
  const out = run(
    tmpCmd('new', wrapper('setlocal EnableExtensions EnableDelayedExpansion', '!ERRORLEVEL!'))
  );
  cases.push({
    name: 'the fixed !ERRORLEVEL! form sees the failure',
    pass: /VERDICT_FAIL/.test(out) && !/VERDICT_OK/.test(out),
    detail: out.trim().replace(/\s+/g, ' '),
  });
}

{
  // And it must not invert the other way: a succeeding command is a pass.
  const body = [
    '@echo off',
    'setlocal EnableExtensions EnableDelayedExpansion',
    'for /l %%i in (1,1,1) do (',
    '  cmd /c exit /b 0',
    '  if !ERRORLEVEL!==0 ( echo VERDICT_OK & exit /b 0 )',
    '  echo VERDICT_FAIL',
    '  exit /b 0',
    ')',
  ].join('\r\n') + '\r\n';
  const out = run(tmpCmd('pass', body));
  cases.push({
    name: 'a succeeding command still reads as success',
    pass: /VERDICT_OK/.test(out) && !/VERDICT_FAIL/.test(out),
    detail: out.trim().replace(/\s+/g, ' '),
  });
}

// The wrappers in this directory must all carry the fixed form.
{
  const dir = path.join(__dirname);
  const wrappers = [
    'build-retry.cmd',
    'workspace-verify.cmd',
    'workspace-final.cmd',
    'check-core-private.cmd',
    'run-lib-suite.cmd',
  ];
  const bad = [];
  for (const w of wrappers) {
    const p = path.join(dir, w);
    if (!fs.existsSync(p)) { bad.push(w + ' (missing)'); continue; }
    const s = fs.readFileSync(p, 'utf8');
    if (!/EnableDelayedExpansion/.test(s)) bad.push(w + ' (no delayed expansion)');
    if (/%ERRORLEVEL%/.test(s)) bad.push(w + ' (still uses %ERRORLEVEL%)');
  }
  cases.push({
    name: 'every wrapper in this directory uses the fixed form',
    pass: bad.length === 0,
    detail: bad.length ? bad.join('; ') : 'all ' + wrappers.length + ' clean',
  });
}

let failed = 0;
for (const c of cases) {
  console.log((c.pass ? '  ok   ' : '  FAIL ') + c.name);
  if (c.detail) console.log('        ' + c.detail);
  if (!c.pass) failed++;
}
console.log(cases.length + ' cases, ' + failed + ' failed');
console.log(JSON.stringify({ selftest: true, cases: cases.length, failures: failed }));
process.exit(failed === 0 ? 0 : 1);