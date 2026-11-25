#!/usr/bin/env node
/*
 * contract-claims-check-selftest.js
 *
 * WHY THIS EXISTS
 * ---------------
 * The first version of this gate reported contract 10 as
 * "MEASURES CLOSED" - contradicting the hand measurement in MIN-78 that
 * documented it as open. The gate was wrong, not the document:
 *
 *     contract10Closed = firstQuestion >= 0 && firstRecord > firstQuestion;
 *
 * `firstRecord > firstQuestion` is true exactly when a return happens
 * BEFORE the first record, which is the FAILING condition. It was
 * labelled "closed".
 *
 * That is the fifth time in this pass that a boolean has been assembled
 * from a comparison whose direction was never checked against the
 * sentence it encodes (MIN-63 `armValue` presence-not-value; MIN-65
 * contract 13 keyed on a phrase rather than a name; MIN-72 a
 * hardcoded line index; MIN-79 a filename used as an attribute). Each
 * one printed a confident number. Only the cross-check against an
 * independent hand measurement caught it - so that check is now pinned.
 *
 * WHAT IT ASSERTS
 * ---------------
 * Five cases. Each supplies a synthetic tree and requires a specific
 * finding - or, for the baseline, the absence of one. The point is that
 * BOTH directions are exercised: a gate that can only report "open"
 * would pass today and fail the day someone fixes a contract.
 *
 * Exit 0 = every case behaved as declared. Exit 1 = at least one did not.
 */

'use strict';

const fs = require('fs');
const path = require('path');
const os = require('os');
const { execFileSync } = require('child_process');

const GATE = path.resolve(__dirname, 'contract-claims-check.js');
/*
 * A UNIQUE directory per run, not a fixed one.
 *
 * This file used `path.join(os.tmpdir(), 'milo-contract-claims-fixture')`
 * and removed it on entry. Two concurrent runs - a human running the
 * gate while the CI-shaped runner `run-handoff-gates.js` runs the whole
 * family, or two of the runner's own invocations overlapping - raced on
 * that path, and the loser failed with findings that belonged to the
 * winner's fixture.
 *
 * MIN-101 found and fixed exactly this shape in `executor-gate-paths-
 * selftest`, and proved the fix with four concurrent instances. This
 * file was missed: it is the only one of the seven selftests in the
 * handoff family that still used a fixed path.
 *
 * `mkdtempSync` makes the collision impossible rather than unlikely,
 * and it costs one line.
 */
const TMP = fs.mkdtempSync(path.join(os.tmpdir(), 'milo-contract-claims-'));

/* 16 numbered contracts, 1 and 10 among them. */
function contracts(count) {
  const out = ['// Design contract:'];
  for (let i = 1; i <= count; i++) out.push('//  ' + i + '. claim number ' + i + '.');
  return out.join('\n');
}

/*
 * `execute` satisfying the six re-derived HOLDING contracts, with an
 * opt-out per contract so each can be broken independently.
 *
 *   5  kill_switch::check() first        (killSwitchNotFirst)
 *   9  resolve_action() before authorize (authorizeFirst)
 *   11 lock_audit() recovers a poisoned guard (lockAuditPoisonTolerant)
 *   14 the passthrough arm yields (None, None) (passthroughReturnsErr)
 *   15 `call: ToolCall` by value         (callByReference)
 *   16 `pub result: ToolResult`          (resultNotToolResult)
 *
 * The DOC COMMENT that quotes the signature is emitted by build(), not
 * here. authorized_executor.rs:128 does the same, and the gate's first
 * version matched that quote instead of the function - so contracts 5,
 * 9 and 14 reported nonsense. Without a fixture containing the quote,
 * that defect comes straight back.
 */
function executorBody(opts) {
  const L = [];
  L.push('impl AuthorizedExecutor {');
  L.push(opts.callByReference
    ? '    pub async fn execute(&self, call: &ToolCall) -> Result<u32> {'
    : '    pub async fn execute(&self, call: ToolCall) -> Result<u32> {');
  /*
   * `questionFirst === false` is the shape in which contract 10 HOLDS:
   * a record call precedes the first `?`. It cannot simply be placed
   * before the kill-switch line, because that would also break
   * contract 5 (kill switch first) and turn one targeted case into two
   * findings. The fixture therefore drops the `?` from the
   * kill-switch statement instead - the call is still first, but the
   * first early return now happens later.
   */
  if (opts.killSwitchNotFirst) {
    L.push('        let first = self.something_else();');
    L.push('        crate::kill_switch::check().map_err(|e| e.to_string())?;');
  } else if (opts.questionFirst === false) {
    L.push('        crate::kill_switch::check().map_err(|e| e.to_string());');
    L.push('        self.record_refusal(&call, "early");');
  } else {
    L.push('        crate::kill_switch::check().map_err(|e| e.to_string())?;');
    L.push('        let marker = 1u32;');
  }
  if (opts.authorizeFirst) {
    L.push('        let _p = self.consumer.authorize(&call).await?;');
  }
  L.push('        let resolution = self.resolve_action(&call)?;');
  L.push('        match resolution {');
  L.push('            (ExecutorPolicy::ReadOnly, None) | (ExecutorPolicy::Strict, None) => {');
  L.push('                self.record_passthrough();');
  L.push(opts.passthroughReturnsErr ? '                return Err(ExecutorError::Refused { reason: "x".into() }.into());' : '                (None, None)');
  L.push('            }');
  L.push('            (ExecutorPolicy::Strict, Some(action)) => {');
  L.push('                let _p = self.consumer.authorize(&action).await?;');
  L.push('                (Some(_p), Some(String::new()))');
  L.push('            }');
  L.push('            _ => (None, None),');
  L.push('        };');
  /* Deliberately NOT named `record_*`: the gate locates the first
   * `record_*` call to measure contract 10, and a filler statement
   * that matched it would move the measurement without meaning to. */
  L.push('        self.finish();');
  L.push('        Ok(1)');
  L.push('    }');
  L.push('}');
  return L.join('\n');
}

/*
 * lock_audit in its poison-tolerant shape (contract 11 holds) ...
 */
function lockAuditOk() {
  return [
    '    fn lock_audit(&self) -> MutexGuard<\'_, ExecutorAudit> {',
    '        match self.audit.lock() {',
    '            Ok(g) => g,',
    '            Err(poisoned) => poisoned.into_inner(),',
    '        }',
    '    }',
  ].join('\n');
}

/*
 * ... and in the shape contract 11 forbids: one panicking caller
 * disables the executor for the rest of the process.
 */
function lockAuditNotTolerant() {
  return [
    '    fn lock_audit(&self) -> MutexGuard<\'_, ExecutorAudit> {',
    '        self.audit.lock().unwrap()',
    '    }',
  ].join('\n');
}

/* AuthorizedToolResult, with the field contract 16 names. */
function resultStruct(opts) {
  return [
    '#[derive(Debug)]',
    'pub struct AuthorizedToolResult {',
    '    pub call_label: &\'static str,',
    opts.resultNotToolResult ? '    pub result: u32,' : '    pub result: ToolResult,',
    '    pub elapsed_ms: u64,',
    '}',
  ].join('\n');
}

function build(opts) {
  opts = opts || {};
  /* `dir` lets a caller supply its own fixture root, which the
   * line-ending case needs: it builds the SAME content twice, once with
   * LF and once with CRLF, and the two runs must not share a directory
   * or the second build would overwrite the first. */
  const root = opts.dir || TMP;
  if (fs.existsSync(root)) fs.rmSync(root, { recursive: true, force: true });
  fs.mkdirSync(root, { recursive: true });
  const src = path.join(root, 'src');
  fs.mkdirSync(path.join(src, 'widget'), { recursive: true });

  const sigDoc = opts.callByReference
    ? '//     `pub async fn execute(&self, call: &ToolCall)` is the shape this fixture rejects.'
    : '//     `pub async fn execute(&self, call: ToolCall) -> Result<u32>`.';

  const parts = [executorBody(opts)];
  /* lock_audit lives in the same impl block. The poison-tolerant shape
   * is the default; `lockAuditPoisonTolerant` emits the `.unwrap()`
   * form instead, which is what contract 11 forbids. */
  if (opts.lockAuditPoisonTolerant) {
    parts.push(lockAuditNotTolerant());
  } else {
    parts.push(lockAuditOk());
  }

  const ae = [
    contracts(opts.contractCount === undefined ? 16 : opts.contractCount),
    '',
    sigDoc,
    '',
    resultStruct(opts),
    '',
    parts.join('\n'),
    '',
  ].join('\n');
  /* `crlf` writes the same content with CRLF endings. See the
   * LINE-ENDING INVARIANCE case below for why that needs pinning. */
  fs.writeFileSync(path.join(src, 'authorized_executor.rs'),
    opts.crlf ? ae.replace(/\n/g, '\r\n') : ae, 'utf8');

  /*
   * `withUnsafe` and `withUnsafeImpl` both write widget/thing.rs, so
   * they are composed into ONE file rather than racing on the path.
   *
   * `withUnsafeImpl` exists because the gate used to match only
   * `unsafe {` and silently missed `unsafe impl` - the two
   * `unsafe impl Send/Sync for JobHandle` marker impls in
   * crates/core/src/sandbox/windows.rs. Without a fixture in this form,
   * that gap could have come straight back.
   */
  if (opts.withUnsafe || opts.withUnsafeImpl) {
    const body = [];
    if (opts.withUnsafeImpl) {
      body.push('pub struct Handle(u32);');
      body.push('#[expect(unsafe_code, reason = "widget.send")]');
      body.push('unsafe impl Send for Handle {}');
    }
    if (opts.withUnsafe) {
      body.push('fn thing() -> u32 {');
      body.push('    #[expect(unsafe_code, reason = "widget.call")]');
      body.push('    let x = unsafe { 1 };');
      body.push('    x');
      body.push('}');
    }
    body.push('');
    fs.writeFileSync(path.join(src, 'widget', 'thing.rs'), body.join('\n'));
  }
  return src;
}

function run(src) {
  try {
    const out = execFileSync(process.execPath, [GATE], {
      env: Object.assign({}, process.env, { CONTRACT_CLAIMS_SRC: src }),
      encoding: 'utf8',
    });
    return { code: 0, out };
  } catch (e) {
    return { code: e.status, out: (e.stdout || '') + (e.stderr || '') };
  }
}

const results = [];
const check = (name, cond, detail) => results.push({ name, ok: !!cond, detail: detail || '' });

// The assertion is on the POSITIVE reading: contract 10 must print
// `measured CLOSED : false` AND appear as `open` in the declared list.
// An earlier version required that pattern to be ABSENT, which failed
// on a correct run - the test, not the gate.
{
  const r = run(build({ withUnsafe: true }));
  check('both claims open and declared -> no finding', r.code === 0 && /findings: 0/.test(r.out),
    'exit=' + r.code + '  ' + (r.out.match(/FINDING.*/) || [''])[0]);
  check('contract 10 is measured OPEN, not closed',
    /contract 10[\s\S]*?measured CLOSED\s+: false/.test(r.out) &&
    /10\s+open/.test(r.out),
    'measured=' + ((r.out.match(/contract 10[\s\S]*?measured CLOSED\s+: (\w+)/) || [, '?'])[1]) +
    '  declared=' + ((r.out.match(/10\s+(open|MEASURES CLOSED)/) || [, '?'])[1]));
}

// 2. An `unsafe impl` counts as an unsafe construct.
//
// The gap this pins: the gate's matcher was `/unsafe\s*\{/`, which saw
// 12 sites on the real tree while unsafe-site-cardinality-check.js saw
// 14. The two missing ones are `unsafe impl Send/Sync for JobHandle`.
//
// A fixture with only an `unsafe impl` must measure as NOT closed. If
// this case is ever removed, or the matcher narrowed back to `unsafe
// {`, it goes green on a fixture that should be red - which is exactly
// how the gap survived unnoticed in the first place.
{
  const r = run(build({ withUnsafeImpl: true }));
  const measured = (r.out.match(/annotated unsafe blocks\s+: (\d+)/) || [, '?'])[1];
  check('an annotated `unsafe impl` is counted (not missed as `unsafe {`-only)',
    measured === '1' && /contract 1[\s\S]*?measured CLOSED\s+: false/.test(r.out),
    'annotated unsafe blocks=' + measured + '  (expected 1, contract 1 still OPEN)');
}

// 3. Contract 1 fixed -> the declared list is stale.
{
  const r = run(build({ withUnsafe: false }));
  check('a fixed contract 1 is reported stale',
    r.code === 1 && /DECLARED CLAIM STALE/.test(r.out) && /contract 1/.test(r.out), 'exit=' + r.code);
  check('only contract 1 is stale when only it is fixed',
    (r.out.match(/DECLARED CLAIM STALE/g) || []).length === 1,
    'stale count=' + ((r.out.match(/DECLARED CLAIM STALE/g) || []).length));
}

// 3. Contract 10 fixed -> the declared list is stale.
{
  const r = run(build({ withUnsafe: true, questionFirst: false }));
  check('a fixed contract 10 is reported stale',
    r.code === 1 && /DECLARED CLAIM STALE/.test(r.out) && /contract 10/.test(r.out), 'exit=' + r.code);
}

// 4. A declared contract number no longer exists.
{
  const r = run(build({ withUnsafe: true, contractCount: 5 }));
  check('a declared contract that is gone is reported',
    r.code === 1 && /DECLARED CLAIM GONE/.test(r.out), 'exit=' + r.code);
}

// 5. The contract list grew past 16.
{
  const r = run(build({ withUnsafe: true, contractCount: 17 }));
  check('a grown contract list is reported',
    r.code === 1 && /CONTRACT LIST GREW/.test(r.out) && /17/.test(r.out), 'exit=' + r.code);
}

// 6. The real repository.
{
  let r;
  try {
    r = { code: 0, out: execFileSync(process.execPath, [GATE], { encoding: 'utf8' }) };
  } catch (e) {
    r = { code: e.status, out: (e.stdout || '') + (e.stderr || '') };
  }
  check('real repository is green', r.code === 0, 'exit=' + r.code +
    '  ' + (r.out.match(/FINDING.*/) || [''])[0]);
  /*
   * Was 12, is now 14.
   *
   * The gate used to match only `unsafe {`, so it missed the two
   * `unsafe impl Send/Sync for JobHandle` marker impls in
   * crates/core/src/sandbox/windows.rs:190 and :194. The disagreement
   * with unsafe-site-cardinality-check.js (which counted annotation
   * sites and said 14) is what surfaced it; both now say 14.
   *
   * This case is the one that noticed. A count pinned to a real tree
   * is worth exactly one thing: it fails when the tree or the method
   * changes. It did.
   */
  check('real repository measures 14 annotated unsafe constructs (12 blocks + 2 unsafe impl)',
    /annotated unsafe blocks\s+: 14/.test(r.out),
    'measured: ' + (r.out.match(/annotated unsafe blocks\s+: (\d+)/) || [, '?'])[1]);
}

// 7. The six re-derived HOLDING contracts hold on a fixture that
//    satisfies them, and contribute no findings of their own.
//
//    Without this, cases 8 could all "pass" because the gate never
//    reports anything - a broken matcher and an absent matcher look
//    identical from the outside.
{
  const r = run(build({ withUnsafe: true }));
  check('a fixture satisfying contracts 5/9/11/14/15/16 produces no holding-finding',
    !/CONTRACT NO LONGER HOLDS/.test(r.out) && !/DECLARED HOLDING GONE/.test(r.out),
    (r.out.match(/FINDING.*/) || [''])[0]);
  check('all six are printed as holding',
    (r.out.match(/holds\s/g) || []).length === 6,
    'holds count=' + ((r.out.match(/holds\s/g) || []).length));
}

/*
 * 8. Each of the six, broken one at a time.
 *
 * The gate reads a DECLARED_HOLDING list and re-measures each entry.
 * A declared-holding list that can never fail is decoration - it would
 * read as coverage while checking nothing. So every entry needs a
 * fixture in which it is false.
 *
 * The assertion is `exactly one` finding naming that contract: an
 * opt-out that took two contracts down with it would mean the
 * measurements are not independent, and that is worth catching.
 */
{
  const cases = [
    { n: 5,  opt: { killSwitchNotFirst: true },     what: 'a statement before kill_switch::check()' },
    { n: 9,  opt: { authorizeFirst: true },         what: 'authorize() before resolve_action()' },
    { n: 11, opt: { lockAuditPoisonTolerant: true }, what: 'lock_audit() that .unwrap()s a poisoned guard' },
    { n: 14, opt: { passthroughReturnsErr: true },   what: 'a passthrough arm that returns Err' },
    { n: 15, opt: { callByReference: true },        what: '`call: &ToolCall` by reference' },
    { n: 16, opt: { resultNotToolResult: true },    what: '`pub result: u32` instead of ToolResult' },
  ];
  for (const c of cases) {
    const r = run(build(Object.assign({ withUnsafe: true }, c.opt)));
    const found = r.out.match(/CONTRACT NO LONGER HOLDS\s+contract (\d+)/g) || [];
    check('contract ' + c.n + ' is reported when broken (' + c.what + ')',
      r.code === 1 && found.length === 1 && new RegExp('contract ' + c.n + '\\b').test(found[0]),
      'exit=' + r.code + '  findings=' + found.length +
      (found.length !== 1 ? '  ' + found.join(' | ') : ''));
  }
}

/*
 * 9. THE QUOTED-SIGNATURE PIN.
 *
 * authorized_executor.rs:128 quotes the exact signature of `execute`
 * inside a doc comment, 545 lines above the real one. The gate's first
 * version of bodyAfter() matched that quote, so the "body" it measured
 * began at line 129 and ran on past the end of the module - and
 * contracts 5, 9 and 14 all reported nonsense ("first statement: use
 * anyhow::{anyhow, Result};").
 *
 * Two assertions, because one is not enough:
 *
 *   a) the fixture really does contain the quote, so this case cannot
 *      pass by the fixture having silently lost its teeth; and
 *   b) with the quote present, the six still measure as holding.
 *
 * If the comment-skip is ever removed, (b) fails. If the fixture
 * stops quoting, (a) fails. Both must hold.
 */
{
  const src = build({ withUnsafe: true });
  const text = fs.readFileSync(path.join(src, 'authorized_executor.rs'), 'utf8');
  const quotes = (text.match(/^\/\/\s+`pub async fn execute\(/gm) || []).length;
  check('the fixture quotes the execute signature in a doc comment',
    quotes === 1, 'quoted signatures in the fixture: ' + quotes);

  const r = run(src);
  check('a doc comment quoting the signature does not redirect the measurement',
    r.code === 0 && (r.out.match(/holds\s/g) || []).length === 6,
    'exit=' + r.code + '  holds=' + ((r.out.match(/holds\s/g) || []).length) +
    '  ' + ((r.out.match(/first statement: \S+/) || [''])[0]));
}

/*
 * 10. On the REAL tree, contract 5's detail must name the real call.
 *
 * Case 9 pins the behaviour on a fixture. This pins the consequence on
 * the tree that actually has the quoted signature: the first statement
 * of the real `execute` is `kill_switch::check()`, not something from
 * line 129. If the gate ever regressed to matching the quote, this
 * detail would read `use anyhow::{anyhow, Result};` and fail here.
 */
{
  let r;
  try {
    r = { code: 0, out: execFileSync(process.execPath, [GATE], { encoding: 'utf8' }) };
  } catch (e) {
    r = { code: e.status, out: (e.stdout || '') + (e.stderr || '') };
  }
  check('the real repository re-derives 6 holding contracts',
    /re-derived HOLDING contracts \(6 of the 16 numbered\)/.test(r.out) &&
    (r.out.match(/holds\s/g) || []).length === 6,
    'exit=' + r.code + '  ' + (r.out.match(/re-derived HOLDING contracts \([^)]*\)/) || [''])[0]);
  check('on the real tree contract 5 measures the real first statement',
    /first statement: kill_switch::check\(\)/.test(r.out),
    (r.out.match(/\n\s+5\s+holds\s+(.*)/) || [, '(absent)'])[1]);
}

fs.rmSync(TMP, { recursive: true, force: true });

/*
 * LINE-ENDING INVARIANCE.
 *
 * MIN-119 proved this gate CRLF-invariant with a scratch probe and
 * MIN-120 recorded the gap: the proof did not live here, and a property
 * proven only by the tool it is applied to does not come along.
 *
 * The same fixture is built twice, once with LF and once with CRLF, in
 * two SEPARATE roots (see the `dir` option on build()). The verdict -
 * which contracts hold, which do not - must not depend on the endings.
 *
 * The fixture is the fully-correct one, so both runs are green with all
 * six contracts holding; a comparison between two red runs would be just
 * as blind as one between two green ones.
 */
{
  const lfDir = fs.mkdtempSync(path.join(os.tmpdir(), 'cc-lf-'));
  const crDir = fs.mkdtempSync(path.join(os.tmpdir(), 'cc-cr-'));
  /*
   * The verdict is the SET OF CONTRACTS and their state - not the
   * character offsets.
   *
   * The first version of this case compared whole rows including the
   * `resolve_action@263` style offsets, and failed. Those offsets are
   * positions in a FILE, and a CRLF file has two extra characters per
   * preceding line, so a larger offset under CRLF is not a different
   * verdict - it is the correct offset for a different file.
   *
   * Comparing positions across files with different line endings is
   * comparing two different things.
   */
  const verdict = r => JSON.stringify({
    code: r.code,
    findings: (r.out.match(/findings:\s*(\d+)/) || [, '-1'])[1],
    states: (r.out.match(/^\s+\d+\s+(holds|FAILS)\s+.*$/gm) || [])
      .map(s => { const m = /^\s+(\d+)\s+(holds|FAILS)/.exec(s); return m[1] + ':' + m[2]; })
      .sort(),
    detailKinds: (r.out.match(/FINDING\s+([A-Z ]+?)\s{2,}/g) || [])
      .map(s => s.replace(/\r/g, '').replace(/\s+/g, ' ').trim()).sort(),
  });
  const lf = run(build({ withUnsafe: true, dir: lfDir }));
  const cr = run(build({ withUnsafe: true, crlf: true, dir: crDir }));
  const a = verdict(lf), b = verdict(cr);

  check('CRLF line endings do not change which contracts hold',
    a === b && lf.code === cr.code,
    'LF ' + a.slice(0, 110) + '   identical: ' + (a === b));
  check('both runs actually measured the six contracts (not two empty reports)',
    (a.match(/holds/g) || []).length === 6,
    'holds count in the LF verdict: ' + ((a.match(/holds/g) || []).length));

  fs.rmSync(lfDir, { recursive: true, force: true });
  fs.rmSync(crDir, { recursive: true, force: true });
}

const bad = results.filter(r => !r.ok);
console.log('contract-claims-check-selftest');
console.log('  cases: ' + results.length + '   failed: ' + bad.length);
console.log('');
for (const r of results) {
  console.log('  ' + (r.ok ? 'ok  ' : 'FAIL') + '  ' + r.name + (r.ok ? '' : '   [' + r.detail + ']'));
}
console.log('');
process.exit(bad.length > 0 ? 1 : 0);