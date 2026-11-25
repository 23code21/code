#!/usr/bin/env node
/*
 * executor-gate-paths-selftest.js
 *
 * WHY THIS EXISTS
 * ---------------
 * `executor-gate-paths.js` was written, run, and reported
 *
 *     findings: 0
 *
 * three separate times while the assertion underneath was not running
 * or was reading the wrong thing:
 *
 *   1. `is_destructive` was tested with `body.includes('ToolCall::' + v)`.
 *      Every one of the six variants appears in the match, so the
 *      presence test answered "6 of 6 covered" for a function whose
 *      whole point is that it covers none of them. It reported a POLICY
 *      SHIFT that did not exist.
 *   2. The receiver was read with an untrimmed `$` anchor. The common
 *      shape in this crate puts the receiver on its own line, so 54
 *      sites fell out of IDENTIFIED into UNRESOLVED - still "findings: 0",
 *      on a denominator that had quietly shrunk from 57 to 20.
 *   3. The header was a fixed 60-line window. The CORRECTION block added
 *      35 lines, the exhaustive-caller declaration fell outside the
 *      window, and the header-agreement assertion stopped executing.
 *      Findings: 0. Exit: 0. The check never ran.
 *
 * A gate that has only ever been seen green is not evidence. Each case
 * below builds a synthetic tree with ONE known defect and asserts that
 * the gate reports it, so "findings: 0" on the real tree means the
 * assertions ran rather than that they were skipped.
 *
 * WHAT IT ASSERTS
 * ---------------
 * Eight cases. Six inject a defect into a fixture tree and require the
 * corresponding FINDING; one requires the defect NOT to be reported
 * (the quoted-correction case, which is the fix for finding 3's twin);
 * one runs the gate against the real repository and requires exit 0.
 *
 * WHAT IT DELIBERATELY DOES NOT DO
 * --------------------------------
 * It does not compile the fixtures. The gate is textual by design, and
 * the fixtures only have to be structurally honest - balanced braces,
 * a real `#[cfg(test)] mod`, a real `ToolContext::new` binding.
 *
 * Exit 0 = every case behaved as declared. Exit 1 = at least one did not.
 */

'use strict';

const fs = require('fs');
const path = require('path');
const os = require('os');
const { execFileSync } = require('child_process');

const GATE = path.resolve(__dirname, 'executor-gate-paths.js');

/*
 * A per-RUN fixture directory, not a fixed one.
 *
 * This file originally used:
 *
 *     const TMP = path.join(os.tmpdir(), 'milo-exec-gate-fixture');
 *
 * and wiped that path before each case and again at the end. That is
 * fine when one process runs it and wrong when two do: the repository
 * has a second session that also runs gates, and on 18.10. this selftest
 * returned exit 1 in a batch run and exit 0 for three consecutive runs
 * immediately afterwards, with `authorized_executor.rs` unchanged
 * throughout. The explanation is the race - run A deletes the fixture
 * directory while run B is reading it.
 *
 * `mkdtempSync` gives every run its own directory, so concurrency is a
 * non-issue. The five selftests written after MIN-84 already do this;
 * this one predated the discipline and was the last holdout.
 */
const TMP = fs.mkdtempSync(path.join(os.tmpdir(), 'milo-exec-gate-'));

/* ------------------------------------------------------------------ */
/* Fixture pieces                                                      */
/* ------------------------------------------------------------------ */

function toolsRs(mutateArms, mutateApproved) {
  const arms = mutateArms || [
    '// Deleting a symbol is a local mutation but not destructive.',
    'ToolCall::GitReset { .. } => true,',
    'ToolCall::WriteFile { .. }',
    '| ToolCall::GitStage { .. }',
    '| ToolCall::EditSymbol { .. }',
    '| ToolCall::AddAfterSymbol { .. }',
    '| ToolCall::DeleteSymbol { .. }',
    '| ToolCall::RenameIdentifier { .. } => false,',
  ].join('\n        ');

  const approved = mutateApproved || [
    '    pub async fn execute_approved(&self, call: ToolCall) -> u32 {',
    '        let _ = call;',
    '        0',
    '    }',
  ].join('\n');

  return [
    'pub struct ToolContext;',
    'impl ToolContext {',
    '    pub async fn execute(&self, call: ToolCall) -> u32 {',
    '        let _ = call;',
    '        self.execute_approved(call)',
    '    }',
    approved,
    '}',
    'pub fn is_destructive(call: &ToolCall) -> bool {',
    '    match call {',
    '        ' + arms,
    '    }',
    '}',
    '#[cfg(test)]',
    'mod tests {',
    '    #[tokio::test]',
    '    async fn fixture_test() {',
    '        let ctx = ToolContext::new();',
    '        let r = ctx.execute(call).await;',
    '        let _ = r;',
    '    }',
    '}',
    '',
  ].join('\n');
}

function authorizedExecutorRs(opts) {
  opts = opts || {};
  const claim = opts.assertClaim
    ? '// It is the **only** path that calls `ToolContext::execute`.\n'
    : '';
  const correction = opts.quotedClaim
    ? '// CORRECTION - the original text here read:\n' +
      '//     `AuthorizedExecutor::execute`. It is the **only** path that calls\n' +
      '//     `ToolContext::execute`.\n' +
      '// That sentence is false and was removed.\n'
    : '';
  const gateLine = opts.exhaustive
    ? '// Raw `ToolContext::{execute, execute_approved}` outside this list is a gate violation.\n'
    : '';
  const names = (opts.named || []).map(n => '// ' + n + '\n').join('');

  // Contract 13 goes inside the leading comment region: after the
  // names and the gate-violation line, still before the first code.
  let contract = '';
  if (opts.contract13 === 'wrong') {
    contract = '//  13. `ToolContext::execute` is the only execution primitive.\n';
  } else if (opts.contract13 === 'right') {
    contract = '//  13. `ToolContext::execute_approved` is the only execution primitive;\n';
  }

  return [
    '// Authorized Executor - the enforcement point.',
    '//',
    correction + claim,
    names + gateLine + contract,
    'use crate::tools::ToolContext;',
    'pub struct AuthorizedExecutor;',
    'impl AuthorizedExecutor {',
    '    pub async fn execute(&self, ctx: &ToolContext) -> u32 {',
    '        ctx.execute_approved(call)',
    '    }',
    '}',
    '',
  ].join('\n');
}

const LIB_RS = [
  '// CORRECTION 17.10.2026 - the original text here read: "only path".',
  '// That sentence is false and was removed.',
  '// `escape_suite` has one by design.',
  'pub mod authorized_executor;',
  '',
].join('\n');

function suiteRs() {
  return [
    'async fn env_probe() {',
    '    let ctx = ToolContext::new();',
    '    let r = ctx',
    '        .execute(ToolCall::RunCommand { cmd: "env".into() });',
    '    let _ = r;',
    '}',
    '',
  ].join('\n');
}

function buildFixture(opts) {
  opts = opts || {};
  if (fs.existsSync(TMP)) fs.rmSync(TMP, { recursive: true, force: true });
  const src = path.join(TMP, 'src');
  fs.mkdirSync(src, { recursive: true });
  fs.writeFileSync(path.join(src, 'tools.rs'), toolsRs(opts.mutateArms, opts.mutateApproved));
  fs.writeFileSync(path.join(src, 'authorized_executor.rs'), authorizedExecutorRs(opts.header || {}));
  fs.writeFileSync(path.join(src, 'lib.rs'), LIB_RS);
  if (!opts.omitSuite) fs.writeFileSync(path.join(src, 'escape_suite.rs'), suiteRs());
  if (opts.extra) fs.writeFileSync(path.join(src, opts.extra.name), opts.extra.body);
  return src;
}

function runGate(src) {
  try {
    const out = execFileSync(process.execPath, [GATE], {
      env: Object.assign({}, process.env, { EXEC_GATE_SRC: src }),
      encoding: 'utf8',
    });
    return { code: 0, out };
  } catch (e) {
    return { code: e.status, out: (e.stdout || '') + (e.stderr || '') };
  }
}

/* ------------------------------------------------------------------ */
/* Cases                                                               */
/* ------------------------------------------------------------------ */

const results = [];
function check(name, cond, detail) {
  results.push({ name, ok: !!cond, detail: detail || '' });
}

// 1. Baseline: only declared shapes present.
{
  const r = runGate(buildFixture({
    header: { exhaustive: true, named: ['escape_suite.rs', 'tools.rs'] },
  }));
  const undeclared = /UNDECLARED CALLER/.test(r.out);
  check('baseline clean fixture reports nothing', r.code === 0 && !undeclared,
    'exit=' + r.code + (undeclared ? '  UNDECLARED present' : ''));
}

// 2. A production caller in a file the table does not know.
{
  const r = runGate(buildFixture({
    header: { exhaustive: true, named: ['escape_suite.rs', 'tools.rs'] },
    extra: {
      name: 'sneaky.rs',
      body: 'async fn helper() {\n    let ctx = ToolContext::new();\n    let r = ctx.execute(call).await;\n    let _ = r;\n}\n',
    },
  }));
  check('undeclared production caller is reported',
    r.code === 1 && /UNDECLARED CALLER/.test(r.out) && /sneaky\.rs/.test(r.out),
    'exit=' + r.code);
}

// 3. The header asserts the retracted claim (this is the real defect).
{
  const r = runGate(buildFixture({
    header: { exhaustive: true, assertClaim: true, named: ['escape_suite.rs', 'tools.rs'] },
  }));
  check('asserted stale header is reported', r.code === 1 && /STALE CLAIM/.test(r.out), 'exit=' + r.code);
}

// 3b. The SECOND retracted claim: design contract 13 naming
//     `ToolContext::execute` as the only execution primitive.
//     The line must sit INSIDE the leading comment region, which ends
//     at the first code line - appending it to the end of the file
//     would put it outside the header and test nothing.
{
  const r = runGate(buildFixture({
    header: { exhaustive: true, named: ['escape_suite.rs', 'tools.rs'], contract13: 'wrong' },
  }));
  check('contract 13 naming the wrong primitive is reported',
    r.code === 1 && /STALE CLAIM/.test(r.out) && /execution primitive/.test(r.out), 'exit=' + r.code);
}

// 3c. The corrected wording names `execute_approved` and must NOT be
//     flagged, even though it contains the same words.
{
  const r = runGate(buildFixture({
    header: { exhaustive: true, named: ['escape_suite.rs', 'tools.rs'], contract13: 'right' },
  }));
  check('corrected contract naming execute_approved is not flagged', r.code === 0, 'exit=' + r.code);
}

// 4. The header QUOTES the retracted claim inside a CORRECTION. The fix
//    quotes it verbatim, so this must NOT be reported. A gate that flags
//    its own correction is as useless as one that misses the defect.
{
  const r = runGate(buildFixture({
    header: { exhaustive: true, quotedClaim: true, named: ['escape_suite.rs', 'tools.rs'] },
  }));
  check('quoted claim inside CORRECTION is not reported',
    r.code === 0 && !/STALE HEADER/.test(r.out), 'exit=' + r.code);
}

// 5. A declared-exhaustive header that omits a file holding sites.
{
  const r = runGate(buildFixture({
    header: { exhaustive: true, named: ['tools.rs'] },
  }));
  check('header omitting a site-bearing file is reported',
    r.code === 1 && /HEADER OMITS SITE/.test(r.out) && /escape_suite\.rs/.test(r.out), 'exit=' + r.code);
}

// 6. is_destructive flips an arm to true. The regression this guards is
//    the one that made `DeleteSymbol` unreadable.
{
  const r = runGate(buildFixture({
    header: { exhaustive: true, named: ['escape_suite.rs', 'tools.rs'] },
    mutateArms: [
      '// Deleting a symbol is a local mutation but not destructive.',
      'ToolCall::GitReset { .. } => true,',
      'ToolCall::WriteFile { .. }',
      '| ToolCall::GitStage { .. }',
      '| ToolCall::EditSymbol { .. }',
      '| ToolCall::AddAfterSymbol { .. }',
      // the mid-list variant whose arm was previously unreadable
      '| ToolCall::DeleteSymbol { .. } => true,',
      '| ToolCall::RenameIdentifier { .. }',
      '| ToolCall::ReadFile { .. } => false,',
    ].join('\n        '),
  }));
  check('is_destructive policy shift is reported',
    r.code === 1 && /POLICY SHIFT/.test(r.out) && /DeleteSymbol/.test(r.out), 'exit=' + r.code);
}

// 6b. A CALL SITE QUOTED IN A COMMENT is documentation, not a caller.
//     This is the fourth instance of one defect class in this gate's
//     history (8-line `#[test]` look-back; untrimmed `$` anchor; fixed
//     60-line header window; and this), so the fix gets a control
//     rather than standing alone.
{
  const r = runGate(buildFixture({
    header: { exhaustive: true, named: ['escape_suite.rs', 'tools.rs'] },
    extra: {
      name: 'quoting.rs',
      body: [
        '// Four production call sites reach it today:',
        '//',
        '//     agent.rs:1748        crate::kill_switch::check()?;',
        '//     tools.rs:704         self.execute_approved(call)',
        '//     parallel.rs:403      tools.execute_approved(call)',
        '',
        'pub fn documented() {}',
        '',
      ].join('\n'),
    },
  }));
  check('a call site quoted in a comment is not a caller',
    r.code === 0 && !/quoting\.rs/.test(r.out),
    'exit=' + r.code + '  ' + ((r.out.match(/quoting[^\n]*/) || ['clean'])[0]));
}

// 6c. A REAL caller in a file whose header ALSO quotes call sites is
//     still found. Otherwise the control above would pass because the
//     detector had been switched off rather than made precise.
{
  const r = runGate(buildFixture({
    header: { exhaustive: true, named: ['escape_suite.rs', 'tools.rs'] },
    extra: {
      name: 'mixed.rs',
      body: [
        '// we call tools.execute_approved(c) from here',
        'pub async fn real_one(tools: &ToolContext) {',
        '    let _ = tools.execute_approved(c).await;',
        '}',
        '',
      ].join('\n'),
    },
  }));
  check('a real caller beside a quoted one is still reported',
    r.code === 1 && /UNDECLARED CALLER/.test(r.out) && /mixed\.rs/.test(r.out),
    'exit=' + r.code);
}

// 7. A gate token appears in the terminal primitive.
{
  const r = runGate(buildFixture({
    header: { exhaustive: true, named: ['escape_suite.rs', 'tools.rs'] },
    mutateApproved: [
      '    pub async fn execute_approved(&self, call: ToolCall) -> u32 {',
      '        let _ = crate::kill_switch::check();',
      '        let _ = call;',
      '        0',
      '    }',
    ].join('\n'),
  }));
  check('a gate token inside execute_approved is reported',
    r.code === 1 && /PRIMITIVE CHANGED/.test(r.out), 'exit=' + r.code);
}

// 8. The real repository.
{
  let r;
  try {
    const out = execFileSync(process.execPath, [GATE], { encoding: 'utf8' });
    r = { code: 0, out };
  } catch (e) {
    r = { code: e.status, out: (e.stdout || '') + (e.stderr || '') };
  }
  check('real repository is green', r.code === 0, 'exit=' + r.code + '  ' +
    ((r.out.match(/FINDING.*/) || [''])[0]));

  /*
   * Assert the INVARIANT, not the tally. Pinning "41 TEST" made this
   * case fail the day the concurrent session added `crates/core/src/
   * hardening/`, which is growth and not a defect. What must hold is
   * that the shape table sums to the identified total - i.e. every
   * site was classified - and that nothing is undeclared.
   */
  const identified = (r.out.match(/execute,execute_approved\}\s+(\d+)\s+identified/) || [])[1];
  const shapes = (r.out.match(/^\s+\d+\s+[A-Z][A-Z\/-]*\s/gm) || [])
    .map(s => parseInt(s.trim(), 10))
    .reduce((a, b) => a + b, 0);
  check('every identified site has a declared shape', identified && shapes === Number(identified),
    'identified=' + identified + '  sum of shapes=' + shapes);
  check('no site is undeclared', !/UNDECLARED CALLER/.test(r.out),
    (/UNDECLARED CALLER[^\n]*/.exec(r.out) || [''])[0]);
}

/* ------------------------------------------------------------------ */

fs.rmSync(TMP, { recursive: true, force: true });

const bad = results.filter(r => !r.ok);
console.log('executor-gate-paths-selftest');
console.log('  cases: ' + results.length + '   failed: ' + bad.length);
console.log('');
for (const r of results) {
  console.log('  ' + (r.ok ? 'ok  ' : 'FAIL') + '  ' + r.name + (r.ok ? '' : '   [' + r.detail + ']'));
}
console.log('');
process.exit(bad.length > 0 ? 1 : 0);