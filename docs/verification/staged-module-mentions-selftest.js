#!/usr/bin/env node
/*
 * staged-module-mentions-selftest.js
 *
 * WHY THIS EXISTS
 * ---------------
 * The survey had been run exactly once, on the real tree, and reported
 * a plausible number. MIN-84 established what that is worth: nothing.
 *
 * More importantly, the survey nearly shipped with a defect that would
 * have made it useless for the one thing it exists for. Its first draft
 * matched the module IDENTIFIER only:
 *
 *     \bcompletion_gate\b
 *
 * and reported 2 mentions while MISSING evidence.rs:9 - the line that
 * started the MIN-96 class - because the prose says "The completion
 * gate reads the store", in words, with a space. A survey aimed at
 * assertive prose claims that cannot see prose is a survey aimed at
 * the wrong thing.
 *
 * Case 3 below pins that fix. It is the reason this file exists.
 *
 * WHAT IT PROVES
 * --------------
 * Six cases against a synthetic crates/core tree. A survey asserts no
 * findings, so these assert OUTPUT SHAPE, not exit codes:
 *
 *   1. real tree: the survey's staged count MATCHES an independently
 *      derived one, mentions present, survey exits 0
 *
 * Case 1 used to pin the literal 46. That was wrong in kind, not just
 * in value: the count is derived from `module_registry.rs`, which grows
 * whenever a module is staged. Three were added (46 -> 49) and the
 * case went red for a tree change that was not a defect. A pin that
 * fires on unrelated change trains readers to ignore red.
 *
 * The replacement is relational, and STRICTER: the survey's count must
 * equal a count derived here by a different route - take every line
 * containing `"mod-`, drop the comments, and check the survivors are
 * identifiers. If the survey's anchored three-field regex ever starts
 * matching a comment line again, or stops matching a real row, the two
 * numbers diverge and the case fails. That is the failure the literal
 * pin could not tell apart from ordinary growth.
 *   2. an identifier-form mention is found
 *   3. a WORDS-form mention is found            <- the regression pin
 *   4. a CODE mention is separated from a comment mention
 *   5. a module's own file is excluded from its own row
 *   6. a missing module_registry.rs exits 1, NOT 0 - an instrument
 *      that read nothing must not look like a clean survey
 *
 * Exit 0 = all cases behaved as specified. Exit 1 = at least one did not.
 */

'use strict';

const fs = require('fs');
const os = require('os');
const path = require('path');
const { spawnSync } = require('child_process');

const GATE = path.join(__dirname, 'staged-module-mentions.js');
const results = [];

/*
 * A minimal registry the survey can parse: rows look like
 *   <name> "<name>.rs" "mod-<name>" "<note>"
 * inside `staged_modules!`.
 */
const REGISTRY =
  'pub fn staged_modules() -> Vec<StagedModule> {\n    vec![\n' +
  '        completion_gate "completion_gate.rs" "mod-completion_gate" "unwired",\n' +
  '        secret_broker "secret_broker.rs" "mod-secret_broker" "unwired",\n' +
  '    ]\n}\n';

function makeFixture(dir, files) {
  fs.mkdirSync(path.join(dir, 'src'), { recursive: true });
  fs.writeFileSync(path.join(dir, 'src', 'module_registry.rs'), REGISTRY, 'utf8');
  for (const [name, body] of Object.entries(files)) {
    fs.writeFileSync(path.join(dir, 'src', name + '.rs'), body, 'utf8');
  }
}

function runGate(coreDir) {
  const r = spawnSync(process.execPath, [GATE], {
    env: Object.assign({}, process.env, { SM_CORE: coreDir }),
    encoding: 'utf8'
  });
  return { code: r.status, out: (r.stdout || '') + (r.stderr || '') };
}

function runCase(name, fn) {
  let tmp;
  try {
    tmp = fs.mkdtempSync(path.join(os.tmpdir(), 'stagedment-'));
    const v = fn(tmp);
    results.push({ name, ok: v.ok, detail: v.detail });
  } catch (e) {
    results.push({ name, ok: false, detail: 'threw: ' + e.message });
  } finally {
    if (tmp) { try { fs.rmSync(tmp, { recursive: true, force: true }); } catch (_) {} }
  }
}

/* Count rows in the word-only block of the report. */
function wordOnlyRows(out) {
  const i = out.indexOf('WORD-ONLY mentions');
  if (i < 0) return [];
  const rest = out.slice(i);
  const end = rest.indexOf('CODE mentions');
  const block = end < 0 ? rest : rest.slice(0, end);
  return block.split('\n').filter(l => l.includes('<-'));
}

/* ------------------------------------------------------------------ */

/*
 * Independent count of the staged set, by a deliberately different
 * route than the survey's.
 *
 * The survey matches a row by its full anchored shape:
 *
 *     ^\s*([a-z_0-9]+)\s+"[a-z_0-9]+\.rs"\s+"mod-
 *
 * This counts lines that merely CONTAIN `"mod-`, then drops the ones
 * that cannot be a declaration:
 *
 *   1. comments  - module_registry.rs:37 is prose about `mod-<name>`
 *   2. NON-DECLARATIONS - the registry's own report code contains
 *      `"mod-` as a VALUE:
 *        :335   .unwrap_or("mod-unknown"),
 *        :396   m.feature.starts_with("mod-"),
 *      Neither begins with an identifier, so neither is a row.
 *
 * Clause 2 was missing the first time this case ran against a tree that
 * had those two lines, and the case went red - correctly. The
 * `non-identifier survivors` assertion below is what noticed: it fired
 * on the leading-token check before the count could silently disagree.
 */
function independentStagedCount(coreDir) {
  const reg = path.join(coreDir, 'src', 'module_registry.rs');
  const text = fs.readFileSync(reg, 'utf8');
  const isComment = l => /^\s*\/\//.test(l);
  /* A declaration line begins with an identifier, optionally preceded
   * by visibility. Anything else is a value or an expression. */
  const startsLikeRow = l => /^\s*(?:pub(?:\([^)]*\))?\s+)?(?:static\s+)?[A-Za-z_][A-Za-z_0-9]*\s*"/.test(l);
  const raw = text.split('\n').filter(l => l.includes('"mod-'));
  const rows = raw.filter(l => !isComment(l) && startsLikeRow(l));
  const names = rows.map(l => l.split('"')[0].trim().replace(/,$/, ''));
  const bad = names.filter(n => !/^[a-z_][a-z_0-9]*$/.test(n));
  return {
    raw: raw.length,
    comments: raw.filter(isComment).length,
    nonRows: raw.filter(l => !isComment(l) && !startsLikeRow(l)).length,
    names: names.length,
    bad: bad,
  };
}

runCase('1. real tree: survey count matches an independent derivation', () => {
  const core = path.resolve(__dirname, '..', '..', 'crates', 'core');
  const r = runGate(core);
  const count = /staged modules from module_registry\.rs : (\d+)/.exec(r.out);
  const n = count ? parseInt(count[1], 10) : -1;
  const mentions = /mention records\s*: (\d+)/.exec(r.out);
  const m = mentions ? parseInt(mentions[1], 10) : -1;

  const ind = independentStagedCount(core);
  const agree = ind.bad.length === 0 && n === ind.names;
  return {
    ok: r.code === 0 && agree && m > 0,
    detail: 'exit ' + r.code
      + '; survey ' + n + ' vs independent ' + ind.names
      + ' (raw ' + ind.raw + ', comments ' + ind.comments + ', non-rows ' + ind.nonRows + ')'
      + (ind.bad.length ? '; non-identifier survivors: ' + JSON.stringify(ind.bad) : '')
      + '; mention records ' + m
  };
});

/* ------------------------------------------------------------------ */

runCase('2. identifier-form mention is found', () => {
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'stagedment-i'));
  try {
    makeFixture(tmpDir, {
      evidence: '/// The gate lives in `completion_gate`.\npub fn a() {}\n'
    });
    const r = runGate(tmpDir);
    const rows = wordOnlyRows(r.out);
    /* This one IS an identifier match, so it must NOT be in word-only. */
    const inWords = rows.some(x => x.includes('completion_gate'));
    const reported = /completion_gate\s+total/.test(r.out);
    return {
      ok: !inWords && reported && r.code === 0,
      detail: 'exit ' + r.code + '; module row present: ' + reported +
              '; correctly NOT in word-only: ' + !inWords
    };
  } finally { try { fs.rmSync(tmpDir, { recursive: true, force: true }); } catch (_) {} }
});

/* ------------------------------------------------------------------ */

/*
 * THE REGRESSION PIN. The words form, with no identifier anywhere.
 * Delete the prose form from the gate and this fails.
 */
runCase('3. WORDS-form mention is found (the regression pin)', () => {
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'stagedment-w'));
  try {
    makeFixture(tmpDir, {
      /* "completion gate" with a SPACE - exactly the shape that
       * evidence.rs:9 has and that the identifier regex misses. */
      evidence: '/// The completion gate reads the store.\npub fn a() {}\n'
    });
    const r = runGate(tmpDir);
    const rows = wordOnlyRows(r.out);
    const hit = rows.some(x => x.includes('completion_gate') && x.includes('evidence.rs:'));
    const wordsCount = /matched by the WORDS form only\s*: (\d+)/.exec(r.out);
    const w = wordsCount ? parseInt(wordsCount[1], 10) : -1;
    return {
      ok: hit && w >= 1 && r.code === 0,
      detail: 'exit ' + r.code + '; word-only rows: ' + rows.length +
              '; completion_gate row present: ' + hit + '; words count ' + w
    };
  } finally { try { fs.rmSync(tmpDir, { recursive: true, force: true }); } catch (_) {} }
});

/* ------------------------------------------------------------------ */

runCase('4. CODE and comment mentions are separated', () => {
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'stagedment-c'));
  try {
    makeFixture(tmpDir, {
      // A real code reference. In a fixture it cannot compile, which is
      // fine: the survey reports mentions, it does not judge buildability.
      evidence: 'pub fn a() { let x = secret_broker::open(); x }\n'
    });
    const r = runGate(tmpDir);
    const i = r.out.indexOf('CODE mentions');
    const block = i < 0 ? '' : r.out.slice(i);
    const inCode = /secret_broker/.test(block);
    const codeCount = /in CODE \(not a comment\)\s*: (\d+)/.exec(r.out);
    const c = codeCount ? parseInt(codeCount[1], 10) : -1;
    return {
      ok: inCode && c >= 1 && r.code === 0,
      detail: 'exit ' + r.code + '; code block lists secret_broker: ' + inCode +
              '; CODE count ' + c
    };
  } finally { try { fs.rmSync(tmpDir, { recursive: true, force: true }); } catch (_) {} }
});

/* ------------------------------------------------------------------ */

runCase('5. a module is excluded from its own row', () => {
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'stagedment-o'));
  try {
    makeFixture(tmpDir, {
      /* completion_gate.rs naming itself must not count as a mention
       * OF completion_gate - otherwise the honesty boundary that
       * explains the module would be reported as a claim about it. */
      completion_gate: '/// This module has ZERO callers. Nothing consults\n/// the completion gate.\npub fn f() {}\n'
    });
    const r = runGate(tmpDir);
    const rows = wordOnlyRows(r.out);
    const selfRow = rows.some(x => x.includes('completion_gate.rs:'));
    return {
      ok: !selfRow && r.code === 0,
      detail: 'exit ' + r.code + '; self-mention excluded from word-only: ' + !selfRow
    };
  } finally { try { fs.rmSync(tmpDir, { recursive: true, force: true }); } catch (_) {} }
});

/* ------------------------------------------------------------------ */

runCase('6. unreadable input exits 1, not a clean survey', () => {
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'stagedment-m'));
  try {
    fs.mkdirSync(path.join(tmpDir, 'src'), { recursive: true });
    fs.writeFileSync(path.join(tmpDir, 'src', 'lib.rs'), 'pub mod a;\n', 'utf8');
    const r = runGate(tmpDir);
    return {
      ok: r.code === 1 && /UNANALYSABLE/.test(r.out),
      detail: 'exit ' + r.code + ' (expected 1); UNANALYSABLE: ' + /UNANALYSABLE/.test(r.out)
    };
  } finally { try { fs.rmSync(tmpDir, { recursive: true, force: true }); } catch (_) {} }
});

/* ------------------------------------------------------------------ */

console.log('staged-module-mentions-selftest');
console.log('');
let pass = 0;
for (const r of results) {
  console.log((r.ok ? '  PASS  ' : '  FAIL  ') + r.name);
  console.log('        ' + r.detail);
  if (r.ok) pass++;
}
console.log('');
console.log('cases: ' + pass + '/' + results.length + ' green');
process.exit(pass === results.length ? 0 : 1);