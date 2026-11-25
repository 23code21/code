#!/usr/bin/env node
/*
 * reach-classifier.js
 *
 * WHY THIS EXISTS
 * ---------------
 * Four measurement errors in this pass had one shape: a scan reported a
 * fact about *the query* and it was read as a fact about *the tree*.
 * Two of them are recorded here because they are the dangerous kind -
 * they reported that a security control has NO production caller,
 * which is a claim that the control does nothing.
 *
 *   1. `-notmatch 'issuer\.issue'` as a test filter. It missed every
 *      call site whose receiver is on the previous line, because the
 *      common shape is
 *          let t = match issuer
 *              .issue(
 *      So 14-39 sites in `agent_wiring_v2.rs`, `orchestrator.rs`,
 *      `review_exec.rs`, `real_pipeline.rs` and `issue_to_pr.rs` read as
 *      tests. On that basis I nearly recorded "tickets are never issued
 *      in production, the capability layer is dead code".
 *      It is false: `agent_wiring_v2.rs:1290` issues and `:1312`
 *      registers, in `pub async fn run`.
 *   2. An 8-line look-back for `#[test]`. It finds a test function's
 *      signature and not an `assert!` fifty lines down its body, so 7
 *      assertions in `browser_agent.rs` read as production (10 vs 3).
 *
 * What is actually load-bearing, in order:
 *   - the enclosing `#[cfg(test)] mod` chain, from a brace stack with
 *     one entry per `{` and one pop per `}`;
 *   - an attribute on the enclosing function itself;
 *   - nothing else.
 *
 * WHAT IT DELIBERATELY DOES NOT DO
 * --------------------------------
 * It does not resolve Rust types, and it does not claim to be a
 * reachability proof. It reports, for every occurrence of a token, one
 * of three classes and the reason:
 *
 *   PRODUCTION - not inside a cfg(test) mod, enclosing fn has no test
 *                attribute
 *   TEST       - inside a cfg(test) mod, or the enclosing fn carries
 *                #[test] / #[tokio::test]
 *   UNRESOLVED - no enclosing fn found within the window, or the brace
 *                stack ended unbalanced for that file
 *
 * UNRESOLVED exists so that "could not tell" is never rounded to zero.
 * A scan that reports 0 production because it could not classify is
 * worse than no scan, because 0 reads as a measurement.
 *
 * Usage:  node reach-classifier.js [<token> ...]
 *         token is a literal, e.g. '.issue(' or 'kill_switch::engage('
 *
 *         With no argument it surveys the token set that produced the
 *         MIN-66 findings, so it runs like the other gates in this
 *         directory. The default is printed, so a reader never has to
 *         guess what a bare run measured.
 *
 * Exit 0 = every occurrence classified (PRODUCTION, TEST or
 * UNRESOLVED). Exit 1 = at least one UNRESOLVED, which means a zero
 * elsewhere in the output is not a measurement. Exit 2 = no token and
 * no default available.
 */

'use strict';

const fs = require('fs');
const path = require('path');

const ROOT = path.resolve(__dirname, '..', '..');
const ROOTS = [
  path.join(ROOT, 'crates', 'core', 'src'),
  path.join(ROOT, 'apps', 'desktop', 'src-tauri', 'src'),
];

/* The MIN-66 token set: issue/register are live in production,
 * revoke_all and kill_switch::engage are not. Keeping all four means a
 * change in either direction is visible. */
const DEFAULT_TOKENS = [
  '.issue(', '.register(', '.revoke(', 'revoke_all(', 'kill_switch::engage(',
];

function walk(dir, out) {
  for (const e of fs.readdirSync(dir, { withFileTypes: true })) {
    const p = path.join(dir, e.name);
    if (e.isDirectory()) walk(p, out); else if (e.name.endsWith('.rs')) out.push(p);
  }
  return out;
}

/*
 * `currentFile` is set by the scan loop before `classify` runs. A path
 * segment named `tests`, or a basename of `tests.rs` / `*_tests.rs`,
 * marks a file that exists only to be tested.
 */
let currentFile = '';
const TEST_FILE_RE = /(^|[\\/])tests[\\/]|[\\/]tests\.rs$|_tests\.rs$/;

/* One entry per `{`, one pop per `}`. Line comments are skipped. */
function scan(text, lines) {
  const stack = [];
  const at = [];
  let i = 0, line = 0, inComment = false;
  while (i < text.length) {
    const ch = text[i];
    if (inComment) {
      if (ch === '\n') { at[line] = stack.slice(); line++; inComment = false; }
      i++; continue;
    }
    if (ch === '/' && text[i + 1] === '/') { inComment = true; i += 2; continue; }
    if (ch === '\n') { at[line] = stack.slice(); line++; i++; continue; }
    if (ch === '{') {
      const before = text.slice(Math.max(0, i - 200), i);
      const m = before.match(/(?:^|[^a-zA-Z0-9_])(?:pub\s*(?:\([^)]*\)\s*)?)?mod\s+([a-z_0-9]+)\s*$/);
      let cfgTest = false;
      if (m) {
        for (let j = line - 1; j >= 0 && j >= line - 3; j--) {
          const t = (lines[j] || '').trim();
          if (t.length === 0) continue;
          cfgTest = t.startsWith('#[cfg(test)]');
          break;
        }
      }
      stack.push({ cfgTest: m ? cfgTest : false, mod: m ? m[1] : null, line: line + 1 });
    } else if (ch === '}') stack.pop();
    i++;
  }
  return at;
}

function classify(lines, at, line) {
  const enc = at[line - 1] || [];
  const inTestMod = enc.filter(e => e.cfgTest);
  if (inTestMod.length > 0) {
    return { cls: 'TEST', why: 'cfg(test) mod ' + inTestMod.map(e => e.mod + '@' + e.line).join(',') };
  }
  for (let j = line - 1; j >= 0 && j > line - 600; j--) {
    if (/^\s*(?:pub(?:\([^)]*\))?\s+)?(?:async\s+)?fn\s/.test(lines[j])) {
      for (let k = j - 1; k >= 0 && k >= j - 5; k--) {
        if (/^\s*#\[(tokio::)?test\]/.test(lines[k])) {
          return { cls: 'TEST', why: '#[test] on fn at ' + (j + 1) };
        }
      }
      /*
       * Test FILES, added after this gate classified
       * `module_registry/tests.rs`, `phase1_contract_tests.rs` and
       * `phase1_integration_tests.rs` as PRODUCTION. It knew one shape
       * of "test" - a `#[cfg(test)] mod` block - and reported every
       * other shape as "not a test". That put 21 `.expect(...)` calls
       * inside a production count: the same defect class as every
       * other one in this pass, the classifier knowing a single form
       * and treating the rest as absence.
       *
       * A filename is weaker evidence than an attribute, so it is
       * declared and it is the LAST resort - after the cfg(test) mod
       * and after the attribute walk have both said no. A production
       * function inside a test-named file is still reported with the
       * reason attached, so the reader can see it was a name, not an
       * attribute.
       */
      if (TEST_FILE_RE.test(currentFile)) {
        return {
          cls: 'TEST',
          why: 'by filename only (' + currentFile + ') - fn ' + (j + 1) + ' has no test attribute',
        };
      }
      return { cls: 'PRODUCTION', why: 'fn ' + (j + 1) + ' has no test attribute' };
    }
  }
  if (TEST_FILE_RE.test(currentFile)) {
    return { cls: 'TEST', why: 'by filename only (' + currentFile + ') - no enclosing fn found' };
  }
  return { cls: 'UNRESOLVED', why: 'no enclosing fn within 600 lines' };
}

/*
 * A bare run uses DEFAULT_TOKENS. An explicit token is a source
 * fragment, not a path.
 *
 * `gate-invocations.js` runs every gate BOTH ways - with no argument
 * and with the repo root - and a gate that dies on the second run is
 * recorded as CRASH, which is indistinguishable from a red verdict.
 * Seven gates already crash that way (EISDIR). This one does not need
 * to be an eighth: a directory argument is dropped with a printed
 * note, because there is nothing here that takes a path.
 */
const argvAll = process.argv.slice(2);
const dropped = argvAll.filter(a => {
  try { return fs.existsSync(a) && fs.statSync(a).isDirectory(); } catch (_) { return false; }
});
const argv = argvAll.filter(a => !dropped.includes(a));
const tokens = argv.length > 0 ? argv : DEFAULT_TOKENS;

console.log('reach-classifier  (static, no Rust toolchain)');
console.log('  question answered: is this occurrence inside a #[cfg(test)] module');
console.log('                    or a #[test] function?  NOT: is it reachable.');
console.log('  token set: ' + (argv.length > 0 ? 'from argv' : 'DEFAULT (bare run)'));
if (dropped.length > 0) {
  console.log('  ignored directory argument(s): ' + dropped.join(', ') +
    '   (this gate takes no path; not an error)');
}
console.log('');

if (tokens.length === 0) {
  console.log('usage: node reach-classifier.js [<token> ...]');
  process.exit(2);
}

const files = [];
for (const r of ROOTS) if (fs.existsSync(r)) walk(r, files);
if (files.length === 0) {
  console.log('UNRESOLVED  no .rs files found under crates/core/src or src-tauri/src');
  process.exit(1);
}

let anyUnresolved = false;

for (const token of tokens) {
  const rx = new RegExp(token.replace(/[.*+?^${}()|[\]\\]/g, '\\$&'), 'g');
  const tally = { PRODUCTION: 0, TEST: 0, UNRESOLVED: 0 };
  const prodSites = [], unresolvedSites = [];

  for (const f of files) {
    const text = fs.readFileSync(f, 'utf8');
    const lines = text.split('\n');
    const at = scan(text, lines);
    let m;
    const rel = path.relative(ROOT, f).replace(/\\/g, '/');
    /*
     * Set BEFORE the scan loop, not inside it. Assigning it after the
     * first `classify` call left `currentFile` holding the PREVIOUS
     * file's path for the first match of every file - which is why
     * three test files still reported as PRODUCTION on the first run
     * of this fix. Stale state read as a measurement, which is the
     * failure mode this whole tool exists to avoid.
     */
    currentFile = rel;

    rx.lastIndex = 0;
    while ((m = rx.exec(text)) !== null) {
      const line = text.slice(0, m.index).split('\n').length;
      const src = (lines[line - 1] || '').trim();
      if (/^(?:pub\s+)?(?:async\s+)?fn\s/.test(src)) continue;          // the definition
      // a line inside a comment is not a call
      let inComment = false;
      for (let j = line - 1; j >= 0 && j > line - 6; j--) {
        const t = lines[j].trim();
        if (t.length === 0) continue;
        inComment = t.startsWith('//');
        break;
      }
      if (inComment) continue;
      const r = classify(lines, at, line);
      tally[r.cls]++;
      currentFile = rel;
      if (r.cls === 'PRODUCTION') prodSites.push(rel + ':' + line + '  ' + src.substring(0, 62));
      if (r.cls === 'UNRESOLVED') unresolvedSites.push(rel + ':' + line + '  ' + src.substring(0, 62));
    }
  }

  if (tally.UNRESOLVED > 0) anyUnresolved = true;
  console.log('=== ' + token);
  console.log('    PRODUCTION=' + tally.PRODUCTION + '  TEST=' + tally.TEST +
    '  UNRESOLVED=' + tally.UNRESOLVED);
  for (const s of prodSites) console.log('      P  ' + s);
  if (prodSites.length > 20) console.log('      ... and ' + (prodSites.length - 20) + ' more');
  for (const s of unresolvedSites.slice(0, 10)) console.log('      ?  ' + s);
  console.log('');
}

console.log(anyUnresolved
  ? 'NOTE: UNRESOLVED > 0 somewhere. Do not read a zero above as a measurement.'
  : 'NOTE: every occurrence was classified. The zeros are measurements.');

process.exit(anyUnresolved ? 1 : 0);