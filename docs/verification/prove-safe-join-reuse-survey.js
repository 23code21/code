#!/usr/bin/env node
/*
 * prove-safe-join-reuse-survey.js (18.10.2026) - is the survey
 * non-vacuous, and does it say what it claims?
 *
 * The house convention for a survey is a `prove-*` companion, because a
 * survey has no exit code and therefore no verdict to check - the only
 * thing that can go wrong is quietly finding nothing, or finding the
 * wrong thing.
 *
 * Four properties, each planted in a throwaway fixture tree (nothing in
 * the repository is planted or reverted):
 *
 *   1. a real inline copy IS listed;
 *   2. a site that proves containment by CANONICALISING is listed AND
 *      marked, so the caveat travels with the finding rather than
 *      living only in a comment nobody reads;
 *   3. a function that merely joins and calls starts_with (a parser) is
 *      NOT listed - the false positive the second version of the survey
 *      produced on this very tree;
 *   4. a site that DELEGATES to safe_join on a code line is not listed,
 *      while a mention of safe_join inside a doc comment does not hide
 *      it - the bug that hid the one copy I knew existed.
 */
'use strict';

const fs = require('fs');
const os = require('os');
const path = require('path');
const { execFileSync } = require('child_process');

const SURVEY = path.join(__dirname, 'safe-join-reuse-survey.js');

function fixture(name, files) {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'sjrs-' + name + '-'));
  for (const [rel, body] of Object.entries(files)) {
    const p = path.join(dir, rel);
    fs.mkdirSync(path.dirname(p), { recursive: true });
    fs.writeFileSync(p, body);
  }
  return dir;
}

function run(root) {
  let out = '';
  try {
    out = execFileSync(process.execPath, [SURVEY, root], { encoding: 'utf8' });
  } catch (e) {
    out = (e.stdout || '') + (e.stderr || '');
  }
  return out;
}

const cases = [];

// 1. a plain inline copy -> listed
{
  const root = fixture('copy', {
    'crates/core/src/x.rs': [
      'pub fn resolve_it(root: &Path, path: &str) -> Result<PathBuf> {',
      '    if path.is_empty() { return Err(anyhow!("empty")); }',
      '    let full = root.join(path);',
      '    for c in Path::new(path).components() {',
      '        if let Component::ParentDir = c { return Err(anyhow!("traversal")); }',
      '    }',
      '    if !full.starts_with(root) { return Err(anyhow!("escape")); }',
      '    Ok(full)',
      '}',
    ].join('\n'),
  });
  const out = run(root);
  cases.push({
    name: 'a real inline copy is listed',
    pass: /resolve_it/.test(out) && /not seen/.test(out),
    detail: (out.match(/sites that re-implement[^\n]*/) || [''])[0],
  });
}

// 2. a canonicalising site -> listed AND marked
{
  const root = fixture('canon', {
    'crates/core/src/y.rs': [
      'pub async fn read_it(root: &Path, want: &str) -> Result<Vec<u8>> {',
      '    let full = root.join(want);',
      '    let canon = full.canonicalize().map_err(|e| anyhow!("{e}"))?;',
      '    if !canon.starts_with(root) { return Err(anyhow!("escape")); }',
      '    Ok(tokio::fs::read(&canon).await?)',
      '}',
    ].join('\n'),
  });
  const out = run(root);
  cases.push({
    name: 'a canonicalising site is listed AND marked as such',
    pass: /read_it/.test(out) && /canonicalises before proving containment/.test(out),
    detail: (out.match(/sites that re-implement[^\n]*/) || [''])[0],
  });
}

// 3. a parser that joins and starts_with -> NOT listed
{
  const root = fixture('parser', {
    'crates/core/src/z.rs': [
      'fn parse_event(buf: &str) -> Vec<String> {',
      '    let parts: Vec<&str> = buf.split(\';\').collect();',
      '    parts.iter().map(|p| p.trim().to_string()).collect::<Vec<_>>()',
      '        .join(",").split(\',\').map(String::from).collect()',
      '        .into_iter().filter(|s| !s.is_empty() && s.starts_with(\'~\')).collect()',
      '}',
    ].join('\n'),
  });
  const out = run(root);
  cases.push({
    name: 'a parser that joins and starts_with is NOT listed',
    pass: /sites that re-implement the containment loop: 0/.test(out),
    detail: (out.match(/sites that re-implement[^\n]*/) || [''])[0],
  });
}

// 4. a delegating site is not listed; prose about safe_join does not hide one
{
  const delegating = fixture('delegates', {
    'crates/core/src/d.rs': 'pub fn ok(root: &Path, path: &str) -> Result<PathBuf> {\n    crate::tools::safe_join(root, path)\n}\n',
  });
  const a = run(delegating);

  // Same body shape, but the only mention of safe_join is in a doc
  // comment. It needs a `..` check to look like a real inline copy at
  // all - which is what `edit.rs:1610` and `git.rs:1207` both have.
  const prose = fixture('prose', {
    'crates/core/src/p.rs': [
      '/// Uses `safe_join` elsewhere; this one inlines the loop.',
      'pub fn inline_it(root: &Path, path: &str) -> Result<PathBuf> {',
      '    for c in Path::new(path).components() {',
      '        if let Component::ParentDir = c { return Err(anyhow!("traversal")); }',
      '    }',
      '    let full = root.join(path);',
      '    if !full.starts_with(root) { return Err(anyhow!("escape")); }',
      '    Ok(full)',
      '}',
    ].join('\n'),
  });
  const b = run(prose);

  cases.push({
    name: 'a site that calls safe_join on a code line is not listed',
    pass: /sites that re-implement the containment loop: 0/.test(a),
    detail: (a.match(/sites that re-implement[^\n]*/) || [''])[0],
  });
  cases.push({
    name: 'a doc-comment mention of safe_join does NOT hide an inline copy',
    pass: /inline_it/.test(b),
    detail: (b.match(/sites that re-implement[^\n]*/) || [''])[0],
  });
}

let failed = 0;
for (const c of cases) {
  console.log((c.pass ? '  ok   ' : '  FAIL ') + c.name);
  if (c.detail) console.log('        ' + c.detail);
  if (!c.pass) failed++;
}
console.log(cases.length + ' cases, ' + failed + ' failed');
console.log(JSON.stringify({ prove: true, cases: cases.length, failures: failed }));
process.exit(failed === 0 ? 0 : 1);