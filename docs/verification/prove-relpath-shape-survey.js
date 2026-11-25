#!/usr/bin/env node
/*
 * prove-relpath-shape-survey.js (19.10.2026) - the companion the house
 * convention requires for a survey.
 *
 * `relpath-shape-survey.js` has no verdict, so the only failure mode
 * available to it is finding nothing, or finding the wrong thing. It
 * already had both, live: the first version matched 101 functions
 * (any name containing "normalize"), the second matched a test as if it
 * were an implementation. Those two bugs are what these cases pin.
 *
 * Everything is planted in throwaway fixture trees under TEMP; nothing
 * in the repository is touched.
 */
'use strict';

const fs = require('fs');
const os = require('os');
const path = require('path');
const { execFileSync } = require('child_process');

const SURVEY = path.join(__dirname, 'relpath-shape-survey.js');

function fixture(name, files) {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'relpath-' + name + '-'));
  for (const [rel, body] of Object.entries(files)) {
    const p = path.join(dir, rel);
    fs.mkdirSync(path.dirname(p), { recursive: true });
    fs.writeFileSync(p, body);
  }
  return dir;
}

function run(root) {
  try {
    return execFileSync(process.execPath, [SURVEY, root], { encoding: 'utf8' });
  } catch (e) {
    return (e.stdout || '') + (e.stderr || '');
  }
}

const cases = [];

// 1. both `..` behaviours are told apart
{
  const root = fixture('shapes', {
    'crates/core/src/a.rs': [
      'fn normalize_rel(path: &str) -> Option<String> {',
      '    let mut parts: Vec<&str> = vec![];',
      '    for part in path.replace(\'\\\\\', "/").split(\'/\') {',
      '        if part == ".." { return None; }',
      '        parts.push(part);',
      '    }',
      '    Some(parts.join("/"))',
      '}',
    ].join('\n'),
    'crates/core/src/b.rs': [
      'fn normalize_rel(path: &str) -> String {',
      '    let mut parts: Vec<&str> = vec![];',
      '    for seg in path.split([\'/\', \'\\\\\']) {',
      '        match seg {',
      '            "" | "." => {}',
      '            ".." => { parts.pop(); }',
      '            other => parts.push(other),',
      '        }',
      '    }',
      '    parts.join("/")',
      '}',
    ].join('\n'),
  });
  const out = run(root);
  const refuses = /a\.rs:1[\s\S]{0,80}REFUSES/.test(out);
  const collapses = /b\.rs:1[\s\S]{0,80}COLLAPSES/.test(out);
  cases.push({
    name: 'REFUSES and COLLAPSES are told apart',
    pass: refuses && collapses,
    detail: (out.match(/distinct ".." behaviours[^\n]*/) || [''])[0],
  });
}

// 2. a function that tidies something else is NOT a path normalizer
{
  const root = fixture('noise', {
    'crates/core/src/v.rs': [
      'fn normalize_whitespace(s: &str) -> String {',
      '    s.split(\' \').filter(|w| !w.is_empty()).collect::<Vec<_>>().join(" ")',
      '}',
      'fn normalize_port(p: &str) -> String { p.trim().to_string() }',
    ].join('\n'),
  });
  const out = run(root);
  cases.push({
    name: 'a whitespace normalizer is not counted as a path normalizer',
    pass: /normalizer-shaped functions: 0/.test(out),
    detail: (out.match(/normalizer-shaped functions[^\n]*/) || [''])[0],
  });
}

// 3. a TEST of a normalizer is not an implementation of one
{
  const root = fixture('intest', {
    'crates/core/src/c.rs': [
      '#[cfg(test)]',
      'mod tests {',
      '    #[test]',
      '    fn normalize_rel_rejects_traversal() {',
      '        let s = "a/../b".replace(\'\\\\\', "/").split(\'/\');',
      '        assert!(s.contains(".."));',
      '    }',
      '}',
    ].join('\n'),
  });
  const out = run(root);
  cases.push({
    name: 'a test of a normalizer is not counted as one',
    pass: /normalizer-shaped functions: 0/.test(out),
    detail: (out.match(/normalizer-shaped functions[^\n]*/) || [''])[0],
  });
}

// 4. a documented normalizer IS found - the bug that hid every `pub fn`
{
  const root = fixture('documented', {
    'crates/core/src/d.rs': [
      '/// Normalize separators and drop empty segments.',
      '///',
      '/// Refuses traversal.',
      'pub fn normalize_rel(path: &str) -> Option<String> {',
      '    let mut parts: Vec<&str> = vec![];',
      '    for part in path.replace(\'\\\\\', "/").split(\'/\') {',
      '        if part == ".." { return None; }',
      '        parts.push(part);',
      '    }',
      '    Some(parts.join("/"))',
      '}',
    ].join('\n'),
  });
  const out = run(root);
  cases.push({
    name: 'a DOCUMENTED normalizer is still found',
    pass: /normalize_rel/.test(out) && /normalizer-shaped functions: 1/.test(out),
    detail: (out.match(/normalizer-shaped functions[^\n]*/) || [''])[0],
  });
}

// 5. the survey refuses to run on a tree it cannot read
{
  const root = fixture('empty', { 'crates/core/src/e.rs': '' });
  const out = run(root);
  cases.push({
    name: 'an empty tree yields 0 rather than a crash',
    pass: /normalizer-shaped functions: 0/.test(out),
    detail: (out.match(/normalizer-shaped functions[^\n]*/) || [''])[0],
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