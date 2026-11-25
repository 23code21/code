#!/usr/bin/env node
// Negative control for `check-splice-shape.js`.
//
// A gate that has only ever reported green has shown that it can stay
// quiet, not that it can speak. This one drives the gate into the states
// that must produce a different verdict:
//
//   1. a tree whose files are healthy is GREEN,
//   2. a tree with ONE spliced file is RED, and the output names the
//      file, the line and the KIND of the defect,
//   3. every one of the eight classes is checked on its own file — the
//      point is the CLASS, not "something was found": a gate that calls a
//      lost binding a duplicated block has learned nothing,
//   4. the gate does not WRITE: the throwaway tree is hashed before and
//      after, because a tool that "diagnoses" by rewriting the file is a
//      tool that guesses,
//   5. the real repository is reported, but not asserted — its state is
//      the gate's business, not this selftest's.
//
// It never writes inside the repository: the throwaway trees live in the
// OS temp directory and are removed afterwards.
//
// Run: node docs/verification/check-splice-shape-selftest.js
// Exit: 0 when every expectation held, 1 otherwise.

'use strict';

const crypto = require('crypto');
const fs = require('fs');
const os = require('os');
const path = require('path');
const { spawnSync } = require('child_process');

const gate = path.join(__dirname, 'check-splice-shape.js');
const repoRoot = path.resolve(__dirname, '..', '..');

let failures = 0;
function check(name, ok, detail) {
  console.log(JSON.stringify({ check: name, ok: !!ok, detail: detail === undefined ? null : detail }));
  if (!ok) failures++;
}

// ---------------------------------------------------------------------------
// The fixtures — one file per class, plus one healthy file.
//
// Every fixture is written so that it triggers EXACTLY ONE class. That is
// what makes the class assertion below meaningful: a fixture that also
// triggered S4 would prove nothing about S3.
// ---------------------------------------------------------------------------

const HEALTHY = [
  '//! A healthy file.',
  '',
  'use std::collections::BTreeSet;',
  '',
  'pub struct Report {',
  '    pub name: String,',
  '    pub lines: usize,',
  '}',
  '',
  'pub fn scan(text: &str) -> Report {',
  '    let mut seen: BTreeSet<&str> = BTreeSet::new();',
  '    let mut lines = 0usize;',
  '    for line in text.lines() {',
  '        if seen.insert(line) {',
  '            lines += 1;',
  '        }',
  '    }',
  '    Report {',
  '        name: "scan".to_string(),',
  '        lines,',
  '    }',
  '}',
  '',
].join('\n');

// S1 — two versions of one line spliced into each other.
// The shape of `olet Ok(raw) = ..` from `docs/SPLICE_REPAIRS_2026-10-21.md`.
const S1 = [
  '// Two versions of one line, spliced into each other.',
  'pub fn read_raw(path: &str) -> Result<String, String> {',
  '    let Ok(raw) = std::fs::read_to_string(path) else {',
  '        return Err("unreadable".to_string());',
  '    };',
  '    olet Ok(raw) = std::fs::read_to_string(path) else {',
  '        return Err("unreadable".to_string());',
  '    };',
  '    Ok(raw)',
  '}',
  '',
].join('\n');

// S2 — an HTML placeholder where a name belongs.
// The shape of `for <item> in out.iter_mut().take(..)`.
const S2 = [
  '// A placeholder from a markup chain stood where the name belongs.',
  'pub fn blank(out: &mut Vec<char>, i: usize, len: usize) {',
  '    for <item> in out.iter_mut().take(len).skip(i) {',
  "        *item = ' ';",
  '    }',
  '}',
  '',
].join('\n');

// S3 — the initializer of a binding is gone.
// The shape of `let mut argv: Vec<String> = vec![..];`.
const S3 = [
  '// The initializer of the binding was lost.',
  'pub fn build_argv(name: &str) -> Vec<String> {',
  '    let mut argv: Vec<String> = vec![..];',
  '    argv.push(name.to_string());',
  '    argv',
  '}',
  '',
].join('\n');

// S4 — a name is used but never bound.
// The shape of the lost `let started = ..` and of the `visited` that the
// comment names but the code never declares.
const S4 = [
  '// The declaration of `visited` was lost: the comment names it, the',
  '// code uses it two lines further down.',
  'pub fn scan(entries: &[String]) -> usize {',
  '    for entry in entries {',
  '        if !visited.insert(entry.clone()) {',
  '            continue;',
  '        }',
  '    }',
  '    visited.len()',
  '}',
  '',
].join('\n');

// S5 — the same block twice: once with a head, once as a fragment.
// The shape of the duplicated `MARKERS` array.
const S5 = [
  '// The array stands in the file twice: once with a head, once as a',
  '// fragment in the middle of the code.',
  'const MARKERS: &[&str] = &[',
  '    "AGENTS.md",',
  '    "README.md",',
  '    "Cargo.toml",',
  '];',
  '',
  'pub fn collect() -> Vec<String> {',
  '    let mut out = Vec::new();',
  '    let fragment = {',
  '        "AGENTS.md",',
  '        "README.md",',
  '        "Cargo.toml",',
  '    };',
  '    for marker in MARKERS {',
  '        out.push(marker.to_string());',
  '    }',
  '    out',
  '}',
  '',
].join('\n');

// S6 — the head of a type stands where the code belongs.
// The shape of the `struct Meta {` that stood in the middle of the code.
const S6 = [
  '// The head of the type stands where the code belongs.',
  'pub struct Meta {',
  '    let plan = String::new();',
  '    plan',
  '}',
  '',
].join('\n');

// S7 — a block that lost its indentation, and a brace too many.
// The shape of the flattened `for (needle, label) in PATTERNS {` block.
const S7 = [
  '// The block lost its indentation, and a brace came too many.',
  'const PATTERNS: &[&str] = &["alpha", "beta"];',
  '',
  'pub fn check(lower: &str) -> Option<usize> {',
  '    for needle in PATTERNS {',
  'if let Some(pos) = lower.find(needle) {',
  '        return Some(pos);',
  '    }',
  '    }',
  '    }',
  '    None',
  '}',
  '',
].join('\n');

// S8 — a `\n` escape that became a real line break.
// The shape of the `"use tokio::fs;\n\n\` literal of `bench_corpus.rs`.
const S8 = [
  '// The "\\n\\n" became a real line break: the literal ends there and',
  '// the rest of the file turns into code.',
  'const SAMPLE: &str = "use tokio::fs;',
  '',
  ' pub async fn load_and_parse(path: &str) -> anyhow::Result<i64> {\\n    \\',
  ' let text = fs::read_to_string(path);\\n    \\',
  ' let value: i64 = text?.trim().parse()?;\\n\\',
  ' Ok(value)\\n}\\n";',
  '',
].join('\n');

// The expectations: the class, the line, and the file.
const CASES = [
  { classId: 'S1', file: 's1.rs', line: 6, text: S1, what: 'two versions of one line' },
  { classId: 'S2', file: 's2.rs', line: 3, text: S2, what: 'an HTML placeholder' },
  { classId: 'S3', file: 's3.rs', line: 3, text: S3, what: 'a lost initializer' },
  { classId: 'S4', file: 's4.rs', line: 5, text: S4, what: 'a lost binding' },
  { classId: 'S5', file: 's5.rs', line: 12, text: S5, what: 'a duplicated block' },
  { classId: 'S6', file: 's6.rs', line: 2, text: S6, what: 'a moved struct head' },
  { classId: 'S7', file: 's7.rs', line: 6, text: S7, what: 'a flattened indentation' },
  { classId: 'S8', file: 's8.rs', line: 3, text: S8, what: 'an escape turned into a line break' },
];

// ---------------------------------------------------------------------------
// The REAL broken lines
//
// These are the lines that were actually observed in this repository, with
// the spelling of `docs/SPLICE_REPAIRS_2026-10-21.md`. A tool that only
// recognises the shapes it was taught with synthetic examples has not been
// tested against the thing it exists for.
//
// One line that the catalogue does NOT contain is listed at the bottom: the
// tool does not find it, and the selftest says so instead of hiding it.
// ---------------------------------------------------------------------------

const REAL_LINES = [
  {
    classId: 'S1',
    what: 'adversarial.rs: `olet Ok(raw) = ..`',
    lines: ['    olet Ok(raw) = tokio::time::timeout(t, c).await else { return; };'],
  },
  {
    classId: 'S1',
    what: 'checkpoint.rs: `if f.symlet Some(_target) = &f.target else {`',
    lines: ['    if f.symlet Some(_target) = &f.target else {'],
  },
  {
    classId: 'S1',
    what: 'bounded.rs: `}ections::btree_map::Entry::Occupied(..)`',
    lines: ['    }ections::btree_map::Entry::Occupied(mut e) = self.inner.entry(k) {'],
  },
  {
    classId: 'S1',
    what: 'cloud_agents.rs: `rlet Some(first) = ..`',
    lines: ['    rlet Some(first) = id.chars().next() else { return false };=> return false,'],
  },
  {
    classId: 'S1',
    what: 'business_compiler.rs: `fn default_let mut out: ..`',
    lines: ['fn default_let mut out: Vec<ComponentKind> = vec![..];entKind::Backend);'],
  },
  {
    classId: 'S1',
    what: 'dependency_audit.rs: `..unwrap_or_default()from_len]`',
    lines: ['        Some(i) => &path[i + "node_modules/".lepath.get(x)th.as_str(),'],
  },
  {
    classId: 'S1',
    what: 'edit.rs: `..unwrap_or_default()from_len]`',
    lines: ['        && &bysource.get(i..).unwrap_or_default()from_len] == from_bytes'],
  },
  {
    classId: 'S1',
    what: 'git_history.rs: `id_str.clonlet Ok(commit) = ..`',
    lines: ['    if !visited.insert(id_str.clonlet Ok(commit) = repo.find_commit(oid) else { continue };'],
  },
  {
    classId: 'S1',
    what: 'secret_scan.rs: `..unwrap_or_default()abs]`',
    lines: ['    s.push_strline.get(search_from..).unwrap_or_default()abs]);'],
  },
  {
    classId: 'S1',
    what: 'index.rs: `let _permit = plet Ok(content) = ..`',
    lines: ['    let _permit = plet Ok(content) = fs::read_to_string(p) else { return; };'],
  },
  {
    classId: 'S1',
    what: 'model_council.rs: a doc comment with a line of code spliced into it',
    lines: ['/// or, for an abslet Some(json) = extract_json_object(raw) else { return; };'],
  },
  {
    classId: 'S1',
    what: 'commands.rs: `Result<let Some(kernel) = ctx.kernel() else {`',
    lines: ['    let out: Result<let Some(kernel) = ctx.kernel() else {'],
  },
  {
    classId: 'S1',
    what: 'agent_wiring_v2.rs: `};d;`',
    lines: ['    };d;'],
  },
  {
    classId: 'S2',
    what: 'test_graph.rs: `for <item> in out.iter_mut()..`',
    lines: ['    for <item> in out.iter_mut().take(i.saturating_add(len)).skip(i) {'],
  },
  {
    classId: 'S3',
    what: 'deployment.rs: `let mut argv: Vec<String> = vec![..];`',
    lines: ['    let mut argv: Vec<String> = vec![..];'],
  },
  {
    classId: 'S7',
    what: 'content_trust.rs: a block that lost its indentation',
    lines: ['for (needle, label) in PATTERNS {', 'if let Some(pos) = lower.find(needle) {'],
  },
];

// Build the file for ONE snippet: the snippet inside a function.
//
// One file per snippet, and not one file for all of them: the broken lines
// leave braces open, and a brace that is open makes the NEXT function
// stand inside a block — which is itself a flattened indentation. In one
// file the findings would run together and the line numbers would say
// nothing about which broken line was found.
function buildRealFile(snippet) {
  const out = ['fn demo() {'];
  for (const l of snippet.lines) out.push(l);
  out.push('}');
  return { text: out.join('\n'), firstLine: 2, lastLine: 1 + snippet.lines.length };
}


// ---------------------------------------------------------------------------
// Running the gate
// ---------------------------------------------------------------------------

function runGate(root) {
  const res = spawnSync(process.execPath, [gate], {
    encoding: 'utf8',
    env: Object.assign({}, process.env, { MILO_REPO_ROOT: root }),
  });
  return { code: res.status, out: (res.stdout || '') + (res.stderr || '') };
}

// Read the findings out of the gate's output.
//
//   crates/demo/s1.rs
//     S1  line 6  two versions of one line spliced together
//
// The file block starts with two spaces, the finding with four.
function parseFindings(out) {
  const byFile = new Map();
  let file = null;
  for (const raw of out.split(/\r?\n/)) {
    const fileMatch = /^ {2}(\S.*\.rs)$/.exec(raw);
    if (fileMatch) { file = fileMatch[1]; if (!byFile.has(file)) byFile.set(file, []); continue; }
    const findMatch = /^ {4}(S\d) {2}line (\d+)/.exec(raw);
    if (findMatch && file) {
      byFile.get(file).push({ classId: findMatch[1], line: Number(findMatch[2]) });
    }
  }
  return byFile;
}

function hashTree(dir) {
  const h = crypto.createHash('sha256');
  const walk = (d) => {
    for (const e of fs.readdirSync(d, { withFileTypes: true }).sort((a, b) => a.name.localeCompare(b.name))) {
      const p = path.join(d, e.name);
      if (e.isDirectory()) walk(p);
      else if (e.name.endsWith('.rs')) h.update(e.name).update(fs.readFileSync(p));
    }
  };
  walk(dir);
  return h.digest('hex');
}

// ---------------------------------------------------------------------------
// The tree
// ---------------------------------------------------------------------------

const work = fs.mkdtempSync(path.join(os.tmpdir(), 'milo-splice-gate-'));
const demoDir = path.join(work, 'crates', 'demo');
fs.mkdirSync(demoDir, { recursive: true });
const demoFile = path.join(demoDir, 'healthy.rs');

try {
  // ---- 1. the real repository: reported, but not asserted --------------
  //
  // The controls below run against a THROWAWAY tree, so the real tree's
  // state cannot invalidate them. The real tree is reported anyway,
  // because its state is the gate's business.
  const real = runGate(repoRoot);
  console.log(JSON.stringify({
    check: 'the real repository (reported, not asserted)',
    ok: true,
    detail: real.code === 0 ? 'green' : 'the real tree carries a splice shape right now',
  }));

  // ---- 2. a healthy tree is green -------------------------------------
  fs.writeFileSync(demoFile, HEALTHY);
  const green = runGate(work);
  check('a healthy tree is green', green.code === 0, green.out.split(/\r?\n/).slice(0, 6).join(' | '));
  check(
    'the healthy tree produces no findings at all',
    !/ {4}S\d {2}line /.test(green.out),
    green.out,
  );

  // ---- 3. every class, on its own file --------------------------------
  for (const c of CASES) {
    const target = path.join(demoDir, c.file);
    fs.writeFileSync(target, c.text);

    const before = hashTree(work);
    const red = runGate(work);
    const after = hashTree(work);

    check(`${c.classId} (${c.what}) makes the gate red`, red.code !== 0, 'the gate stayed green');
    check(`${c.classId} (${c.what}) names the file`, new RegExp(c.file.replace('.', '\\.')).test(red.out), red.out);

    const findings = parseFindings(red.out);
    const found = findings.get(`crates/demo/${c.file}`) || [];
    check(
      `${c.classId} (${c.what}) is reported with the right class`,
      found.some((f) => f.classId === c.classId),
      `found: ${JSON.stringify(found)}`,
    );
    check(
      `${c.classId} (${c.what}) is reported on the right line`,
      found.some((f) => f.classId === c.classId && f.line === c.line),
      `found: ${JSON.stringify(found)}, expected line ${c.line}`,
    );
    const others = found.filter((f) => f.classId !== c.classId).map((f) => f.classId);
    check(
      `${c.classId} (${c.what}) does not also trigger another class`,
      others.length === 0,
      `also: ${JSON.stringify([...new Set(others)])}`,
    );
    check(`${c.classId} (${c.what}) leaves the tree unchanged`, before === after, 'the gate wrote to the tree');

    // The healthy file must stay untouched by the diagnosis.
    check(
      `${c.classId} (${c.what}) does not touch the healthy file`,
      !(findings.get('crates/demo/healthy.rs') || []).length,
      JSON.stringify(findings.get('crates/demo/healthy.rs')),
    );

    fs.unlinkSync(target);
  }

  // ---- 4. the REAL broken lines -----------------------------------------
  //
  // The synthetic fixtures above prove that the rules work. These lines
  // prove that they work on the thing they exist for: the broken lines
  // this repository really had.
  {
    let index = 0;
    for (const r of REAL_LINES) {
      index += 1;
      const built = buildRealFile(r);
      const name = `real_${index}.rs`;
      const target = path.join(demoDir, name);
      fs.writeFileSync(target, built.text);
      const red = runGate(work);
      const found = parseFindings(red.out).get(`crates/demo/${name}`) || [];
      const inSnippet = found.filter((f) => f.line >= built.firstLine && f.line <= built.lastLine);
      check(
        `the real line is reported as ${r.classId} (${r.what})`,
        inSnippet.some((f) => f.classId === r.classId),
        `lines ${built.firstLine}–${built.lastLine}: found ${JSON.stringify(found.map((f) => f.classId + '@' + f.line))}`,
      );
      fs.unlinkSync(target);
    }
  }

  // ---- 5. the one catalogue line the tool cannot see -------------------
  //
  // It is named here rather than left out: `let after = masked[abs +
  // needle.masked.get(..)` is lexically ordinary — every token in it is a
  // token Rust knows — and no rule of this tool can see the splice in it.
  // The parse gate sees it, because the file does not compile.
  {
    const target = path.join(demoDir, 'real_limit.rs');
    fs.writeFileSync(target, [
      'fn demo() {',
      '    let after = masked[abs + needle.masked.get(x)..];',
      '}',
      '',
    ].join('\n'));
    const red = runGate(work);
    const found = parseFindings(red.out).get('crates/demo/real_limit.rs') || [];
    check(
      'the one catalogue line the tool cannot see is reported as a KNOWN LIMIT',
      !found.some((f) => f.line === 2 && f.classId === 'S1'),
      `the tool claims ${JSON.stringify(found.map((f) => f.classId))} for the line it cannot see`,
    );
    fs.unlinkSync(target);
  }

  // ---- 6. the tree is green again once the defects are gone ------------
  const back = runGate(work);
  check('the tree is green again after the defects are removed', back.code === 0, back.out);

  // ---- 7. the gate writes nothing into the repository ------------------
  //
  // The gate only reads. A gate that rewrites the file it diagnoses would
  // be guessing which of the two versions of a spliced line was meant.
  const repoBefore = fs.statSync(gate).mtimeMs;
  runGate(repoRoot);
  const repoAfter = fs.statSync(gate).mtimeMs;
  check('the gate does not write to itself', repoBefore === repoAfter, 'the gate file changed');
} finally {
  fs.rmSync(work, { recursive: true, force: true });
}

console.log(failures === 0 ? '\nall expectations held' : `\n${failures} expectation(s) failed`);
process.exit(failures === 0 ? 0 : 1);
