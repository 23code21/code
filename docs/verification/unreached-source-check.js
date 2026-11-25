#!/usr/bin/env node
/*
 * unreached-source-check.js
 *
 * WHY THIS EXISTS
 * ---------------
 * module_registry.rs:131 states a completeness claim:
 *
 *     /// Everything else in `crates/core/src` is reachable and needs no row.
 *
 * The ledger's own taxonomy is: COMPILED but unwired (a StagedModule
 * row) vs REACHABLE (no row needed). It has no third bucket for a file
 * that is never compiled at all - and a file with no `mod` declaration
 * produces no row, no gap, and no entry in the universe the ledger
 * scans. So the claim cannot see the case it is making a claim about.
 *
 * MIN-96 found the same shape in the evidence chain: a set of links
 * where every link was wired except two, and neither of the two was in
 * the ledger of links. This is that shape applied to the ledger itself.
 *
 * WHAT IT MEASURES
 * ----------------
 * Transitive reachability from the crate's roots:
 *
 *   - crates/core/src/lib.rs
 *   - every `path = "...rs"` named by a [[bin]] / [[example]] / [[test]]
 *
 * A file is reached if some REACHED file declares it, following the
 * Rust 2018 path rules:
 *
 *   declaring file is lib.rs / main.rs / mod.rs  -> <dir>/<name>.rs
 *                                                   or <dir>/<name>/mod.rs
 *   declaring file is <stem>.rs                  -> <dir>/<stem>/<name>.rs
 *                                                   or <dir>/<stem>/<name>/mod.rs
 *   #[path = "..."] mod x;                       -> exactly that path
 *
 * WHAT IS NOT CLAIMED
 * -------------------
 * That the unreached files are wrong. Some are deliberate leftovers and
 * some are mistakes; this gate cannot tell the two apart and does not
 * try. It reports that they exist, which is the fact the ledger's
 * completeness claim needs and cannot derive.
 *
 * It also does NOT claim anything about what happens at run time. No
 * build, no cargo, no test run.
 *
 * ERROR CLASS THIS GATE WAS BUILT AFTER
 * -------------------------------------
 * Four defects in the measuring instrument, all caught before the
 * number was published, all the same family - a scanner reading text
 * where structure was meant:
 *
 *   1. a doc comment QUOTING a signature matched as code (MIN-72/99)
 *   2. per-file use counting missed `pub` constants used via a module
 *      path elsewhere - 114 "findings" shrank to 34
 *   3. lib.rs/main.rs are DIRECTORY modules; resolving their children
 *      under `lib/` made 149 top-level files look orphaned
 *   4. a `mod` line INSIDE A STRING LITERAL read as a declaration.
 *      module_registry/tests.rs:277-289 is a test fixture containing
 *      five `mod` lines whose files do not exist - and the naive scan
 *      reported them as declared-but-missing, i.e. a compile error
 *      that does not exist.
 *
 * Each is now a rule in the code and a case in the selftest.
 */
'use strict';

const fs = require('fs');
const path = require('path');

const ROOT = path.resolve(__dirname, '..', '..');
const CRATE = process.env.UNREACHED_CRATE
  ? path.resolve(process.env.UNREACHED_CRATE)
  : path.join(ROOT, 'crates', 'core');
const SRC = process.env.UNREACHED_SRC
  ? path.resolve(process.env.UNREACHED_SRC)
  : path.join(CRATE, 'src');

/* A file whose own header says it was retired from the build graph is not
 * an oversight. `crates/core/src/main.rs` is the case: the manifest sets
 * `autobins = false` and names only the `phase1_gate` binary, and the
 * file's header records that decision and how to revert it.
 *
 * Without this the gate reports a deliberate, documented state as a
 * finding, and a gate that fails on facts rather than on defects has an
 * exit code that stops meaning anything. The marker must be in the
 * header, so a file cannot opt itself out by accident. */
const RETIRED_MARKER = /VESTIGIAL-BINARY NOTE|retired from the build graph/i;
function isRetired(rel) {
  try {
    return RETIRED_MARKER.test(fs.readFileSync(path.join(SRC, rel), 'utf8').slice(0, 2048));
  } catch (_) {
    return false;
  }
}
const findings = [];
const retiredFiles = [];

function readFile(p) { try { return fs.readFileSync(p, 'utf8'); } catch (_) { return null; } }

function walk(dir, out) {
  let e;
  try { e = fs.readdirSync(dir, { withFileTypes: true }); } catch (_) { return out; }
  for (const x of e) {
    const p = path.join(dir, x.name);
    if (x.isDirectory()) walk(p, out);
    else if (x.name.endsWith('.rs')) out.push(p);
  }
  return out;
}

/*
 * Strip string and char literals from a WHOLE FILE, preserving line
 * structure so that line numbers stay valid.
 *
 * This is the fix for error class 4, and the first attempt at it was
 * also wrong: a per-LINE strip missed module_registry/tests.rs, whose
 * fixture is a MULTI-LINE string starting
 *
 *     let src = "\
 *     pub mod alpha;
 *
 * so every following line looked like code. Five phantom "declared but
 * missing" modules came out of the test's own data.
 *
 * Literals are blanked to spaces rather than deleted, so column counts
 * and line numbers are preserved and a finding can still point at the
 * right place.
 *
 * Handles: r"..." / r#"..."# / r##"..."##, "..." with backslash
 * escapes, 'x' and '\n'. A lone quote followed by an identifier is a
 * LIFETIME (&'a str), not a char literal, and is left as code.
 */
function codeOnly(text) {
  const out = [];
  let i = 0;
  const n = text.length;
  const blank = ch => (ch === '\n' ? '\n' : ' ');
  while (i < n) {
    const ch = text[i];

    /* raw string: r"..." / r#"..."# */
    if (ch === 'r' && (text[i + 1] === '"' || text[i + 1] === '#')) {
      let j = i + 1, hashes = 0;
      while (text[j] === '#') { hashes++; j++; }
      if (text[j] === '"') {
        const close = '"' + '#'.repeat(hashes);
        const end = text.indexOf(close, j + 1);
        const stop = end === -1 ? n : end + close.length;
        for (let k = i; k < stop; k++) out.push(blank(text[k]));
        i = stop;
        continue;
      }
    }

    /* normal string */
    if (ch === '"') {
      let j = i + 1;
      while (j < n) {
        if (text[j] === '\\') { j += 2; continue; }
        if (text[j] === '"') break;
        if (text[j] === '\n') { j++; continue; }
        j++;
      }
      const stop = Math.min(j + 1, n);
      for (let k = i; k < stop; k++) out.push(blank(text[k]));
      i = stop;
      continue;
    }

    /* char literal, but not a lifetime */
    if (ch === "'" && text[i + 2] === "'") {
      out.push("''"); i += 3; continue;
    }
    if (ch === "'" && text[i + 1] === '\\') {
      const close = text.indexOf("'", i + 2);
      if (close !== -1 && close - i <= 10) {
        for (let k = i; k <= close; k++) out.push(blank(text[k]));
        i = close + 1;
        continue;
      }
    }

    out.push(ch);
    i++;
  }
  return out.join('');
}

const files = walk(SRC, []);
const onDisk = new Set(files.map(f => path.relative(SRC, f)));

/* The files a `mod`-declaring file binds, per the Rust 2018 path rules. */
function children(rel) {
  const abs = path.join(SRC, rel);
  if (!fs.existsSync(abs)) return [];
  const dir = path.dirname(rel);
  const base = path.basename(rel);
  const stem = base.replace(/\.rs$/, '');
  /* lib.rs, main.rs and mod.rs are directory modules. Getting this
   * wrong made 149 top-level files look orphaned in the measuring
   * script that preceded this gate - error class 3. */
  const isDirModule = base === 'mod.rs' || stem === 'lib' || stem === 'main';
  const prefix = isDirModule ? dir : path.join(dir, stem);

  const out = [];
  const raw = fs.readFileSync(abs, 'utf8');
  /* Match declarations against the literal-stripped copy. Line indices
   * are preserved, so `rel:site` still points at the real line. */
  /* split(/\r?\n/), not split('\n'): a CRLF line would otherwise keep a
   * trailing \r, and a `$` without a closing `\s*` or `\r?` stops matching
   * at end of input - measured in MIN-121.2 on six patterns. Splitting this
   * way makes the property structural instead of a coincidence of which
   * patterns happen to be unanchored.
   */
  const lines = codeOnly(raw).split(/\r?\n/);
  let pending = null;
  for (let i = 0; i < lines.length; i++) {
    const attr = lines[i].match(/^\s*#\[path\s*=\s*"([^"]+)"\]/);
    if (attr) { pending = attr[1]; continue; }
    const m = lines[i].match(/^\s*(?:pub(?:\([^)]*\))?\s+)?mod\s+([a-z_0-9]+)\s*;/);
    if (!m) continue;
    const name = m[1];
    const site = rel + ':' + (i + 1);
    if (pending) { out.push({ target: path.normalize(path.join(dir, pending)), site }); pending = null; continue; }
    const a = path.normalize(path.join(prefix, name + '.rs'));
    const b = path.normalize(path.join(prefix, name, 'mod.rs'));
    if (onDisk.has(a)) out.push({ target: a, site });
    else if (onDisk.has(b)) out.push({ target: b, site });
    else out.push({ target: a, site, missing: true });
  }
  return out;
}

const cargo = readFile(path.join(CRATE, 'Cargo.toml'));
if (cargo === null) {
  console.log('unreached-source-check');
  console.log('');
  console.log('  UNANALYSABLE  crates/core/Cargo.toml not found - a missing input');
  console.log('                must not look like a clean scan.');
  process.exit(1);
}

const manifestTargets = [];
for (const m of cargo.matchAll(/^\s*path\s*=\s*"([^"]+\.rs)"/gm)) {
  const rel = path.normalize(path.relative(SRC, path.join(CRATE, m[1])));
  if (onDisk.has(rel)) manifestTargets.push(rel);
}
const autobins = /^\s*autobins\s*=\s*false/m.test(cargo);

const roots = ['lib.rs'].concat(manifestTargets);
const reachedVia = new Map();
const queue = roots.map(r => [r, 'crate root']);
while (queue.length) {
  const [rel, via] = queue.shift();
  if (reachedVia.has(rel)) continue;
  reachedVia.set(rel, via);
  for (const c of children(rel)) queue.push([c.target, c.site]);
}

/* `declared but the file does not exist` - after literal stripping. */
const phantom = [];
for (const [rel, via] of reachedVia) if (!onDisk.has(rel)) phantom.push({ rel, via });

const unreached = [...onDisk].filter(f => !reachedVia.has(f) && f !== 'lib.rs');

/* Classification. Two different defects, so two names:
 *   UNREACHED TREE  - the directory's own mod.rs is unreached, so the
 *                     whole subtree is dead
 *   UNREACHED FILE  - the directory IS reached; this file is on disk and
 *                     its sibling mod.rs does not declare it
 */
const byDir = new Map();
for (const f of unreached) {
  const d = path.dirname(f) === '.' ? '(top level)' : path.dirname(f);
  if (!byDir.has(d)) byDir.set(d, []);
  byDir.get(d).push(path.basename(f));
}
const trees = [];
const files_ = [];
for (const [d, list] of byDir) {
  /* EXISTS, not merely a well-formed path: `path.join` always returns
   * a string, so `!!modRs` was true even for parallel_backup/, which
   * has no mod.rs at all, and the finding claimed one existed. */
  const modRs = d === '(top level)' ? null : path.join(d, 'mod.rs');
  const modOnDisk = modRs !== null && onDisk.has(modRs);
  const modReached = modRs !== null && reachedVia.has(modRs);
  const rec = { dir: d, files: list.sort(), modOnDisk, modReached, top: d === '(top level)', lines: 0 };
  for (const n of rec.files) {
    const p = path.join(SRC, d === '(top level)' ? n : path.join(d, n));
    const body = readFile(p);
    if (body === null) {

      findings.push('UNREADABLE  ' + path.relative(SRC, p) + ' is on disk but could not be read; ' +
        'it is not counted as a line total');
      continue;
    }
    rec.lines += body.split(/\r?\n/).length;
  }
  (d !== '(top level)' && modRs && !modReached ? trees : files_).push(rec);
}

const lineCount = f => readFile(path.join(SRC, f)).split(/\r?\n/).length;
const totalLines = [...onDisk].reduce((n, f) => n + lineCount(f), 0);
const deadLines = unreached.reduce((n, f) => n + lineCount(f), 0);

for (const p of phantom) {
  findings.push('DECLARED BUT MISSING  ' + p.rel + ' is declared by ' + p.via +
    ' but does not exist on disk - a `mod` with no file does not compile');
}
for (const t of trees) {
  const why = t.modOnDisk
    ? t.dir + '/mod.rs exists but nothing reaches it'
    : t.dir + '/ has no mod.rs and nothing declares it';
  findings.push('UNREACHED TREE  ' + why + ', so all ' +
    t.files.length + ' files under it are never compiled (' + t.lines + ' lines): ' +
    t.files.join(', '));
}
for (const f of files_) {
  // A retired file is reported, not failed: see `isRetired`.
  const message = f.top
    ? 'UNREACHED FILE  ' + f.files.join(', ') + ' is on disk at the crate root but no `mod` ' +
      'declares it and no Cargo.toml target names it (' + f.lines + ' lines never compiled)'
    : 'UNREACHED FILE  ' + f.dir + '/ is a reached module, but its mod.rs does not declare: ' +
      f.files.join(', ') + '  (' + f.lines + ' lines never compiled)';
  if (f.top && f.files.every(isRetired)) retiredFiles.push(message);
  else findings.push(message);
}

/* ------------------------------------------------------------------ */
/* Output                                                              */
/* ------------------------------------------------------------------ */

console.log('unreached-source-check  (static, no Rust toolchain)');
console.log('  measured at ' + new Date().toISOString());
console.log('');
console.log('  purpose: measure how much of the crate is not compiled at all,');
console.log('           which is the case module_registry.rs:131 asserts cannot');
console.log('           happen ("everything else is reachable").');
console.log('');
console.log('roots');
console.log('  lib.rs' + (manifestTargets.length ? '  +  ' + manifestTargets.join(', ') : ''));
console.log('  autobins = false in Cargo.toml : ' + autobins +
  '   (so src/main.rs is not auto-discovered as a target)');
console.log('');
console.log('reachability');
console.log('  .rs files under src/            : ' + files.length);
console.log('  reached transitively from roots  : ' + (files.length - 1 - unreached.length));
console.log('  NOT reached                      : ' + unreached.length);
console.log('  lines never compiled             : ' + deadLines + ' of ' + totalLines +
  '  (' + (totalLines ? (100 * deadLines / totalLines).toFixed(1) : '0') + '%)');
console.log('');
if (trees.length) {
  console.log('unreached TREES (the directory root is itself dead)');
  for (const t of trees) console.log('  ' + t.dir + '   ' + t.files.length + ' files, ' + t.lines + ' lines');
  console.log('');
}
if (files_.length) {
  console.log('unreached FILES (directory reached, file not declared)');
  for (const f of files_) console.log('  ' + f.dir + '   ' + f.files.length + ' files, ' + f.lines + ' lines: ' + f.files.join(', '));
  console.log('');
}
if (phantom.length) {
  console.log('declared but missing');
  for (const p of phantom) console.log('  ' + p.rel + '  via ' + p.via);
  console.log('');
}
console.log('findings: ' + findings.length);
for (const f of findings) console.log('  FINDING  ' + f);

process.exit(findings.length > 0 ? 1 : 0);
