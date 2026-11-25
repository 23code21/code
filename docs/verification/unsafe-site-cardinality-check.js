#!/usr/bin/env node
/*
 * unsafe-site-cardinality-check.js
 *
 * WHY THIS EXISTS
 * ---------------
 * The `hardening` module holds an allowlist of `unsafe` sites:
 *
 *   crates/core/src/hardening/mod.rs:237
 *     pub const UNSAFE_SITE_IDS: &[&str] = &[ ... 13 ids ... ];
 *
 * Every genuinely-required `unsafe` carries
 *
 *   #[expect(unsafe_code, reason = "<id>")]
 *
 * and mod.rs:57-64 states the rule: the `reason` is "not prose but a
 * stable id from UNSAFE_SITE_IDS", and `audit` derives the mapping from
 * the source on every test run.
 *
 * `FindingKind` (mod.rs:739-749) has four blocking classes:
 * UndeclaredFile, UndeclaredSite, StaleDeclaration, MalformedId.
 *
 * NONE of them says anything about CARDINALITY. An id may cover any
 * number of sites, and no class notices.
 *
 * Measured today: 13 ids, 14 real annotation sites, and exactly one id
 * covering two:
 *
 *   platform.geteuid -> hardening/uid.rs:93  and  hardening/uid.rs:112
 *
 * Of those two, the first guards `libc::getuid()` (uid.rs:100) while
 * its reason says `geteuid`. The SAFETY comment immediately below it
 * (uid.rs:95) names `getuid` correctly. So the human-facing
 * justification is right and the machine-facing id is wrong - which is
 * the worse order, because the id is what `audit` reads and what any
 * grep uses.
 *
 * WHY THIS IS NOT gate-selftest.js's job
 * --------------------------------------
 * `hardening-gate-check.js` reads UNSAFE_SITE_IDS and mod.rs but does
 * NOT read uid.rs, and contains no occurrence of "unique",
 * "cardinality" or "MalformedId". This gate is additive, not a
 * restatement.
 *
 * THE COMMENT FILTER IS LOAD-BEARING
 * ---------------------------------
 * mod.rs:913 contains, inside a doc comment, the literal text
 *
 *   /// `#[expect(unsafe_code, reason = "linux.seccomp_filter")]` is found by
 *
 * A first version of this gate counted that as a site and reported
 * `linux.seccomp_filter -> 2 sites`, which is exactly the MIN-72 shape:
 * a detector reading a doc comment that quotes a construct as if it
 * were the construct. The comment filter is one line and it is the
 * difference between 14 sites and 15.
 *
 * Exit 0 = no finding. Exit 1 = at least one finding.
 */

'use strict';

const fs = require('fs');
const path = require('path');

const ROOT = path.resolve(__dirname, '..', '..');
const CORE = process.env.UNSAFE_ID_CORE
  ? path.resolve(process.env.UNSAFE_ID_CORE)
  : path.join(ROOT, 'crates', 'core');

const findings = [];
function readFile(p) { try { return fs.readFileSync(p, 'utf8'); } catch (_) { return null; } }

/* ------------------------------------------------------------------ */
/* 1. The allowlist                                                     */
/* ------------------------------------------------------------------ */

const modRs = readFile(path.join(CORE, 'src', 'hardening', 'mod.rs'));
if (modRs === null) {
  console.log('unsafe-site-cardinality-check');
  console.log('  UNANALYSABLE  crates/core/src/hardening/mod.rs not found');
  process.exit(1);
}

const ids = [];
{
  /* split(/\r?\n/), not split('\n'): a CRLF line would otherwise keep a
   * trailing \r, and a `$`-anchored pattern stops matching at end of
   * input. This gate is CRLF-safe today because every pattern it uses is
   * unanchored - a property of the patterns, not of the gate. MIN-121.2.
   */
  const lines = modRs.split(/\r?\n/);
  let inList = false;
  for (const line of lines) {
    if (/pub const UNSAFE_SITE_IDS/.test(line)) { inList = true; continue; }
    if (!inList) continue;
    const m = line.match(/^\s*"([a-z_]+\.[a-z_]+)"\s*,?\s*$/);
    if (m) { ids.push(m[1]); continue; }
    if (/^\s*\];/.test(line)) break;
  }
}
if (ids.length === 0) {
  console.log('unsafe-site-cardinality-check');
  console.log('  UNANALYSABLE  UNSAFE_SITE_IDS parsed as 0 ids');
  process.exit(1);
}

/* ------------------------------------------------------------------ */
/* 2. Every real annotation                                             */
/* ------------------------------------------------------------------ */

function walk(dir, out) {
  let entries;
  try { entries = fs.readdirSync(dir, { withFileTypes: true }); } catch (_) { return out; }
  for (const e of entries) {
    const p = path.join(dir, e.name);
    if (e.isDirectory()) walk(p, out);
    else if (e.name.endsWith('.rs')) out.push(p);
  }
  return out;
}

const files = walk(path.join(CORE, 'src'), []);

const COMMENT = /^\s*(?:\/\/|\/\/\/|\/\/!)/;
const sites = new Map();      /* id -> [{file, line}] */
const seenFiles = new Set();
/*
 * Every `reason = "..."` value, whatever its shape.
 *
 * My first version matched only `"<letters>.<letters>"` and dropped
 * everything else silently. A fixture with `reason = "not.in.the.table"`
 * - three dots - therefore did not appear ANYWHERE in the output: not
 * as a site, not as an unknown id, not as a finding. An id the gate
 * cannot parse is exactly the id nobody is looking at, and silence is
 * the failure mode this whole pass has been removing.
 *
 * So the raw value is captured first and classified afterwards:
 * in-table, not-in-table, or unparseable shape. All three are printed.
 *
 * TWO LOOSENESSES FOUND BY THE SELFTEST, both kept out:
 *
 * 1. The first pattern was `reason\s*=\s*"([^"]*)"`, which matches any
 *    VARIABLE named reason. On the real tree that pulled in eight
 *    `let reason = "model returned unparseable JSON"`-style
 *    assignments from mission.rs, agent.rs, agent_loop.rs,
 *    invariants.rs, orchestrator.rs and task_supervisor.rs - none of
 *    which is a lint attribute. The pattern now requires the attribute
 *    form `#[expect|allow(unsafe_code, reason = "..."`.
 *
 * 2. The pattern still accepts a `#[allow]`, even though mod.rs:60
 *    states that `expect` rather than `allow` "is the load-bearing
 *    choice". That mismatch is `audit`'s business, not this gate's; it
 *    is accepted here so a site is never INVISIBLE, and the count is
 *    visible in the output so the choice can be checked by eye.
 */
const rawReasons = [];

for (const f of files) {
  const rel = path.relative(ROOT, f).replace(/\\/g, '/');
  if (/^crates\/core\/tests\//.test(rel)) continue;   /* integration tests */
  const text = readFile(f);
  if (text === null) continue;
  seenFiles.add(rel);
  const lines = text.split(/\r?\n/);
  for (let i = 0; i < lines.length; i++) {
    /* The load-bearing line. mod.rs:913 quotes an attribute inside a
     * doc comment; without this filter it counts as a site. */
    if (COMMENT.test(lines[i])) continue;
    const rm = lines[i].match(
      /#\[\s*(?:expect|allow)\s*\(\s*unsafe_code\s*,\s*reason\s*=\s*"([^"]*)"/);
    if (!rm) continue;
    rawReasons.push({ id: rm[1], file: rel, line: i + 1 });
    const m = rm[1].match(/^([a-z_]+\.[a-z_]+)$/);
    if (!m) continue;
    if (!sites.has(m[1])) sites.set(m[1], []);
    sites.get(m[1]).push({ file: rel, line: i + 1 });
  }
}

/* ------------------------------------------------------------------ */
/* 3. Cardinality                                                       */
/* ------------------------------------------------------------------ */

/*
 * Declared exceptions. One today.
 *
 * platform.geteuid covers two sites in hardening/uid.rs - the real uid
 * at :93 and the effective uid at :112. hardening/uid.rs:35-38
 * documents that four former ids were collapsed into this one
 * deliberately ("one audited geteuid, four call sites"), so the
 * SHARING is intended.
 *
 * What is not intended, and what is declared here rather than silently
 * tolerated, is that the :93 site guards `libc::getuid()` while
 * carrying a reason that says `geteuid`.
 */
/*
 * `sandbox/process_tree.rs` is the second mechanism with more than one
 * annotation site per id, and the sharing is the point: the Windows job
 * object and the Unix process group are each ONE mechanism with several
 * FFI calls inside it. Five `CreateJobObjectW`/`OpenProcess`/`CloseHandle`
 * sites are one job-object tree; two `getpgid`/`kill` sites are one
 * process-group kill. Splitting them into one id per call would make the
 * table unreadable and would hide the mechanism behind the call.
 */
const DECLARED_MULTI = [
  'platform.geteuid',
  'unix.process_group_kill',
  'windows.job_object_tree',
];

let totalSites = 0;
for (const s of sites.values()) totalSites += s.length;

for (const id of ids) {
  const list = sites.get(id) || [];
  if (list.length === 1) continue;
  if (list.length === 0) continue;   /* StaleDeclaration's job, not ours */
  if (DECLARED_MULTI.includes(id)) continue;
  findings.push('UNEXPECTED CARDINALITY  id `' + id + '` covers ' + list.length +
    ' annotation sites (' + list.map(s => s.file + ':' + s.line).join(', ') +
    ') but is not declared as a shared id');
}

for (const id of ids) {
  if (!DECLARED_MULTI.includes(id)) continue;
  if ((sites.get(id) || []).length === 1) {
    findings.push('DECLARED LIST STALE  id `' + id + '` is declared as shared but now has only ONE site');
  }
}

/* An annotation using an id that is not in the table is UndeclaredSite's
 * job; report the count so a reader can see both numbers. Anything the
 * id SHAPE does not fit is MalformedId's job in Rust, and is likewise
 * reported here rather than dropped. */
const unknownIds = new Set();
for (const [id] of sites) if (!ids.includes(id)) unknownIds.add(id);
const unparseable = rawReasons.filter(r => !/^[a-z_]+\.[a-z_]+$/.test(r.id));

/* ------------------------------------------------------------------ */
/* 4. Classification: does the id's first component name its file?      */
/* ------------------------------------------------------------------ */

/*
 * mod.rs:747-748 gives MalformedId's reason: an id that does not use
 * the `<file>.<symbol>` convention "would make it impossible to tell
 * which file an id belongs to".
 *
 * That is a claim about the ids' first component. Reported, NOT
 * asserted: three groups use a component that is not a filename, and
 * whether that is a defect or a naming habit is the owner's call.
 */
const fileStems = new Set([...seenFiles].map(f => path.basename(f, '.rs')));
const naming = [];
for (const id of ids) {
  const first = id.split('.')[0];
  const list = sites.get(id) || [];
  const carriers = [...new Set(list.map(s => path.basename(s.file, '.rs')))];
  const namesItsFile = carriers.length > 0 && carriers.every(c => c === first);
  if (!namesItsFile) naming.push({ id, first, carriers });
}

/* ------------------------------------------------------------------ */

console.log('unsafe-site-cardinality-check  (static, no Rust toolchain)');
console.log('');
console.log('inputs');
console.log('  ids in UNSAFE_SITE_IDS        : ' + ids.length);
console.log('  .rs files scanned             : ' + files.length + '  (crates/core/src, tests/ excluded)');
console.log('  real annotation sites         : ' + totalSites + '   (comment lines filtered)');
console.log('');
console.log('cardinality');
console.log('  ids with exactly one site    : ' +
  ids.filter(i => (sites.get(i) || []).length === 1).length);
console.log('  ids declared as shared       : ' + DECLARED_MULTI.length);
for (const id of DECLARED_MULTI) {
  const list = sites.get(id) || [];
  console.log('    ' + id.padEnd(28) + list.length + ' site(s): ' +
    list.map(s => s.file + ':' + s.line).join(', '));
}
console.log('  ids with 0 sites (stale)     : ' +
  ids.filter(i => (sites.get(i) || []).length === 0).length +
  '   <- StaleDeclaration\'s class, not asserted here');
console.log('  ids used but not in the table : ' + unknownIds.size +
  (unknownIds.size ? ' (' + [...unknownIds].join(', ') + ')' : '') +
  '   <- UndeclaredSite\'s class');
console.log('  reason strings of unparseable shape: ' + unparseable.length +
  (unparseable.length
    ? '\n    ' + unparseable.map(r => '"' + r.id + '" at ' + r.file + ':' + r.line).join('\n    ')
    : '') +
  "\n    <- MalformedId's class. Printed rather than dropped: an id this");
console.log('       gate cannot parse is exactly the id nobody is looking at.');
console.log('');
console.log("does an id's first component name the file it lives in?");
console.log('  (MalformedId mod.rs:747 gives "impossible to tell which file an id');
console.log('   belongs to" as the reason for the convention. Reported, not asserted.)');
if (naming.length === 0) console.log('  (every id names its file)');
for (const n of naming) {
  console.log('  ' + n.id.padEnd(30) + 'component "' + n.first + '"  lives in: ' +
    (n.carriers.join(', ') || '(no site found)'));
}
console.log('');
console.log('declared shared ids: ' + DECLARED_MULTI.length);
for (const id of DECLARED_MULTI) {
  const list = sites.get(id) || [];
  console.log('  ' + id.padEnd(28) + (list.length > 1 ? 'still shared (' + list.length + ' sites)' : 'NO LONGER SHARED  <-- stale'));
}
console.log('');
console.log('findings: ' + findings.length);
for (const f of findings) console.log('  FINDING  ' + f);

process.exit(findings.length > 0 ? 1 : 0);