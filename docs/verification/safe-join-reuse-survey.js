#!/usr/bin/env node
/*
 * safe-join-reuse-survey (18.10.2026) - who writes the workspace
 * containment loop, and what does their copy miss?
 *
 * SURVEY, never a verdict: the exit code is 0 by convention, read the
 * output. The question exists because the same drift class was found
 * twice in one pass:
 *
 *   * 29 private copies of the link predicate, consolidated into
 *     `checkpoint::is_link_like` (now 34 call sites in 17 modules, and
 *     `link-rule-check.js` guards it);
 *   * `edit.rs::resolve_workspace_path`, rewritten on 18.10., which
 *     re-implements the lexical half inline and is NARROWER than the
 *     canonical helper - no reserved-device-name check, no dot-only
 *     component check - while its comment claims "no second
 *     implementation".
 *
 * `invariants.rs:2009-2029` states the project's own doctrine on this:
 * "Two lexical copies of a security boundary is one too many: they
 * drift, and the weaker one is the one that gets audited as if it were
 * the real thing." It also says what to do with a local rule that is
 * strictly BROADER: keep it in front of the delegation, name it, do not
 * widen the shared helper.
 *
 * So the useful output is not "this is wrong" - it is the per-site
 * checklist, so whoever owns the boundary can decide site by site.
 * That is why this file counts and compares and never says FAIL.
 */
'use strict';

const fs = require('fs');
const path = require('path');

const ROOT = process.argv[2] ? path.resolve(process.argv[2]) : path.resolve(__dirname, '..', '..');

function walk(dir, out) {
  out = out || [];
  let entries;
  try {
    entries = fs.readdirSync(dir, { withFileTypes: true });
  } catch {
    return out;
  }
  for (const e of entries) {
    if (e.name === 'target' || e.name === 'node_modules' || e.name.startsWith('.')) continue;
    const p = path.join(dir, e.name);
    if (e.isDirectory()) walk(p, out);
    else if (e.name.endsWith('.rs')) out.push(p);
  }
  return out;
}

// The checks `tools::safe_join` performs, as patterns that can be seen
// in a body. Order is the order `safe_join` applies them.
const CHECKS = [
  ['empty', /is_empty\(\)/],
  ['length cap', /MAX_PATH_BYTES|MAX_PATH_LEN|>\s*\d{3,}\s*\)/],
  ['NUL', /contains\('\\0'\)|contains\("\\0"\)|'\\0'/],
  ['control chars', /is_control\(\)|is_ascii_control/],
  ['tilde', /['"]~['"]|starts_with\("~"\)|starts_with\('~'\)/],
  ['absolute', /is_absolute\(\)|starts_with\(['"][\/\\]/],
  ['parent dir', /ParentDir|"(\.\.)"/],
  ['UNC', /UNC/],
  ['extended-length', /\\\\\?\\\\|extended-length/],
  ['drive letter', /as_alphabetic\(\)|drive-letter/],
  ['dot-only component', /dot-only|all\(\|c\| c == '\\.'\)/],
  ['reserved device name', /reserved|is_reserved_windows_name/],
  ['lexical containment', /starts_with\(root\)|starts_with\(&?self\.root\)/],
];

// A "containment loop" is a body that joins a root with a caller-supplied
// path AND proves containment itself. Calling the canonical helper is the
// other shape, and is counted separately.
// What makes a containment loop. `join(` + `starts_with(` alone found
// `parse_event`, `extract_python` and `send_message` - a parser, an
// extractor and a chat function, none of which confines anything. So
// the join must be onto a ROOT-looking receiver with a caller-supplied
// PATH-looking argument, and the function must actually take a path.
const JOIN_ROOT = /\b(root|workspace|canon_root|base|ws|home|self\.root|self\.workspace)\s*\.\s*join\s*\(/;
const JOIN_PATH_ARG = /\.join\s*\(\s*&?\s*(path|rel|p|rel_path|input|name)\b/;
const PROVES = /starts_with\(/;
const TRAVERSAL_EVIDENCE = /ParentDir|"(\.\.)"|is_absolute\(\)/;
// `canonicalize` counts as containment evidence on its own. A site that
// proves containment by resolution needs NO `..` and no absolute-path
// check - so demanding traversal evidence in order to FIND it hid
// exactly the sites whose caveat matters most to print. The
// `prove-` companion caught this: two of its five cases came back
// empty for that reason.
const CONTAINMENT_EVIDENCE = new RegExp(
  '(' + TRAVERSAL_EVIDENCE.source + ')|(\\.canonicalize\\s*\\()',
);
const TAKES_PATH = /fn\s+[a-z_0-9]+\s*\([^)]*(path|rel)\b/i;
// A `safe_join(` mention inside a DOC COMMENT is prose, not a call: the
// real finding in `edit.rs` was swallowed by this rule on the first
// pass, which is the worst possible way for a detector to fail.
const CALLS_CANONICAL = /^[^\/]*\bsafe_join\s*\(/m;

// The body must be the FUNCTION's body, not the next 70 lines. The
// first version used a fixed window and produced 82 "sites", every one
// of them reporting 13/13 checks absent - including functions whose own
// body plainly contains `is_empty()`. A window that overlaps the
// following functions cannot answer "what does this one check".
function bodyOf(lines, i) {
  let depth = 0;
  let started = false;
  const out = [];
  for (let k = i; k < lines.length && k < i + 400; k++) {
    const l = lines[k];
    out.push(l);
    for (const ch of l) {
      if (ch === '{') { depth++; started = true; }
      else if (ch === '}') depth--;
    }
    if (started && depth <= 0) break;
  }
  return out.join('\n');
}

// An `fn` is an item, not a closure: the nearest preceding NON-COMMENT,
// NON-BLANK line is a brace, `pub`, an attribute, `impl`, or another
// `fn`.
//
// The comment skip is load-bearing. The version before it rejected every
// DOCUMENTED `pub fn`, because a `///` line does not start with `{`,
// `pub` or `#[` - and `resolve_workspace_path`, the one copy I know
// exists, is documented. The survey reported 0 sites, which is a louder
// failure than reporting too many.
function isItem(lines, i) {
  for (let k = i - 1; k >= 0 && k >= i - 12; k--) {
    const l = lines[k].trim();
    if (l === '' || l.startsWith('//')) continue;
    return /^(\{|\}|pub\b|pub\(|#\[|impl\b|unsafe\b|async\b|fn\b|const\b|static\b|use\b)/.test(l);
  }
  return true;
}

const sites = [];
const canonicalUsers = [];

for (const f of walk(path.join(ROOT, 'crates')).concat(walk(path.join(ROOT, 'apps')))) {
  const src = fs.readFileSync(f, 'utf8');
  if (src.length < 200) continue;
  const rel = path.relative(ROOT, f).split(path.sep).join('/');
  if (rel.endsWith('tools.rs')) continue; // the canonical helper itself
  const lines = src.split(/\r?\n/);

  let usesCanonical = false;
  lines.forEach((line) => {
    if (/\bsafe_join\s*\(/.test(line) && !/fn safe_join/.test(line)) usesCanonical = true;
  });

  lines.forEach((line, i) => {
    if (/^\s*(\/\/|\*)/.test(line)) return;
    const m = line.match(/^\s*(?:pub(?:\([^)]*\))?\s+)?(?:async\s+)?fn\s+([a-z_0-9]+)/);
    if (!m) return;
    const name = m[1];
    if (name === 'safe_join') return;
    const above = lines.slice(Math.max(0, i - 4), i).join('\n');
    if (/#\[(tokio::)?test\]/.test(above)) return; // a test is not a site
    if (!isItem(lines, i)) return;
    const body = bodyOf(lines, i);
    if (!TAKES_PATH.test(line)) return;
    if (!(JOIN_ROOT.test(body) || JOIN_PATH_ARG.test(body))) return;
    if (!PROVES.test(body) || !CONTAINMENT_EVIDENCE.test(body)) return;
    // A body that CALLS safe_join on a real code line is a user, not a
    // copy. Prose in a doc comment does not count as a call.
    if (CALLS_CANONICAL.test(body)) return;

    const have = CHECKS.filter(([, re]) => re.test(body)).map(([n]) => n);
    const missing = CHECKS.filter(([n]) => !have.includes(n)).map(([n]) => n);
    const canonicalizes = /\.canonicalize\s*\(/.test(body);
    sites.push({ file: rel, line: i + 1, name, missing, canonicalizes, fileUsesCanonical: usesCanonical });
  });

  if (usesCanonical) canonicalUsers.push(rel);
}

console.log('safe-join-reuse-survey  (survey; the exit code is not a verdict)');
console.log('root : ' + ROOT);
console.log('');
console.log('files that call the canonical helper: ' + canonicalUsers.length);
console.log('sites that re-implement the containment loop: ' + sites.length);
console.log('');
for (const s of sites.sort((a, b) => b.missing.length - a.missing.length || a.file.localeCompare(b.file))) {
  console.log(`  ${s.file}:${s.line}  ${s.name}   (${s.missing.length}/${CHECKS.length} canonical checks not seen in the body)`);
  console.log(`      not seen: ${s.missing.join(', ') || 'none'}`);
  console.log(`      the same file also calls safe_join: ${s.fileUsesCanonical ? 'yes' : 'no'}`);
  if (s.canonicalizes) {
    console.log('      NOTE: it canonicalises before proving containment, which covers');
    console.log('            `..` AND links by resolution rather than by pattern -');
    console.log('            a check not seen here is not a protection not present.');
  }
}
console.log('');
console.log('READ THIS BEFORE READING THE LIST ABOVE.');
console.log('  "not seen in the body" is NOT "not checked". Three ways a site can');
console.log('  be sound while matching nothing here:');
console.log('    1. it proves containment by CANONICALISING rather than lexically -');
console.log('       that covers `..`, symlinks and junctions by resolution;');
console.log('    2. it delegates to a helper in another module;');
console.log('    3. its threat model is narrower (a fixed base dir, no caller input).');
console.log('  Verified example on this tree:');
console.log('    apps/desktop/src-tauri/src/main.rs:1501 read_workspace_file');
console.log('      showed 10 of 13 "not seen" and is SOUND - it canonicalises the');
console.log('      joined path and compares canonical forms, which is strictly');
console.log('      stronger than the lexical rules it does not use.');
console.log('  The list is therefore a READING QUEUE, not a findings list.');
console.log('canonical check list, in the order tools::safe_join applies them:');
CHECKS.forEach(([n], i) => console.log(`  ${String(i + 1).padStart(2)}. ${n}`));
console.log('');
console.log(
  sites.length
    ? 'A site is a DRIFT RISK, not a verdict. The project\'s own rule\n' +
      '  (invariants.rs) is that local rules strictly BROADER than the\n' +
      '  canonical helper are fine in front of a delegation - so a site\n' +
      '  missing checks may be an intentional narrowing or a plain copy.\n' +
      '  Only a human who owns the boundary can tell which is which.'
    : 'no inline copies found'
);
console.log(JSON.stringify({ summary: true, canonicalUsers: canonicalUsers.length, copies: sites.length }));