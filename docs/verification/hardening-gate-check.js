#!/usr/bin/env node
/*
 * hardening-gate-check.js
 *
 * WHY THIS EXISTS
 * ---------------
 * `crates/core/src/hardening.rs` proves, from inside the Rust test
 * suite, that every `unsafe` in the tree has a declared and annotated
 * justification. That is the primary gate.
 *
 * This file is the *independent* one, and it exists for three reasons:
 *
 *   1. A gate that only runs inside `cargo test` cannot report when the
 *      test binary itself does not build. This one needs nothing but
 *      Node and the source tree, so it still produces a verdict in a
 *      broken-checkout triage.
 *   2. The Rust audit reads `UNSAFE_SITE_IDS` from the same file it is
 *      auditing. This checker re-derives the expected ids from an
 *      INDEPENDENT copy of the table below, so editing the Rust constant
 *      to match a newly-added undeclared `unsafe` does not also silence
 *      the check. That is the one thing a self-referential gate cannot
 *      defend against, and it is the reason this file exists.
 *   3. It also verifies the lint is actually `deny`, which is a manifest
 *      property the Rust side cannot assert about itself.
 *
 * WHAT IT ASSERTS
 * ---------------
 *   1. `[workspace.lints.rust] unsafe_code` is `deny` (or stricter).
 *      `warn` is a finding: it is not enforcement.
 *   2. `milo-core` declares `#![deny(unsafe_code)]` at its crate root.
 *   3. Every real `unsafe` token in the workspace carries an
 *      `#[expect(unsafe_code, reason = "<id>")]` or
 *      `#[allow(unsafe_code, reason = "<id>")]` within the preceding
 *      lines, and `<id>` appears in this file's independent copy of the
 *      allowlist.
 *   4. The independent allowlist and the Rust constant have the same
 *      members. A one-sided edit is a finding.
 *
 * The tokenizer is the same shape as the Rust one: comments, strings,
 * raw strings and char literals are skipped, so `critic.rs`'s rule
 * needles and `phase1_e2e_proof.rs`'s fixtures do not register as
 * undeclared `unsafe`. A grep-based version of this check would produce
 * a dozen phantom findings and be disabled within a week.
 *
 * Exit 0 = clean. Exit 1 = at least one finding.
 *
 * Overridable source root so the self-test can point this at a
 * synthetic tree and prove it actually FAILS:
 *     HARDENING_GATE_ROOT=<dir> node hardening-gate-check.js
 */

'use strict';

const fs = require('fs');
const path = require('path');

const ROOT = process.env.HARDENING_GATE_ROOT
  ? path.resolve(process.env.HARDENING_GATE_ROOT)
  : path.resolve(__dirname, '..', '..');

/*
 * Independent copy of `hardening::UNSAFE_SITE_IDS`.
 *
 * Deliberately duplicated. If this imported the value from the Rust
 * source it would be self-referential: adding an undeclared `unsafe`
 * and adding its id to the Rust table in the same commit would make
 * both gates green, and the whole point of an allowlist is that the
 * addition is a visible, reviewable act. Divergence between the two
 * copies is itself a finding.
 */
const ALLOWED_IDS = new Set([
  'linux.prctl_no_new_privs',
  'linux.seccomp_filter',
  'macos.sandbox_error_string',
  'macos.sandbox_free_error',
  'macos.sandbox_init',
  'network.prctl_no_new_privs',
  'network.seccomp_filter',
  'orchestrator.sigterm_child',
  'platform.geteuid',
  'unix.process_group_kill',
  'windows.job_handle_close',
  'windows.job_handle_send',
  'windows.job_handle_sync',
  'windows.job_object_install',
  'windows.job_object_tree',
]);

/** Lines scanned backwards for the governing attribute. */
const ATTRIBUTE_LOOKBACK = 12;

const findings = [];
function finding(msg) {
  findings.push(msg);
}

function readFile(p) {
  try {
    return fs.readFileSync(p, 'utf8');
  } catch (e) {
    return null;
  }
}

function walk(dir, out) {
  let entries;
  try {
    entries = fs.readdirSync(dir, { withFileTypes: true });
  } catch (e) {
    return out;
  }
  for (const e of entries) {
    if (e.name === 'target' || e.name === '.git' || e.name === 'node_modules') continue;
    const p = path.join(dir, e.name);
    if (e.isDirectory()) walk(p, out);
    else if (e.name.endsWith('.rs')) out.push(p);
  }
  return out;
}

/**
 * Yield `[offset, keywordIndex]` for every `unsafe` lexed in code
 * position. Mirrors `hardening::scan_source` closely enough that the two
 * gates agree; it is a gate, not a parser, and its stated limits are
 * the same ones (no macro expansion, no cfg evaluation).
 */
function unsafePositions(src) {
  const hits = [];
  const n = src.length;
  let i = 0;
  let lineComment = false;
  let blockDepth = 0;
  let str = false;
  let charLit = false;
  let rawH = -1; // >= 0 means inside a raw string with N hashes

  const isIdentStart = (c) => /[A-Za-z_]/.test(c) || c.charCodeAt(0) >= 0x80;
  const isIdentCont = (c) => /[A-Za-z0-9_]/.test(c) || c.charCodeAt(0) >= 0x80;

  while (i < n) {
    const c = src[i];
    const d = src[i + 1];

    if (lineComment) {
      if (c === '\n') lineComment = false;
      i++;
      continue;
    }
    if (blockDepth > 0) {
      if (c === '/' && d === '*') { blockDepth++; i += 2; continue; }
      if (c === '*' && d === '/') { blockDepth--; i += 2; continue; }
      i++;
      continue;
    }
    if (str) {
      if (c === '\\') { i += 2; continue; }
      if (c === '"') str = false;
      else if (c === '\n') str = false;
      i++;
      continue;
    }
    if (charLit) {
      if (c === '\\') { i += 2; continue; }
      if (c === "'") charLit = false;
      else if (c === '\n') charLit = false;
      i++;
      continue;
    }
    if (rawH >= 0) {
      if (c === '"') {
        let j = i + 1;
        let seen = 0;
        while (seen < rawH && src[j] === '#') { seen++; j++; }
        if (seen === rawH) { rawH = -1; i = j; continue; }
      }
      i++;
      continue;
    }

    // code position
    if (c === '/' && d === '/') { lineComment = true; i += 2; continue; }
    if (c === '/' && d === '*') { blockDepth = 1; i += 2; continue; }
    if (c === '"') { str = true; i++; continue; }
    if (c === "'") { charLit = true; i++; continue; }
    if (c === 'b' && d === '"') { str = true; i += 2; continue; }
    if (c === 'b' && d === "'") { charLit = true; i += 2; continue; }
    if (c === 'r' && (d === '"' || d === '#')) {
      let j = i + 1;
      let h = 0;
      while (src[j] === '#') { h++; j++; }
      if (src[j] === '"') { rawH = h; i = j + 1; continue; }
      // `r#ident` (raw identifier) falls through.
    }

    if (isIdentStart(c)) {
      const start = i;
      let j = i;
      while (j < n && isIdentCont(src[j])) j++;
      if (src.slice(start, j) === 'unsafe') hits.push({ start, end: j });
      i = j;
      continue;
    }
    i++;
  }
  return hits;
}

function lineOf(src, offset) {
  let line = 1;
  for (let i = 0; i < offset && i < src.length; i++) if (src[i] === '\n') line++;
  return line;
}

/** The `reason = "<id>"` from the nearest governing attribute above. */
function declaredId(src, keywordOffset) {
  const upto = src.slice(0, keywordOffset);
  const lines = upto.split('\n');
  // `lines` last element is the partial line containing the keyword.
  for (let k = lines.length - 2; k >= Math.max(0, lines.length - 2 - ATTRIBUTE_LOOKBACK); k--) {
    const t = lines[k].trim();
    if (t.startsWith('#[cfg')) continue;
    if (t.startsWith('#[') && t.includes('unsafe_code')) {
      const m = t.match(/reason\s*=\s*"([^"]+)"/);
      return m ? m[1] : null;
    }
    if (t.startsWith('#[') && !t.includes('cfg')) return null;
  }
  return null;
}

// ---------------------------------------------------------------------------
// 1. workspace lint is deny
// ---------------------------------------------------------------------------
const manifestPath = path.join(ROOT, 'Cargo.toml');
const manifest = readFile(manifestPath);
if (manifest === null) {
  finding(`Cargo.toml not readable at ${manifestPath}`);
} else {
  const m = manifest.match(
    /\[workspace\.lints\.rust\][\s\S]*?^unsafe_code\s*=\s*"(\w+)"/m
  );
  if (!m) {
    finding('Cargo.toml: [workspace.lints.rust] has no `unsafe_code` entry');
  } else if (m[1] === 'warn') {
    finding(
      'Cargo.toml: `unsafe_code = "warn"` is not enforcement — a contributor ' +
        'who does not pass -D warnings is stopped by nothing. Use "deny".'
    );
  } else if (m[1] !== 'deny' && m[1] !== 'forbid') {
    finding(`Cargo.toml: unexpected unsafe_code level "${m[1]}" (want deny)`);
  }
}

// ---------------------------------------------------------------------------
// 2. crate root denies it too
// ---------------------------------------------------------------------------
const libPath = path.join(ROOT, 'crates', 'core', 'src', 'lib.rs');
const libSrc = readFile(libPath);
if (libSrc === null) {
  finding(`milo-core lib.rs not readable at ${libPath}`);
} else if (!/#!\[\s*deny\s*\(\s*unsafe_code\s*\)\s*\]/.test(libSrc)) {
  finding(
    'crates/core/src/lib.rs: no `#![deny(unsafe_code)]`. The workspace lint ' +
      'only applies to crates that opt in with `[lints] workspace = true`; ' +
      'the crate root is what makes it unconditional.'
  );
}

// ---------------------------------------------------------------------------
// 3 + 4. every unsafe is annotated with an allowed id, and both
//      allowlists agree
// ---------------------------------------------------------------------------
const rustFiles = walk(path.join(ROOT, 'crates'), []);
rustFiles.push(...walk(path.join(ROOT, 'apps'), []));

let siteCount = 0;
const declaredIds = new Set();

for (const file of rustFiles) {
  const src = readFile(file);
  if (src === null) continue;
  const rel = path.relative(ROOT, file).split(path.sep).join('/');

  for (const hit of unsafePositions(src)) {
    const line = lineOf(src, hit.start);
    siteCount++;
    const id = declaredId(src, hit.start);
    if (!id) {
      finding(
        `${rel}:${line}: undeclared \`unsafe\` — no ` +
          `#[expect(unsafe_code, reason = "<id>")] within ${ATTRIBUTE_LOOKBACK} lines`
      );
    } else if (!ALLOWED_IDS.has(id)) {
      finding(
        `${rel}:${line}: site declares id "${id}", which is not in the ` +
          `independent allowlist. Adding an id to BOTH tables is a ` +
          `deliberate, reviewable act — not something to do in passing.`
      );
    } else {
      declaredIds.add(id);
    }
  }
}

// The Rust constant and this file must list the same members.
const hardeningSrc =
  readFile(path.join(ROOT, 'crates', 'core', 'src', 'hardening', 'mod.rs')) ||
  readFile(path.join(ROOT, 'crates', 'core', 'src', 'hardening.rs'));

if (hardeningSrc === null) {
  finding('crates/core/src/hardening/mod.rs not readable — cannot cross-check UNSAFE_SITE_IDS');
} else {
  const block = hardeningSrc.match(/UNSAFE_SITE_IDS\s*:\s*&\[&str\]\s*=\s*&\[([\s\S]*?)\];/);
  if (!block) {
    finding('crates/core/src/hardening: UNSAFE_SITE_IDS not found');
  } else {
    const rustIds = [...block[1].matchAll(/"([^"]+)"/g)].map((m) => m[1]);
    for (const id of rustIds) {
      if (!ALLOWED_IDS.has(id)) {
        finding(
          `UNSAFE_SITE_IDS in hardening/mod.rs contains "${id}", which this ` +
            `gate does not know. Confirm the addition is intended, then add it ` +
            `here too — the two copies must stay in lockstep.`
        );
      }
    }
    for (const id of ALLOWED_IDS) {
      if (!rustIds.includes(id)) {
        finding(
          `this gate expects id "${id}" but UNSAFE_SITE_IDS no longer contains ` +
            `it. Either the site was deleted (drop the id from both tables) or ` +
            `the Rust table was edited without updating this gate.`
        );
      }
    }
  }
}

// ---------------------------------------------------------------------------
// report
// ---------------------------------------------------------------------------
if (findings.length === 0) {
  process.stdout.write(
    `hardening gate: PASS (${siteCount} unsafe site(s), all annotated with an ` +
      `allowlisted id)\n`
  );
  process.exit(0);
}

process.stdout.write(`hardening gate: FAIL — ${findings.length} finding(s)\n\n`);
for (const f of findings) process.stdout.write(`  ${f}\n`);
process.stdout.write('\n');
process.exit(1);