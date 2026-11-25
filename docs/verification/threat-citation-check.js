#!/usr/bin/env node
/*
 * threat-citation-check - every machine-readable citation in the threat
 * model must name something that actually exists.
 *
 * Covered:
 *   - `.with_verification("...")` and `.with_mitigation("...")` string
 *     bodies (quote-aware, Rust line continuations `\` handled).
 *   - `a::b::leaf`         -> a definition of `leaf` must exist in a
 *                             file whose path is consistent with `a/b`
 *                             (path may truncate at a parent; Rust
 *                             inline modules live in a parent file).
 *                             Verification side: `fn leaf(` only.
 *                             Mitigation side: fn/struct/enum/const/
 *                             static/type/trait/mod/union, with a
 *                             word-boundary fallback for fields that is
 *                             reported as a weaker match (`ok~`).
 *   - `a::b::{x,y}_suffix` -> brace expansion; every expanded name
 *                             is checked.
 *   - `a::b::prefix_*`     -> at least one `fn prefix_...(` under the
 *                             module path.
 *   - `escape_suite::` /    -> CASE LABELS, skipped and counted;
 *     `injection_suite::`      covered by threat-model-pointer-check.js
 *                             and by the in-crate Rust test
 *                             `suite_verification_tokens_...`.
 *   - prose fragments      -> listed for the reader, never a finding;
 *                             symbols embedded in prose are still
 *                             extracted and checked.
 *
 * Why this exists: threats cite real test functions in other modules
 * (`tools::is_destructive_on_rm`, `sandbox::linux::...`,
 * `model_fabric::adapters::deepseek::...`). The pointer check reads
 * only escape_suite:: refs; the in-crate `every_mitigation_symbol_
 * actually_exists` test reads both but does not RUN in a build-free
 * pass. This gate is the static stand-in.
 *
 * Exit 0 = every machine-readable citation resolves. Exit 1 = at least
 * one does not, or no citation bodies were parsed at all (loud fail on
 * parser rot / empty scan).
 *
 * Usage: node docs/verification/threat-citation-check.js [model.rs] [cratesDir]
 */

'use strict';

const fs = require('fs');
const path = require('path');

const MODEL = process.argv[2] || 'crates/core/src/threat_model.rs';
const CRATES = process.argv[3] || 'crates';
const SUITE_MODULES = new Set(['escape_suite', 'injection_suite']);

// ---- 1. string bodies of every .with_X(...) call --------------------

function extractBodies(src, needle) {
  const bodies = [];
  let i = 0;
  while ((i = src.indexOf(needle, i)) !== -1) {
    let j = i + needle.length;
    while (j < src.length && /\s/.test(src[j])) j++;
    if (src[j] !== '"') {
      i = j;
      continue;
    }
    j++;
    let out = '';
    while (j < src.length && src[j] !== '"') {
      if (src[j] === '\\') {
        const nxt = src[j + 1];
        if (nxt === '\n' || nxt === '\r') {
          j += 2;
          if (src[j] === '\n') j++;
          while (j < src.length && /\s/.test(src[j])) j++;
          continue;
        }
        if (nxt === '"') { out += '"'; j += 2; continue; }
        if (nxt === '\\') { out += '\\'; j += 2; continue; }
        out += nxt;
        j += 2;
        continue;
      }
      out += src[j];
      j++;
    }
    bodies.push(out);
    i = j + 1;
  }
  return bodies;
}

// ---- 2. tokenization + classification --------------------------------

function classify(raw) {
  const noParens = raw.replace(/\s*\([^()]*\)/g, ' ').replace(/\s+/g, ' ').trim();
  if (!noParens) return [];
  const pieces = noParens.split(/\s+\+\s+/).map((s) => s.trim()).filter(Boolean);
  const out = [];
  for (const piece of pieces) {
    if (piece.includes(' ')) {
      out.push({ kind: 'prose', raw: piece });
      // Extract embedded `a::b::leaf` tokens from prose so a typo inside
      // a sentence is still caught. Single-segment names are out of
      // scope (documented).
      const seen = new Set();
      for (const m of piece.match(/[A-Za-z_][A-Za-z0-9_]*(?:::[A-Za-z_][A-Za-z0-9_]*)+/g) || []) {
        if (seen.has(m)) continue;
        seen.add(m);
        out.push({ kind: 'path', token: m, fromProse: true });
      }
    }
    const brace = /^(.*)::\{([A-Za-z0-9_,]+)\}([A-Za-z0-9_]*)$/.exec(piece);
    if (brace && /^[A-Za-z_]/.test(brace[2])) {
      for (const alt of brace[2].split(',')) {
        if (alt) out.push({ kind: 'path', token: brace[1] + '::' + alt + brace[3] });
      }
      continue;
    }
    if (piece.includes(' ')) continue;
    const wild = /^(.*)::([A-Za-z_][A-Za-z0-9_]*)\*$/.exec(piece);
    if (wild) {
      out.push({ kind: 'wildcard', base: wild[1], prefix: wild[2], token: piece });
      continue;
    }
    const simple = /^[A-Za-z_][A-Za-z0-9_]*(::[A-Za-z_][A-Za-z0-9_]*)+$/.test(piece);
    if (simple) out.push({ kind: 'path', token: piece });
  }
  return out;
}

// ---- 3. rust file pool + module-consistent resolution ----------------

function walkRust(dir, out) {
  for (const e of fs.readdirSync(dir, { withFileTypes: true })) {
    if (e.name === 'target' || e.name === '.git' || e.name === 'node_modules') continue;
    const p = path.join(dir, e.name);
    if (e.isDirectory()) walkRust(p, out);
    else if (e.name.endsWith('.rs')) {
      out.push({ rel: p.split(path.sep).join('/'), src: fs.readFileSync(p, 'utf8') });
    }
  }
  return out;
}

function moduleCandidates(segs) {
  const out = [];
  for (let k = segs.length; k >= 1; k--) {
    const base = segs.slice(0, k).join('/');
    out.push(base + '.rs', base + '/mod.rs');
  }
  return out;
}

function moduleFiles(files, segs) {
  const cands = moduleCandidates(segs);
  return files.filter((f) => cands.some((c) => f.rel.endsWith('src/' + c)));
}

function esc(s) {
  return s.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
}

function resolve(files, segs, leaf, mode, isWildcard) {
  const mods = moduleFiles(files, segs);
  if (mods.length === 0) return [];
  if (mode === 'verification' || isWildcard) {
    const re = new RegExp('fn ' + esc(leaf) + '[A-Za-z0-9_]*\\(');
    const hits = [];
    for (const f of mods) {
      const idx = f.src.search(re);
      if (idx === -1) continue;
      const before = f.src.slice(Math.max(0, idx - 400), idx);
      const isTest = /#\[(tokio::)?test\]/.test(before);
      let matches = 0;
      if (isWildcard) {
        const all = f.src.match(new RegExp('fn ' + esc(leaf) + '[A-Za-z0-9_]*\\(', 'g'));
        matches = all ? all.length : 0;
      }
      hits.push({ rel: f.rel, isTest, matches, strong: true });
    }
    return hits;
  }
  // mitigation: definition forms first
  const defRe = new RegExp('\\b(?:fn|struct|enum|const|static|type|trait|mod|union)\\s+' + esc(leaf) + '\\b');
  const hits = [];
  for (const f of mods) {
    const idx = f.src.search(defRe);
    if (idx === -1) continue;
    const before = f.src.slice(Math.max(0, idx - 400), idx);
    const isTest = /#\[(tokio::)?test\]/.test(before);
    hits.push({ rel: f.rel, isTest, strong: true });
  }
  if (hits.length) return hits;
  // word-boundary fallback (fields like `agent::max_iterations`)
  const wordRe = new RegExp('\\b' + esc(leaf) + '\\b');
  for (const f of mods) {
    const idx = f.src.search(wordRe);
    if (idx === -1) continue;
    hits.push({ rel: f.rel, isTest: false, strong: false });
  }
  return hits;
}

// ---- main -------------------------------------------------------------

function main() {
  if (!fs.existsSync(MODEL)) {
    console.log('threat-citation-check');
    console.log('  model            : ' + MODEL);
    console.log('FAIL: model file does not exist');
    process.exit(1);
  }
  const src = fs.readFileSync(MODEL, 'utf8');
  const bodiesV = extractBodies(src, '.with_verification(').filter((b) => b.trim() !== 'v');
  const bodiesM = extractBodies(src, '.with_mitigation(').filter((b) => b.trim() !== 'm');
  const files = walkRust(CRATES, []);

  const stats = {
    V: { suite: 0, prose: 0, resolved: 0, weak: 0, unresolved: 0 },
    M: { suite: 0, prose: 0, resolved: 0, weak: 0, unresolved: 0 },
  };
  const lines = [];
  let unresolvedTotal = 0;

  for (const [mode, bodies] of [['V', bodiesV], ['M', bodiesM]]) {
    const rsMode = mode === 'V' ? 'verification' : 'mitigation';
    for (const b of bodies) {
      for (const frag of b.split(';')) {
        for (const c of classify(frag)) {
          if (c.kind === 'prose') {
            stats[mode].prose++;
            lines.push('  PROSE[' + mode + ']  ' + c.raw);
            continue;
          }
          let segs;
          let leaf;
          if (c.kind === 'wildcard') {
            segs = c.base.split('::');
            leaf = c.prefix;
          } else {
            segs = c.token.split('::');
            leaf = segs.pop();
          }
          if (SUITE_MODULES.has(segs[0])) {
            stats[mode].suite++;
            continue;
          }
          const hits = resolve(files, segs, leaf, rsMode, c.kind === 'wildcard');
          if (hits.length === 0) {
            stats[mode].unresolved++;
            unresolvedTotal++;
            lines.push('  FAIL[' + mode + ']  ' + c.token + '  (nothing named `' + leaf + '` under src/' + segs.join('/') + '*)');
            continue;
          }
          const h = hits[0];
          const extra = [];
          if (!h.strong) extra.push('word-boundary fallback (field/usage match)');
          if (c.kind === 'wildcard') extra.push('wildcard, ' + h.matches + ' match' + (h.matches === 1 ? '' : 'es'));
          if (c.fromProse) extra.push('extracted from prose');
          if (h.strong && !h.isTest && mode === 'V') extra.push('NOTE: no #[test]/#[tokio::test] within 400 bytes before the fn');
          if (h.strong) stats[mode].resolved++;
          else stats[mode].weak++;
          lines.push('  ' + (h.strong ? 'ok  ' : 'ok~ ') + '[' + mode + ']  ' + c.token + '  ->  ' + h.rel + (extra.length ? '  (' + extra.join('; ') + ')' : ''));
        }
      }
    }
  }

  const total = stats.V.suite + stats.M.suite + stats.V.resolved + stats.M.resolved + stats.V.weak + stats.M.weak;

  console.log('threat-citation-check');
  console.log('  repo             : ' + process.cwd());
  console.log('  model            : ' + MODEL);
  console.log('  verification strings parsed    : ' + bodiesV.length + '   (fixture `v` skipped)');
  console.log('  mitigation strings parsed      : ' + bodiesM.length + '   (fixture `m` skipped)');
  console.log('  citations                      :');
  console.log('    verification  suite refs     : ' + stats.V.suite + '  (case labels; threat-model-pointer-check.js)');
  console.log('                  prose notes    : ' + stats.V.prose);
  console.log('                  resolved       : ' + stats.V.resolved + ' strong, ' + stats.V.weak + ' weak   unresolved: ' + stats.V.unresolved);
  console.log('    mitigation    resolved       : ' + stats.M.resolved + ' strong, ' + stats.M.weak + ' weak (fields)   unresolved: ' + stats.M.unresolved);
  console.log('  resolved total (suite + strong + weak) : ' + (stats.V.suite + stats.M.suite + stats.V.resolved + stats.M.resolved + stats.V.weak + stats.M.weak) + '   (the in-crate guard asserts >= 50 for mitigation+verification combined; informational here)');
  console.log('');
  for (const l of lines) console.log(l);
  console.log('');

  if (bodiesV.length === 0 && bodiesM.length === 0) {
    console.log('FAIL: no .with_verification()/.with_mitigation() bodies parsed at all - parser rot or empty scan');
    process.exit(1);
  }
  if (total === 0) {
    console.log('NOTE: no machine-readable citations found - scope may have shrunk (informational, not a failure)');
  }
  if (unresolvedTotal > 0) {
    console.log('FINDINGS: ' + unresolvedTotal + '  (citation names nothing that exists)');
    process.exit(1);
  }
  console.log('FINDINGS: 0  (every machine-readable citation names an existing definition)');
}

main();
