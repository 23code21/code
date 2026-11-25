#!/usr/bin/env node
// eol-survey.js — report every text file in the repository that contains a CR,
// split into "CR as part of CRLF" (a line-ending choice) and "LONE CR"
// (U+000D not followed by U+000A — a real problem in shell scripts, in
// YAML indentation, and inside Rust string literals).
//
// Run: node tools/eol-survey.js [--lone-only] [--verbose]
// Exit: 0 always (a survey); CI treats a non-empty LONE-CR list as a finding
// via `scripts/run-gates.ps1` if it is ever wired there.

'use strict';

const fs = require('fs');
const path = require('path');

const ROOT = process.env.MILO_REPO_ROOT
  ? path.resolve(process.env.MILO_REPO_ROOT)
  : path.join(__dirname, '..');

const TEXT_EXT = new Set([
  '.rs', '.toml', '.lock', '.sh', '.bash', '.ps1', '.js', '.mjs', '.cjs',
  '.json', '.yml', '.yaml', '.md', '.css', '.html', '.ts', '.tsx', '.jsx',
  '.py', '.txt', '.cfg', '.ini', '.env', '.gitignore', '.gitattributes',
  '.editorconfig', '.sql',
]);

// Directories that are generated, vendored, or not source.
const SKIP_DIR = new Set([
  'target', 'target-milo-studio', 'target-mine', 'target-probe', 'target-r1',
  'target-verify', 'node_modules', '.git', '.github-cache',
]);

const BINARY_EXT = new Set([
  '.png', '.jpg', '.jpeg', '.gif', '.ico', '.icns', '.pdf', '.zip', '.gz',
  '.woff', '.woff2', '.ttf', '.otf', '.wasm', '.so', '.dll', '.exe', '.rlib',
  '.rmeta', '.bin',
]);

function walk(dir, out) {
  for (const e of fs.readdirSync(dir, { withFileTypes: true })) {
    const p = path.join(dir, e.name);
    if (e.isDirectory()) {
      if (SKIP_DIR.has(e.name)) continue;
      walk(p, out);
    } else if (e.isFile()) {
      out.push(p);
    }
  }
  return out;
}

function looksTextual(p) {
  const ext = path.extname(p).toLowerCase();
  if (BINARY_EXT.has(ext)) return false;
  const base = path.basename(p);
  if (base === 'Dockerfile' || base === 'Makefile' || base === 'LICENSE') return true;
  if (base.startsWith('.') && !TEXT_EXT.has(ext)) return true; // dotfiles
  return TEXT_EXT.has(ext);
}

const files = walk(ROOT, []);
const rows = [];

for (const f of files) {
  if (!looksTextual(f)) continue;
  let buf;
  try { buf = fs.readFileSync(f); } catch { continue; }
  let crlf = 0;
  let loneCr = 0;
  for (let i = 0; i < buf.length; i++) {
    if (buf[i] !== 0x0d) continue;
    if (i + 1 < buf.length && buf[i + 1] === 0x0a) crlf++;
    else loneCr++;
  }
  if (crlf === 0 && loneCr === 0) continue;
  rows.push({
    file: path.relative(ROOT, f).replace(/\\/g, '/'),
    crlf,
    loneCr,
    lines: buf.length ? buf.toString('latin1').split('\n').length : 0,
    fullyCrlf: crlf > 0 && loneCr === 0 && crlf >= buf.toString('latin1').split('\n').length - 1,
  });
}

rows.sort((a, b) => a.file.localeCompare(b.file));

const verbose = process.argv.includes('--verbose');
const loneOnly = process.argv.includes('--lone-only');

console.log(JSON.stringify({
  check: 'eol:no-unexpected-carriage-returns',
  filesScanned: files.length,
  filesWithCR: rows.length,
  filesFullyCrlf: rows.filter((r) => r.fullyCrlf).length,
  filesWithLoneCR: rows.filter((r) => r.loneCr > 0).length,
  totalCrlf: rows.reduce((a, r) => a + r.crlf, 0),
  totalLoneCR: rows.reduce((a, r) => a + r.loneCr, 0),
}));

for (const r of rows) {
  if (loneOnly && r.loneCr === 0) continue;
  if (!verbose && r.loneCr === 0 && !r.fullyCrlf) continue;
  const kind = r.loneCr > 0 ? 'LONE-CR' : (r.fullyCrlf ? 'CRLF-ONLY' : 'mixed');
  console.log(
    `  ${kind.padEnd(10)} ${r.file}  crlf=${r.crlf} loneCr=${r.loneCr} lines=${r.lines}`
  );
}
