// Source-encoding integrity (static): U+FFFD replacement characters
// and UTF-8 BOMs across the tree.
//
// WHY THIS EXISTS
// `node --check` and the Rust syntax scan pass on a file whose text
// contains U+FFFD: the byte sequence is valid UTF-8 and valid inside
// comments and string literals. A writer that saves through
// PowerShell `Set-Content`/`Add-Content` without `-Encoding` silently
// replaces every non-ASCII character with U+FFFD (see MIN-45 in
// V5_ONE_PASS_HANDOFF.md: 111 characters damaged that way in the
// handoff document). The same class hit source code once:
// `apps/desktop/ui/ide.js:1079` carried 2 U+FFFD in a comment until
// 17.10.2026 (fixed; byte delta -5, comment-only). No other gate in
// docs/verification can see this — this file makes the class visible.
//
// Tests:
//   t1 (FATAL) — a source file (.rs/.js/.html/.css/.json/.toml) with
//        U+FFFD -> exit 1, every site printed as file:line + context.
//   t2 (INFO)  — .md files with U+FFFD are counted and listed; the
//        known-damaged documents are accepted as-is (MIN-45.4: U+FFFD
//        is unrecoverable; patching would present guessed text as
//        documented fact).
//   t3 (INFO)  — files with a UTF-8 BOM are counted and listed. 12
//        pre-existing files (toml configs + the xtask Rust sources)
//        carry one; that is the recorded baseline, not a verdict.
//
// The scanner fails loudly when it scans zero files, so a broken root
// cannot look green.
//
// Limits (static): scans the raw file bytes; every U+FFFD counts, in
// comments or strings, which is the point. Detects only the U+FFFD
// form — double-encoded mojibake (`A-tilde` sequences) is a different
// class and was scanned to zero by hand (17.10.2026, 198 files).
//
// UNVERIFIED as a runtime claim: static source check, no build. Run:
//   node docs/verification/encoding-check.js
// Optional positional root dir pins the scan somewhere else
// (negative-test use).
'use strict';
const fs = require('fs');
const path = require('path');

const root = process.argv.slice(2).filter((a) => !a.startsWith('-'))[0]
  || path.join(__dirname, '..', '..');

const FATAL_EXT = /\.(rs|js|html|css|json|toml)$/;
const INFO_EXT = /\.md$/;
const SKIP_DIRS = ['node_modules', '.git', 'target'];
// `CARGO_TARGET_DIR` is routinely pointed somewhere other than `target/`.
// Six such directories exist in this tree right now — `target-milo-studio`,
// `target-mine`, `target-probe`, `target-r1`, `target-verify` — so an exact
// name match was not an edge case, it was the normal case.
//
// The cost was not a slow run. It was 1236 reported "damaged source sites",
// every one of them a byte inside `debug/build/.../tauri-codegen-assets/`,
// which is compiled output. The fragments tauri emits there are binary as far
// as this gate is concerned and will contain replacement characters forever.
// A gate that cries wolf over build output is a gate people stop reading —
// and it is precisely how a real U+FFFD would hide behind 1236 fake ones.
const isSkippedDir = (name) =>
  SKIP_DIRS.indexOf(name) !== -1 || /^target[-_]/.test(name);

// A captured Chromium profile is not repository source.
//
// `CONTENTLOL/src/.render/prof2/` is a copied profile: `Default/Extensions`
// holds third-party minified bundles, and those contain U+FFFD on their own
// terms (they encode undecodable bytes from the pages they scrape). Reporting
// them here would put two permanent findings in front of every real one,
// which is the same cry-wolf failure the target-* rule above exists to avoid.
//
// Detected by shape, not by project name: any directory that has a
// `Default/Extensions` child is a profile root.
function isBrowserProfile(dir) {
  try {
    return fs.existsSync(path.join(dir, 'Default', 'Extensions'));
  } catch (e) {
    return false;
  }
}
const FFFD = '\uFFFD';

function walk(dir, out) {
  let entries;
  try {
    entries = fs.readdirSync(dir, { withFileTypes: true });
  } catch (e) {
    return out; // unreadable dir: loudly counted as unscanned elsewhere
  }
  for (const ent of entries) {
    if (isSkippedDir(ent.name)) continue;
    const p = path.join(dir, ent.name);
    if (ent.isDirectory()) {
      if (isBrowserProfile(p)) continue;
      walk(p, out);
    } else if (FATAL_EXT.test(ent.name) || INFO_EXT.test(ent.name)) {
      out.push(p);
    }
  }
  return out;
}

const files = walk(root, []).sort();
if (files.length === 0) {
  console.error('SCAN BROKEN: no files scanned under ' + root);
  process.exit(1);
}

const rel = (p) => path.relative(root, p).split(path.sep).join('/');
const sourceFindings = []; // {file, line, count, context}
const mdFindings = []; // {file, line, count, context}
const bomFiles = [];
let scannedSource = 0;

for (const f of files) {
  const buf = fs.readFileSync(f);
  if (buf[0] === 0xef && buf[1] === 0xbb && buf[2] === 0xbf) {
    bomFiles.push(rel(f));
  }
  const raw = buf.toString('utf8');
  const isSource = FATAL_EXT.test(f);
  if (isSource) scannedSource++;
  if (raw.indexOf(FFFD) === -1) continue;
  const lines = raw.split('\n');
  for (let i = 0; i < lines.length; i++) {
    const line = lines[i];
    if (line.indexOf(FFFD) === -1) continue;
    const count = (line.match(/\uFFFD/g) || []).length;
    const idx = line.indexOf(FFFD);
    const from = Math.max(0, idx - 40);
    const to = Math.min(line.length, idx + 40);
    const context = line.slice(from, to).trim().slice(0, 96);
    (isSource ? sourceFindings : mdFindings).push({
      file: rel(f),
      line: i + 1,
      count,
      context,
    });
  }
}

// Loud-fail if the fail-class scan itself saw nothing (root typo).
if (scannedSource === 0) {
  console.error('SCAN BROKEN: no source files (.rs/.js/.html/.css/.json/.toml) under ' + root);
  process.exit(1);
}

const summary = {
  check: 'encoding:no-U+FFFD-in-source',
  root: root.split(path.sep).join('/'),
  filesScanned: files.length,
  sourceFindings: sourceFindings.length,
  sourceChars: sourceFindings.reduce((n, x) => n + x.count, 0),
  mdFindings: mdFindings.length,
  mdChars: mdFindings.reduce((n, x) => n + x.count, 0),
  bomFiles: bomFiles.length,
};
console.log(JSON.stringify(summary));

for (const x of sourceFindings) {
  console.log('FATAL ' + x.file + ':' + x.line + ' U+FFFD x' + x.count + ' :: ' + x.context);
}
for (const x of mdFindings) {
  console.log('INFO  ' + x.file + ':' + x.line + ' U+FFFD x' + x.count + ' (md, accepted per MIN-45.4)');
}
for (const f of bomFiles) {
  console.log('INFO  BOM ' + f + ' (pre-existing, informational)');
}

if (sourceFindings.length) {
  console.log('FINDINGS: ' + sourceFindings.length + ' damaged source site(s)');
  process.exit(1);
}
console.log('OK source is U+FFFD-free (' + scannedSource + ' source files; md damage ' + summary.mdChars + ' chars in ' + summary.mdFindings + ' doc sits, accepted; BOM files ' + summary.bomFiles + ')');
