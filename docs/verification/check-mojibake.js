// Does the source still speak UTF-8 on purpose?
//
// `encoding-check.js` looks for U+FFFD, the character a decoder emits when
// it gives up. That is the *loud* damage. The quiet kind is worse and it
// shipped here twice: bytes that were meant as UTF-8 get decoded as cp1252
// on the way into a file. The file is still valid UTF-8 afterwards, every
// decoder accepts it, and the characters are simply other characters:
//
//   em-dash U+2014  (E2 80 94)  ->  "â€""  three characters
//   "ü"      U+00FC  (C3 BC)     ->  "Ã¼"    two characters
//   U+FFFD   (EF BF BD)          ->  "ï¿½"   three characters
//
// Two real costs, both measured in this repository on 22 October 2026:
//
//   * a user-visible message read "usage: /rollback [n] â€" n must be at
//     least 1" — the mangled dash is inside the text somebody copies.
//   * a gate that mutates the source BYTE FOR BYTE (the rollback selftest)
//     silently stopped matching, and reported "the mutation changes the
//     source" as a failure. A test that cannot find its own target looks
//     broken for a reason nobody can see.
//
// There is a third shape that is not mojibake but causes the same class of
// damage: U+2011, a NON-BREAKING HYPHEN. A writer with smart typography
// leaves it where a plain ASCII hyphen belongs; it survives every decoder,
// renders almost like "-", and breaks byte-exact comparisons the same way.
//
// This gate therefore checks SHAPES, not characters. It does not forbid the
// German product strings the desktop really ships ("Milo speichert Medien
// lokal", capabilities.rs), the em-dashes the house style uses in comments,
// the arrows, the box drawing or the Japanese fixtures: those are chosen.
// The five shapes below are never chosen.
//
// Point it at another tree:  MILO_REPO_ROOT=<dir> node check-mojibake.js
// It reads. It never repairs anything.

'use strict';

const fs = require('fs');
const path = require('path');

const ROOT = process.env.MILO_REPO_ROOT
  ? path.resolve(process.env.MILO_REPO_ROOT)
  : path.resolve(__dirname, '..', '..');

const ROOTS = [
  path.join(ROOT, 'crates'),
  path.join(ROOT, 'apps'),
];

// Never a source directory, in any tree.
const SKIP = new Set(['target', 'node_modules', 'attic', 'dist', 'build']);

// What each shape means, and what the repair is. The repair text is the
// point of the gate: "broken" costs an hour per file, "the dash is a
// non-breaking hyphen, write '-'" costs a minute.
const SHAPES = [
  {
    name: 'cp1252-decoded three-byte character',
    re: /\u00E2\u20AC/g,
    // E2 80 xx decoded as cp1252: U+00E2, U+20AC (the 0x80 slot), then the
    // third byte's cp1252 character.
    says: 'the byte sequence E2 80 xx was read as cp1252 instead of UTF-8',
    fix: 're-encode the text back to cp1252 bytes and decode them as UTF-8 (an em-dash or a curly quote comes back)',
  },
  {
    name: 'cp1252-decoded two-byte character (C3 xx)',
    re: /\u00C3[\u0080-\u00BF]/g,
    says: 'the byte sequence C3 xx was read as cp1252 instead of UTF-8',
    fix: 'the same round trip: cp1252 bytes, decoded as UTF-8 (usually an umlaut or an "e"-accent comes back)',
  },
  {
    name: 'cp1252-decoded two-byte character (C2 xx)',
    re: /\u00C2[\u0080-\u00BF]/g,
    says: 'the byte sequence C2 xx was read as cp1252 instead of UTF-8',
    fix: 'the same round trip: cp1252 bytes, decoded as UTF-8',
  },
  {
    name: 're-encoded replacement character',
    re: /\u00EF\u00BF\u00BD/g,
    says: 'EF BF BD (U+FFFD) was itself decoded as cp1252 and written out again',
    fix: 'decode those three characters back to the single U+FFFD, so encoding-check.js can see the original damage',
  },
  {
    name: 'non-breaking hyphen',
    re: /\u2011/g,
    says: 'U+2011 is here, a hyphen that does not break and is not ASCII',
    fix: "write a plain ASCII '-' (in a string somebody copies) or the em-dash '—' (in prose); never U+2011",
  },
];

const SOURCE_EXT = new Set(['.rs', '.js', '.ts', '.css', '.html']);

function walk(dir, files) {
  let entries;
  try {
    entries = fs.readdirSync(dir, { withFileTypes: true });
  } catch {
    return;
  }
  for (const e of entries) {
    if (e.isDirectory()) {
      if (SKIP.has(e.name)) continue;
      walk(path.join(dir, e.name), files);
    } else if (e.isFile()) {
      const ext = path.extname(e.name).toLowerCase();
      if (SOURCE_EXT.has(ext)) files.push(path.join(dir, e.name));
    }
  }
}

// Show the damage without letting the console re-mangle it: the offending
// characters are printed as code points next to readable context.
function snippet(line, index, len) {
  const from = Math.max(0, index - 28);
  const to = Math.min(line.length, index + len + 28);
  const piece = line.slice(from, to);
  const shown = Array.from(piece)
    .map((ch) => {
      const c = ch.codePointAt(0);
      return c > 126 ? '<U+' + c.toString(16).toUpperCase().padStart(4, '0') + '>' : ch;
    })
    .join('');
  return (from > 0 ? '...' : '') + shown + (to < line.length ? '...' : '');
}

function scanFile(file) {
  const hits = [];
  let text;
  try {
    text = fs.readFileSync(file, 'utf8');
  } catch (err) {
    hits.push({ line: 0, shape: 'unreadable', detail: String(err) });
    return hits;
  }
  const lines = text.split('\n');
  for (let i = 0; i < lines.length; i++) {
    for (const shape of SHAPES) {
      shape.re.lastIndex = 0;
      let m;
      while ((m = shape.re.exec(lines[i])) !== null) {
        hits.push({
          line: i + 1,
          shape: shape.name,
          detail: shape.says,
          fix: shape.fix,
          text: snippet(lines[i], m.index, m[0].length),
        });
        // Do not report the same character twice on one line.
        break;
      }
    }
  }
  return hits;
}

const files = [];
for (const r of ROOTS) walk(r, files);
files.sort();

let findings = 0;
for (const f of files) {
  const hits = scanFile(f);
  if (hits.length === 0) continue;
  const rel = path.relative(ROOT, f).replace(/\\/g, '/');
  console.log('  ' + rel);
  for (const h of hits) {
    findings++;
    console.log(`    ${h.shape}  line ${h.line}`);
    console.log(`         | ${h.text}`);
    console.log(`         ${h.detail}`);
    console.log(`         FIX: ${h.fix}`);
  }
}

if (findings > 0) {
  console.log(`\n${findings} finding(s) in ${files.length} source file(s)`);
  console.log('the file is valid UTF-8 and still wrong: these shapes are never written on purpose');
  process.exit(1);
}

console.log('mojibake check: ' + files.length + ' source file(s)');
console.log('  ok   no file carries a cp1252 shape, a re-encoded U+FFFD, or a non-breaking hyphen');
process.exit(0);
