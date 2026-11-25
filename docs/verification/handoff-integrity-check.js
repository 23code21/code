#!/usr/bin/env node
/*
 * handoff-integrity-check.js
 *
 * WHY THIS EXISTS
 * ---------------
 * MIN-115 built an index of the handoff in a throwaway script and hit
 * three defects, one of which is a document-integrity signal that has
 * not been checked by anything:
 *
 *   "MIN-37 appears twice, at L6347 and L6528"
 *
 * It does not. L6528 is the heading QUOTED INSIDE A CODE FENCE in a
 * block's prose. The script matched quoted text as structure - the same
 * failure as a signature quoted in a doc comment (MIN-108), a `mod`
 * inside a string literal (MIN-109) and a rule id inside a comment
 * (MIN-113).
 *
 * Four times is not a coincidence. That is why this check is a GATE and
 * not another script: a script gets thrown away, and a gate does not.
 *
 * But the duplicate reading is the reason this gate exists at all. The
 * document has two writers. MIN-88 recorded a block DELETED by the
 * concurrent session, and MIN-88.5 a re-append. A duplicate MIN number
 * is the signature of a partial re-append - the same number written
 * twice - and a truncated block is the signature of one being cut in
 * half. Both are cheap to detect and both are silent otherwise.
 *
 * WHAT IT CHECKS
 * --------------
 *   DUPLICATE BLOCK NUMBER   two `## MIN-NN.` at the same level
 *   EMPTY BLOCK              a heading with no body before the next one
 *   NON-ASCII IN OWN BLOCK   this pass writes ASCII; foreign blocks use
 *                            umlauts by convention
 *   CRLF IN OWN BLOCK        same reason - CRLF is the other writer's
 *   BYTE ORDER MARK          a BOM would make the first line unmatchable
 *
 * "OWN" means MIN number >= OWNED_FROM, because MIN-1..MIN-82 are the
 * other session's work. That boundary is a fact about the document, not
 * a judgement about content, and it is printed so a reader can check it.
 *
 * WHAT IT DOES NOT DO
 * -------------------
 * It does not check that a block's NUMBERS are still true. That cannot be
 * derived: MIN-109 says "38 files never compiled" and the gate now says
 * 4, and nothing mechanical connects the prose to the run. MIN-115 lists
 * the superseded blocks instead, by proximity.
 */
'use strict';

const fs = require('fs');
const path = require('path');

const DOC = process.env.HANDOFF_DOC
  ? path.resolve(process.env.HANDOFF_DOC)
  : path.resolve(__dirname, '..', 'V5_ONE_PASS_HANDOFF.md');

const OWNED_FROM = 83;   // this pass wrote MIN-83 onward

const findings = [];
const buf = fs.readFileSync(DOC);

if (buf[0] === 0xEF && buf[1] === 0xBB && buf[2] === 0xBF) {
  findings.push('BYTE ORDER MARK  the document starts with a BOM, which makes the first ' +
    'line unmatchable to any regex anchored at its start');
}
if (buf[0] === 0xEF) findings.push('BOM-PREFIX  the first byte is 0xEF - the file may be UTF-16');

const text = buf.toString('utf8');
/*
 * Two views of the same lines, and the second one exists because of a
 * defect this gate had on its first run.
 *
 * `linesRaw` keeps every byte. `lines` has the trailing CR removed, and
 * matching is done on `lines`.
 *
 * WHY: in JavaScript `.` does not match a LineTerminator, and `$`
 * without the m flag matches only at the end of input. So on a line
 * ending `\r`, the pattern `^(## MIN-\d+)\.\s*(.*)$` cannot match: `.*`
 * stops before the CR and `$` then requires end-of-input, which is past
 * it. A document with CRLF line endings therefore yields ZERO blocks
 * and the gate reports "no duplicate numbers, no non-ASCII, no CRLF" -
 * a clean bill of health produced by an instrument that read nothing.
 *
 * That is MIN-110's failure again, in a document this pass owns: every
 * workflow file is CRLF, and all seven went unread by the same trick.
 *
 * CRLF is still measured, from `linesRaw`, so stripping it for matching
 * does not hide it.
 */
const linesRaw = text.split('\n');
const lines = linesRaw.map(l => (l.endsWith('\r') ? l.slice(0, -1) : l));

/* Fenced code blocks: a heading inside one is a quotation. */
const inFence = new Array(lines.length).fill(false);
let fence = false;
for (let i = 0; i < lines.length; i++) {
  if (/^\s*```/.test(lines[i])) { fence = !fence; inFence[i] = true; continue; }
  inFence[i] = fence;
}

const blocks = [];
for (let i = 0; i < lines.length; i++) {
  if (inFence[i]) continue;
  const m = /^(## MIN-(\d+))\.\s*(.*)$/.exec(lines[i]);
  if (!m) continue;
  blocks.push({ n: parseInt(m[2], 10), start: i, title: m[3] });
}

/*
 * A block ends at:
 *   - the next `## ` heading of ANY kind, OR
 *   - the first `### ` heading that is NOT one of this block's own
 *     numbered subsections.
 *
 * The second clause is the one the document forces. The other writer
 * appends its additions as `### SOVEREIGN-STATIC-2, Addendum C` and
 * `### AAA-NN` - SUB-headings, which land inside whichever `##` block
 * precedes them. With a `##`-only boundary, MIN-88's span swallowed
 * Addendum C (32 non-ASCII characters, umlauts) and MIN-89's swallowed
 * Addendum D, and this gate reported MY blocks as carrying foreign
 * bytes.
 *
 * My own subsections are `### MIN-<n>.<m>` where n is the block's own
 * number, so "mine" is decidable from the block itself - no declared
 * list, no judgement.
 *
 * This is the FOURTH boundary error of the session (after MIN-94,
 * MIN-96 and the `##`-vs-`## MIN-` mistake above). The rule that keeps
 * holding: a boundary must be stated in terms of the document's
 * structure, including the other writer's, not of the subset this pass
 * happens to own.
 */
for (const b of blocks) {
  const ownSub = new RegExp('^###\\s+MIN-' + b.n + '\\.\\d+');
  let end = lines.length;
  for (let j = b.start + 1; j < lines.length; j++) {
    if (inFence[j]) continue;
    if (/^##\s/.test(lines[j])) { end = j; break; }
    if (/^###\s/.test(lines[j]) && !ownSub.test(lines[j])) { end = j; break; }
  }
  b.end = end;
}

const seen = new Map();
const firstSeen = new Map();
for (const b of blocks) {
  if (seen.has(b.n)) {
    const first = firstSeen.get(b.n);
    findings.push('DUPLICATE BLOCK NUMBER  MIN-' + b.n + ' is a top-level heading twice, at ' +
      'line ' + (seen.get(b.n) + 1) + ' and line ' + (b.start + 1) +
      (first && first.title === b.title ? ' (identical titles)' : ' (different titles)') +
      ' - two writers appending the same number is how MIN-88 happened');
  } else {
    firstSeen.set(b.n, b);
  }
  seen.set(b.n, b.start);
}

let nonAscii = 0, crlf = 0, empty = 0;
for (const b of blocks) {
  const body = lines.slice(b.start, b.end);
  const hasBody = body.slice(1).some(l => l.trim() !== '' && !/^#{2,4}\s/.test(l.trim()));
  if (!hasBody) {
    empty++;
    findings.push('EMPTY BLOCK  MIN-' + b.n + ' at line ' + (b.start + 1) +
      ' has a heading and no body - a truncated append looks exactly like this');
  }
  if (b.n < OWNED_FROM) continue;
  const seg = body.join('\n');
  const na = (seg.match(/[^\x00-\x7E]/g) || []).length;
  /* measured on the RAW lines, so the CR-stripping above cannot hide it */
  const cr = linesRaw.slice(b.start, b.end).filter(l => l.endsWith('\r')).length;
  if (na) {
    nonAscii++;
    findings.push('NON-ASCII IN OWN BLOCK  MIN-' + b.n + ' at line ' + (b.start + 1) +
      ' carries ' + na + ' non-ASCII characters; this pass writes ASCII so that a ' +
      'byte-level defect stays detectable');
  }
  if (cr) {
    crlf++;
    findings.push('CRLF IN OWN BLOCK  MIN-' + b.n + ' at line ' + (b.start + 1) +
      ' has ' + cr + ' CRLF line endings; the document uses LF and the other ' +
      'writer\'s CRLF are accounted for separately');
  }
}

const own = blocks.filter(b => b.n >= OWNED_FROM);

console.log('handoff-integrity-check  (static, no Rust toolchain)');
console.log('');
console.log('  document : ' + path.basename(DOC));
console.log('  measured : ' + new Date().toISOString());
console.log('');
console.log('structure');
console.log('  lines                     : ' + lines.length);
console.log('  fenced regions            : ' + (inFence.filter(Boolean).length > 0 ? 'present, skipped' : 'none'));
console.log('  top-level MIN blocks      : ' + blocks.length);
console.log('  of which OWN (MIN >= ' + OWNED_FROM + ') : ' + own.length);
console.log('  duplicate numbers         : ' +
  findings.filter(f => f.startsWith('DUPLICATE')).length);
console.log('  empty blocks              : ' + empty);
console.log('  non-ASCII in own blocks   : ' + nonAscii);
console.log('  CRLF in own blocks        : ' + crlf);
console.log('');
console.log('findings: ' + findings.length);
for (const f of findings) console.log('  FINDING  ' + f);

process.exit(findings.length > 0 ? 1 : 0);