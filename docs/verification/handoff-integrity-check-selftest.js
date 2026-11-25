#!/usr/bin/env node
/*
 * handoff-integrity-check-selftest.js
 *
 * Two of these cases exist because this session produced that failure
 * four times: quoted text read as structure.
 *
 *   case 3  a `## MIN-NN.` heading inside a CODE FENCE is a quotation.
 *           Without the fence check, this gate reports a DUPLICATE
 *           BLOCK NUMBER for a heading the document only cites. The real
 *           document does exactly this: line 6528 quotes MIN-37's own
 *           heading inside a ``` fence.
 *   case 7  the other writer nests its additions as `###` sub-headings
 *           inside a `##` block. With a `##`-only boundary, those
 *           foreign bytes get attributed to the preceding block and this
 *           gate reports 32 non-ASCII characters in a block that has
 *           none.
 */
'use strict';

const fs = require('fs');
const os = require('os');
const path = require('path');
const { execFileSync } = require('child_process');

const GATE = path.resolve(__dirname, 'handoff-integrity-check.js');
const results = [];
const check = (name, cond, detail) => results.push({ name, ok: !!cond, detail: detail || '' });

function fixture(lines, asBuffer) {
  const d = fs.mkdtempSync(path.join(os.tmpdir(), 'handoff-fx-'));
  const p = path.join(d, 'HANDOFF.md');
  const text = lines.join('\n') + '\n';
  fs.writeFileSync(p, asBuffer ? Buffer.concat([asBuffer, Buffer.from(text, 'utf8')]) : text);
  return p;
}

function run(doc) {
  try {
    return { code: 0, out: execFileSync(process.execPath, [GATE],
      { env: Object.assign({}, process.env, { HANDOFF_DOC: doc }), encoding: 'utf8' }) };
  } catch (e) {
    return { code: e.status, out: (e.stdout || '') + (e.stderr || '') };
  }
}

const HEAD = '# Handoff';

function block(n, body) {
  return ['', '## MIN-' + n + '. Block ' + n, '', body || 'Ein Absatz.', '', '### MIN-' + n + '.1 Teil', '', 'Text.', ''];
}

/* 1. A clean document. */
{
  const p = fixture([HEAD].concat(block(83), block(84)));
  const r = run(p);
  check('a clean document has no findings', r.code === 0 && /findings: 0/.test(r.out),
    'exit=' + r.code + '  ' + (r.out.match(/FINDING.*/) || [''])[0]);
  check('both blocks are counted as own blocks',
    /of which OWN \(MIN >= 83\) : 2/.test(r.out),
    (r.out.match(/of which OWN[^\n]*/) || [''])[0].trim());
  fs.rmSync(path.dirname(p), { recursive: true, force: true });
}

/* 2. A duplicate block number - the signal of a partial re-append. */
{
  const p = fixture([HEAD].concat(block(83), block(83)));
  const r = run(p);
  check('a duplicate block number is reported',
    r.code === 1 && /DUPLICATE BLOCK NUMBER {2}MIN-83/.test(r.out) &&
    /identical titles/.test(r.out),
    'exit=' + r.code + '  ' + (r.out.match(/FINDING.*/) || [''])[0]);
  fs.rmSync(path.dirname(p), { recursive: true, force: true });
}

/*
 * 3. THE FENCE PIN.
 *
 * The real document quotes a block's own heading inside a fence. A
 * matcher without the fence check sees two `## MIN-37.` and reports a
 * duplicate that does not exist.
 */
{
  const p = fixture([HEAD].concat(
    block(83),
    ['## MIN-84. Block 84', '',
     'Der Block MIN-83 hat folgenden Titel:', '',
     '```', '## MIN-83. Ein von mir eingebauter Rueckschritt', '```', '']
  ));
  const r = run(p);
  check('a heading QUOTED inside a code fence is not a second block',
    r.code === 0 && !/DUPLICATE BLOCK NUMBER/.test(r.out),
    'exit=' + r.code + '  ' + ((r.out.match(/FINDING.*/) || ['(no finding)'])[0]));
  check('the quoted heading does not change the own-block count',
    /of which OWN \(MIN >= 83\) : 2/.test(r.out),
    (r.out.match(/of which OWN[^\n]*/) || [''])[0].trim());
  fs.rmSync(path.dirname(p), { recursive: true, force: true });
}

/* 4. Non-ASCII and CRLF inside an own block. */
{
  /* The umlauts have to be REAL. The first version of this fixture
   * wrote "schoen" - a transliteration - and so contained no non-ASCII
   * at all, and the case passed for the wrong reason on a gate that was
   * correctly silent. */
  const p = fixture([HEAD].concat(block(83, 'Text mit Umlauten: schön und groüß.')));
  const r = run(p);
  check('non-ASCII in an own block is reported',
    r.code === 1 && /NON-ASCII IN OWN BLOCK {2}MIN-83/.test(r.out),
    'exit=' + r.code + '  ' + ((r.out.match(/FINDING.*/) || ['(no finding)'])[0]) +
    '   (fixture carries ' + (fs.readFileSync(p, 'utf8').match(/[^\x00-\x7E]/g) || []).length + ' non-ASCII)');
  fs.rmSync(path.dirname(p), { recursive: true, force: true });
}
{
  const d = fs.mkdtempSync(path.join(os.tmpdir(), 'handoff-fx-'));
  const p = path.join(d, 'HANDOFF.md');
  fs.writeFileSync(p, '# Handoff\r\n\r\n## MIN-83. Block 83\r\n\r\nZeile mit CRLF.\r\n');
  const r = run(p);
  check('CRLF inside an own block is reported',
    r.code === 1 && /CRLF IN OWN BLOCK {2}MIN-83/.test(r.out),
    'exit=' + r.code + '  ' + (r.out.match(/FINDING.*/) || [''])[0]);
  fs.rmSync(d, { recursive: true, force: true });
}

/* 5. An empty block - what a truncated append looks like. */
{
  const p = fixture([HEAD, '', '## MIN-83. Block 83', '', '## MIN-84. Block 84', '', 'Text.', '']);
  const r = run(p);
  check('a heading with no body is reported as EMPTY',
    r.code === 1 && /EMPTY BLOCK {2}MIN-83/.test(r.out),
    'exit=' + r.code + '  ' + (r.out.match(/FINDING.*/) || [''])[0]);
  fs.rmSync(path.dirname(p), { recursive: true, force: true });
}

/*
 * 6. A foreign block's umlauts are NOT this pass's problem.
 */
{
  const p = fixture([HEAD].concat(block(83), ['## MIN-20. Aelterer Block', '', 'Umlaute: schoen.', '']));
  const r = run(p);
  check('non-ASCII in a block BELOW the ownership boundary is not reported',
    r.code === 0 && !/NON-ASCII IN OWN BLOCK/.test(r.out),
    'exit=' + r.code + '  ' + ((r.out.match(/FINDING.*/) || ['(no finding)'])[0]));
  fs.rmSync(path.dirname(p), { recursive: true, force: true });
}

/*
 * 7. THE NESTING PIN - the other writer's shape.
 *
 * The real document carries `### SOVEREIGN-STATIC-2, Addendum C` and
 * `### AAA-NN` as SUB-headings inside a `##` block, with umlauts and a
 * CRLF line. A `##`-only boundary attributes all of that to the
 * preceding block, and the gate reports 32 non-ASCII characters in a
 * block that has none.
 */
{
  const p = fixture([HEAD].concat(
    block(83),
    ['### SOVEREIGN-STATIC-2, Addendum C (18.10.2026) - die weiteren Klone', '',
     '**C1. Fund**: Eine Klon-Suche fand vier weitere Kopien: Größe, Prüfung.', '']
  ));
  const r = run(p);
  check('a foreign `###` sub-heading inside my block is not attributed to me',
    r.code === 0 && !/NON-ASCII IN OWN BLOCK {2}MIN-83/.test(r.out),
    'exit=' + r.code + '  ' + ((r.out.match(/FINDING.*/) || ['(no finding)'])[0]));
  check('the block still ends before the foreign sub-heading',
    /non-ASCII in own blocks   : 0/.test(r.out),
    (r.out.match(/non-ASCII in own blocks\s+: \d+/) || [''])[0]);
  fs.rmSync(path.dirname(p), { recursive: true, force: true });
}

/* 8. A BOM would make the first line unmatchable. */
{
  const p = fixture([HEAD].concat(block(83)), Buffer.from([0xEF, 0xBB, 0xBF]));
  const r = run(p);
  check('a byte order mark is reported',
    r.code === 1 && /BYTE ORDER MARK/.test(r.out),
    'exit=' + r.code + '  ' + (r.out.match(/FINDING.*/) || [''])[0]);
  fs.rmSync(path.dirname(p), { recursive: true, force: true });
}

/* 9. The real document. */
{
  let r;
  try {
    r = { code: 0, out: execFileSync(process.execPath, [GATE], { encoding: 'utf8' }) };
  } catch (e) {
    r = { code: e.status, out: (e.stdout || '') + (e.stderr || '') };
  }
  check('the real document has no duplicate block numbers',
    /duplicate numbers         : 0/.test(r.out),
    (r.out.match(/duplicate numbers\s+: \d+/) || [''])[0]);
  check('the real document: own blocks are ASCII-only with LF',
    /non-ASCII in own blocks   : 0/.test(r.out) && /CRLF in own blocks\s+: 0/.test(r.out),
    (r.out.match(/non-ASCII in own blocks\s+: \d+/) || [''])[0] + ' / ' +
    (r.out.match(/CRLF in own blocks\s+: \d+/) || [''])[0]);
  check('the real document carries a timestamp',
    /measured : \d{4}-\d{2}-\d{2}T/.test(r.out),
    (r.out.match(/measured : \S+/) || ['(absent)'])[0]);
}

/*
 * 10. LINE-ENDING INVARIANCE, with the criterion MIN-118 derived.
 *
 * For this gate the requirement is NOT "same output on LF and CRLF".
 * This gate EXISTS to report CRLF, so on CRLF input it MUST gain a
 * finding - demanding equality would be demanding that it stop detecting
 * what it detects. Case 7 already pins that a foreign `###` subsection
 * is not attributed to me; this case pins the other side: my OWN block,
 * written with CRLF, is reported, and named by class.
 *
 * The pair together is the whole rule: foreign CRLF is not mine, my CRLF
 * is mine.
 */
{
  const mk = crlf => {
    const d = fs.mkdtempSync(path.join(os.tmpdir(), 'handoff-crlf-'));
    const body = [
      '# Handoff', '',
      '## MIN-83. Block 83', '',
      'Absatz mit Zeile.', '',
      '### MIN-83.1 Teil', '',
      'Text.', '', '',
    ].join('\n');
    fs.writeFileSync(path.join(d, 'HANDOFF.md'),
      crlf ? Buffer.from(body.replace(/\n/g, '\r\n'), 'utf8') : Buffer.from(body, 'utf8'));
    return d;
  };
  const lfD = mk(false), crD = mk(true);
  const lf = run(path.join(lfD, 'HANDOFF.md'));
  const cr = run(path.join(crD, 'HANDOFF.md'));
  const n = r => (r.out.match(/findings:\s*(\d+)/) || [, '-1'])[1];

  check('an own block written with CRLF is reported, and named by class',
    n(lf) === '0' && n(cr) === '1' && cr.code === 1 &&
    /CRLF IN OWN BLOCK {2}MIN-83/.test(cr.out) && lf.code === 0,
    'LF findings ' + n(lf) + ' exit ' + lf.code +
    '   CRLF findings ' + n(cr) + ' exit ' + cr.code);

  fs.rmSync(lfD, { recursive: true, force: true });
  fs.rmSync(crD, { recursive: true, force: true });
}

const bad = results.filter(r => !r.ok);
console.log('handoff-integrity-check-selftest');
console.log('  cases: ' + results.length + '   failed: ' + bad.length);
console.log('');
for (const r of results) {
  console.log('  ' + (r.ok ? 'ok  ' : 'FAIL') + '  ' + r.name + (r.ok ? '' : '   [' + r.detail + ']'));
}
console.log('');
process.exit(bad.length > 0 ? 1 : 0);