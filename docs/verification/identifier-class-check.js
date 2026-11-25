#!/usr/bin/env node
/*
 * identifier-class-check.js
 *
 * WHY THIS EXISTS
 * ---------------
 * A character class that permits `_` but is followed by one that does
 * not silently truncates every identifier at its first underscore.
 * In `threat-model-pointer-check.js` it read
 *
 *     "([A-Za-z_][A-Za-z0-9]*)"        <- no underscore in the tail
 *
 * where the correct form is
 *
 *     "([A-Za-z_][A-Za-z0-9_]*)"
 *
 * `"rm_rf"` then failed the class, the engine advanced one position,
 * and matched `"rm"` instead. The resolver reported a working
 * `Critical`/`Mitigated` citation as dangling - with no error anywhere.
 *
 * That failure mode is worse than finding nothing: a gate that resolves
 * the WRONG name is indistinguishable from a gate that is right, and the
 * reader has no way to tell. The gate's own coverage line is what made it
 * visible (`format!-computed=4` where five cases exist).
 *
 * WHAT IT ASSERTS
 * ---------------
 * Across every `.js` gate in this directory: no character class that
 * allows `_` may be immediately followed by one that does not.
 *
 * `\w` is treated as allowing `_`, because in JavaScript `\w` IS
 * `[A-Za-z0-9_]`. Getting that wrong produces a false positive on
 * `serde-default-bound-check.js:93`, which uses `[a-z_][\w:<>,\s]*` -
 * correct, and flagged by the first version of this check.
 *
 * WHAT IT DELIBERATELY DOES NOT DO
 * --------------------------------
 * It does not require every class to contain `_`. Threat ids
 * (`T-CMD-01`), HTML tag names and single-letter switch arms are
 * underscore-free by design; demanding otherwise would be a rule about
 * the corpus rather than about the defect.
 *
 * Exit 0 = no finding. Exit 1 = at least one finding.
 */

'use strict';

const fs = require('fs');
const path = require('path');

const dir = process.argv[2] || path.join(__dirname);

/*
 * Scratch convention: a leading underscore marks a throwaway file, not a
 * gate. `_probe-anchor.js`, `_probe-hop.js`, `_probe-masked.js`,
 * `_fix-js-binds.js`, `_fix-readsof.js`, `_fix-scope.js` have all been
 * flagged by this gate and all been scratch - one-off probes and
 * rewrite helpers, most deleted within minutes of being written.
 *
 * MIN-77 predicted this would recur. It did, twice, in the same hour.
 *
 * The skip is by NAME and it is declared, for the same reason the
 * test-file rule in reach-classifier is declared: a name is weaker
 * evidence than structure, so the skipped count is printed and the
 * reader can check that nothing real is hiding behind the prefix.
 *
 * It is deliberately NOT "skip anything inside a string literal". That
 * would be wrong in the other direction: `_fix-scope.js` builds a LIVE
 * regex with `new RegExp('...([A-Za-z_$][A-Za-z0-9$]*)...')`, and a
 * regex assembled from a string is code. Blanket string-stripping
 * would trade a false positive for a false negative on exactly the
 * case that matters.
 */
const SKIP_RE = /^_/;
const allFiles = fs.readdirSync(dir).filter((f) => f.endsWith('.js')).sort();
const skippedScratch = allFiles.filter((f) => SKIP_RE.test(f));
const files = allFiles.filter((f) => !SKIP_RE.test(f));

/** Does this class body admit `_`? `\w` counts, because it is `[A-Za-z0-9_]`. */
function admitsUnderscore(body) {
  if (body.includes('\\w')) return true;
  return /_/.test(body);
}

const PAT = /\[([^\]]*)\]\[([^\]]*)\]/g;
const findings = [];

/*
 * Comment lines are skipped, and this file is not special-cased.
 *
 * The first version flagged line 11 of its own header - the quoted
 * example of the defect. That is correct behaviour for the pattern and
 * useless for the tool: documentation of a pattern is not a use of it.
 * Ignoring comments is the narrow fix; excluding "this file" would have
 * been the convenient one, and would have left the next tool free to
 * quote a buggy pattern in its header undetected.
 */
function isComment(lines, i) {
  const t = lines[i].trim();
  return t.startsWith('//') || t.startsWith('/*') || t.startsWith('*');
}

for (const file of files) {
  const src = fs.readFileSync(path.join(dir, file), 'utf8');
  const lines = src.split(/\r?\n/);
  let inBlock = false;
  for (let i = 0; i < lines.length; i++) {
    const t = lines[i].trim();
    if (!inBlock && (t.startsWith('/*') || t.startsWith('*'))) inBlock = true;
    else if (inBlock && t.endsWith('*/')) inBlock = false;
    else if (inBlock || isComment(lines, i)) {
      if (!inBlock) continue;
      continue;
    }
    for (const m of lines[i].matchAll(PAT)) {
      const [, head, tail] = m;
      if (admitsUnderscore(head) && !admitsUnderscore(tail)) {
        // Not every two adjacent bracket groups are identifier classes.
        //
        // `PAT` is structural: any `[…][…]` with no `]` between them. An
        // array literal that holds a regex can match it by accident —
        //
        //     ['absolute', /is_absolute\(\)|starts_with\(['"][\/\\]/]
        //     └──── head ─────────────────────────────┘ └ tail ┘
        //
        // where the second bracket is a character class INSIDE the regex
        // and the first merely opens the array. The gate's own banner
        // already admits such a case "has to be decided by hand" — which is
        // the gate telling you it cannot tell.
        //
        // The shape is cheap to recognise: a bracket that opens an array
        // whose first element is a string is not a character class. That is
        // what `admitsUnderscore` was asked to judge, and it was handed an
        // array literal instead.
        if (/^['"][^'"]*['"]\s*,/.test(head)) continue;
        findings.push({ file, line: i + 1, text: m[0], line_text: lines[i].trim(), head, tail });
      }
    }
  }
}

console.log('identifier-class-check');
console.log(`  dir    : ${dir}`);
console.log(`  gates  : ${files.length}`);
console.log(`  scratch skipped (leading _): ${skippedScratch.length}` +
  (skippedScratch.length ? '  ' + skippedScratch.join(' ') : ''));
console.log(`  pairs scanned : ${files.reduce((n, f) => n + (fs.readFileSync(path.join(dir, f), 'utf8').match(PAT) || []).length, 0)}`);
console.log('');

if (findings.length === 0) {
  console.log('FINDINGS: 0  (no identifier class is truncated at its first underscore)');
  process.exit(0);
}

console.log(`FINDINGS: ${findings.length}`);
for (const f of findings) {
  console.log(`  ${f.file}:${f.line}  ${f.text}`);
  console.log(`      ${f.line_text}`);
  // The rule is about REGEX character classes, but a `[` in JavaScript is
  // also an array-literal opener, and the pattern cannot tell them apart: a
  // line like `['label', /re/]` reads as a "class" whose body is
  // `'label', /re...`. Reporting the ambiguity next to the finding is the
  // honest move - loosening the pattern instead would drop a real truncation
  // bug along with the false positive, and a red that names its own doubt is
  // more useful than a green that hides one.
  if (/,/.test(f.head) && /\/[^/]*$/.test(f.head.replace(/,\s*$/, ''))) {
    console.log('      ACHTUNG: der "Klassen"-Rumpf enthaelt ein Komma und einen Regex -');
    console.log('      das ist die Form eines Array-Literals [\'label\', /re/], keine');
    console.log('      Zeichenklasse. Von Hand entscheiden, nicht als Befund werten.');
  }
}
console.log('');
console.log('A class that allows "_" followed by one that does not truncates every');
console.log('name at its first underscore - and then matches the NEXT string, silently.');
process.exit(1);