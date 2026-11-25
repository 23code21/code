// Billing label drift (static): the fee percentage the UI can show
// must equal the backend's CREDIT_FEE_BPS, and no euro price may
// exist as a UI literal.
//
// WHY THIS EXISTS
// `CREDIT_FEE_BPS` (crates/core/src/billing.rs) is the single source
// of the platform fee; every charged amount is computed from it, and
// the pack/plan labels arrive in the payload via `*_label` fields the
// UI prints verbatim. The one place the percent itself could become a
// second hardcoded number is the credit sentence in ide.js. History:
// it carried a `'5.00'` fallback for the no-billing-data case until
// 17.10.2026 05:02, when the rewrite moved the sentence inside an
// `if (bill && packList.length)` guard and dropped the literal
// entirely — the drift-free form. This check keeps the class closed:
// the derivation must exist and any quoted percent literal on a
// fee-context line must equal CREDIT_FEE_BPS / 100.
//
// Tests:
//   t1 — ide.js derives the percent from `bill.fee_bps` (non-comment
//        line matching `fee_bps / 100`) AND every quoted `x.yy`
//        literal on a line mentioning `fee` equals
//        CREDIT_FEE_BPS / 100 (a drifting fallback fails; no fallback
//        passes). FAILS loudly when the derivation is missing.
//   t2 — ide.js contains no hardcoded euro price literal
//        (`EUR`-sign followed by a digit, in code or template);
//        every price must arrive via a backend `*_label` field.
//
// Limits (static): raw-text scan; t1 proves the derivation pattern
// exists, not that the value is rendered, and not that the
// surrounding guard guarantees `bill` is set (that stays a runtime /
// review question). Lines whose trimmed start is `//` are skipped.
// The scan fails loudly when the constant or the UI file is missing.
//
// UNVERIFIED as a runtime claim: static source check, no build. Run:
//   node docs/verification/billing-label-check.js
// Optional positional paths pin billing.rs / ide.js (negative-test
// use).
//
// They must be readable FILES. This gate used to filter only flags out of
// argv, so a harness that passes a directory positionally crashed it with
// `EISDIR` and a missing path with `ENOENT` — both as an uncaught stack
// trace. `gate-invocations.js` invokes this gate with arguments and found it
// that way.
//
// A clear refusal beats a stack trace: an uncaught error inside a gate is
// indistinguishable from a broken product.
'use strict';
const fs = require('fs');
const path = require('path');

const root = path.join(__dirname, '..', '..');
const cliPaths = process.argv.slice(2).filter((a) => !a.startsWith('-'));
for (const p of cliPaths) {
  let st = null;
  try {
    st = fs.statSync(p);
  } catch {
    st = null;
  }
  if (!st || !st.isFile()) {
    console.error(
      'ARG NOT A FILE: ' + p +
      ' — this gate reads source files; a directory or a missing path ' +
      'cannot be scanned. Pass billing.rs and ide.js, or pass nothing.'
    );
    process.exit(1);
  }
}
const billingPath =
  cliPaths[0] || path.join(root, 'crates', 'core', 'src', 'billing.rs');
const uiPath = cliPaths[1] || path.join(root, 'apps', 'desktop', 'ui', 'ide.js');

const billing = fs.readFileSync(billingPath, 'utf8');
const m = /CREDIT_FEE_BPS\s*:\s*u64\s*=\s*([0-9_]+)/.exec(billing);
if (!m) {
  console.error(
    'SCAN BROKEN: CREDIT_FEE_BPS not found in ' +
      billingPath.split(path.sep).join('/')
  );
  process.exit(1);
}
const bps = parseInt(m[1].replace(/_/g, ''), 10);
const expected = (bps / 100).toFixed(2);

const uiLines = fs.readFileSync(uiPath, 'utf8').split('\n');
const uiRel = uiPath.split(path.sep).join('/');
const findings = [];

// t1: derivation + fee-context literals
let derivationLine = -1;
const feeLiterals = []; // {line, value}
for (let i = 0; i < uiLines.length; i++) {
  if (uiLines[i].trim().startsWith('//')) continue;
  if (derivationLine === -1 && /fee_bps\s*\/\s*100/.test(uiLines[i])) {
    derivationLine = i + 1;
  }
  if (/fee/i.test(uiLines[i])) {
    const re = /'(\d+\.\d{2})'/g;
    let mm;
    while ((mm = re.exec(uiLines[i])) !== null) {
      feeLiterals.push({ line: i + 1, value: mm[1] });
    }
  }
}
if (derivationLine === -1) {
  findings.push(
    uiRel + ': no `fee_bps / 100` derivation found — the UI no longer derives ' +
      'the fee percent from the backend payload; update this check'
  );
}
for (const lit of feeLiterals) {
  if (lit.value !== expected) {
    findings.push(
      uiRel + ':' + lit.line + ": fee-context literal '" + lit.value +
        "' != CREDIT_FEE_BPS/100 = '" + expected +
        "' — displayed and charged fee would drift"
    );
  }
}

// t2: no hardcoded euro price literal (EUR sign directly before a digit)
let priceLiterals = 0;
for (let i = 0; i < uiLines.length; i++) {
  if (uiLines[i].trim().startsWith('//')) continue;
  if (/[\u20AC]\s*\d/.test(uiLines[i])) {
    priceLiterals++;
    findings.push(
      uiRel + ':' + (i + 1) + ': hardcoded euro price literal — prices must come from backend *_label fields'
    );
  }
}

if (uiLines.length === 0) {
  console.error('SCAN BROKEN: empty UI file ' + uiRel);
  process.exit(1);
}

const tests = [
  [
    't1-fee-percent-derives-and-literals-match-backend',
    derivationLine !== -1 && feeLiterals.every((l) => l.value === expected),
  ],
  ['t2-no-hardcoded-euro-price-literal', priceLiterals === 0],
];

console.log(
  JSON.stringify({
    check: 'billing:fee-label-matches-CREDIT_FEE_BPS',
    credit_fee_bps: bps,
    expected_percent: expected,
    derivation_line: derivationLine,
    fee_context_literals: feeLiterals,
    hardcoded_price_literals: priceLiterals,
  })
);
console.log(JSON.stringify(tests));
for (const f of findings) console.log('FINDING ' + f);
if (findings.length) {
  console.log('FINDINGS: ' + findings.length);
  process.exit(1);
}
console.log('OK');
