#!/usr/bin/env node
/*
 * executor-gate-paths.js
 *
 * WHY THIS EXISTS
 * ---------------
 * `authorized_executor.rs` opens with the sentence
 *
 *     "Every workspace-mutating tool call in the crate routes through
 *      `AuthorizedExecutor::execute`. It is the **only** path that calls
 *      `ToolContext::execute`. There is no bypass: the enforcement is in
 *      the control flow, not in a comment."
 *
 * `lib.rs` carries a correction for that exact sentence, dated
 * 17.10.2026, and says it is false:
 *
 *     "CORRECTION 17.10.2026 - the original text here read: 'Every
 *      workspace-mutating tool call goes through `AuthorizedExecutor::execute`,
 *      which is the only path in the crate that calls `ToolContext::execute`.'
 *      That sentence is false and was removed."
 *
 * Two files in one crate make opposite statements about the same
 * invariant. The correction landed in `lib.rs`; the original stayed in
 * `authorized_executor.rs`.
 *
 * A header claim is the cheapest thing in a crate to fix and the most
 * expensive to leave wrong, because every later reader inherits it. This
 * gate exists so the claim is not carried by prose.
 *
 * WHAT IT ASSERTS
 * ---------------
 * 1. Every call site of `ToolContext::execute` and
 *    `ToolContext::execute_approved` in `crates/core/src` is classified
 *    into one of six declared shapes. A site that matches none is a
 *    FINDING, not a pass. Adding a caller without declaring it here is
 *    the thing this gate catches.
 *
 * 2. The terminal primitive is genuinely unguarded. `execute_approved`
 *    is `pub` and its body performs validate / enabled / agent-level /
 *    dispatch. If someone later puts a ticket or kill-switch check in
 *    there, the declared invariant above no longer describes the code,
 *    so the gate reports the change rather than staying quiet.
 *
 * 3. `is_destructive` does NOT cover workspace mutation. Six variants
 *    mutate the workspace and return `false`. That is deliberate policy
 *    in the source, not an oversight, so it is reported as a measured
 *    property and NOT as a finding - but it is the reason assertion 1
 *    is load-bearing rather than decorative.
 *
 * 4. The crate's two headers do not contradict each other. If
 *    `authorized_executor.rs` declares an exhaustive caller list, every
 *    file that actually holds a PRODUCTION raw call site must appear in
 *    it. `#[cfg(test)]` fixtures do not count, because
 *    `execute_approved`'s own doc comment describes fixture use as
 *    intended.
 *
 * WHAT IT DELIBERATELY DOES NOT DO
 * --------------------------------
 * It does not decide whether the mutating-but-not-destructive policy is
 * right. That is a product decision and is recorded as DELIBERATE.
 *
 * It does not resolve Rust types. Receiver detection is textual, so it
 * declares its own denominator: `.execute(` sites whose receiver is not
 * a recognised `ToolContext` binding are counted as EXCLUDED and
 * printed, never silently dropped. An unresolved receiver in a file
 * that holds `ToolContext` bindings is counted separately as UNRESOLVED.
 *
 * Exit 0 = no finding. Exit 1 = at least one finding.
 */

'use strict';

const fs = require('fs');
const path = require('path');

const ROOT = path.resolve(__dirname, '..', '..');

/*
 * Overridable so the self-test can point the gate at a synthetic tree
 * and assert that it actually FAILS. A gate that has only ever been
 * seen green is not evidence of anything: three separate bugs in this
 * file's own history (presence-not-value, a `$` anchor eaten by a
 * newline, a fixed 60-line window) each produced "findings: 0" while
 * the assertion underneath was not running.
 */
const SRC = process.env.EXEC_GATE_SRC
  ? path.resolve(process.env.EXEC_GATE_SRC)
  : path.join(ROOT, 'crates', 'core', 'src');

function walk(dir, out) {
  for (const e of fs.readdirSync(dir, { withFileTypes: true })) {
    const p = path.join(dir, e.name);
    if (e.isDirectory()) walk(p, out);
    else if (e.name.endsWith('.rs')) out.push(p);
  }
  return out;
}

/*
 * Enclosing `mod` context per line.
 *
 * Built from a single brace scan that pushes exactly one entry per `{`
 * and pops one per `}`, so `mod` entries cannot be popped by a closing
 * function brace. A module's entry kind is decided by looking at the
 * text immediately before its own `{`; everything else is `other`.
 *
 * `cfg(test)` is read from the attribute line immediately above the
 * `mod` line. That is the shape in this crate (`#[cfg(test)]` then
 * `mod tests {`); a macro-generated test module would read as
 * production, which is why the UNRESOLVED count below is printed.
 */
function moduleContext(text, lines) {
  const stack = [];
  const at = [];
  const mods = [];
  /*
   * `commentFrom[line]` = column at which a `//` begins on that line,
   * or -1. A match whose column is past it is inside a comment.
   *
   * Added after this gate reported
   *   UNDECLARED CALLER crates/core/src/hardening/gate.rs:37
   * which is a documentation line QUOTING a call site. That module
   * names its four callers in its own header - the same four this gate
   * measures - and the gate read the citation as a fifth caller. Same
   * defect class as the 8-line `#[test]` look-back and the 60-line
   * window: a detector reading text where code was required.
   */
  const commentFrom = [];

  let i = 0;
  let line = 0;
  let inLineComment = false;
  let commentCol = -1;
  while (i < text.length) {
    const ch = text[i];

    if (inLineComment) {
      if (ch === '\n') { inLineComment = false; at[line] = stack.map(f => f.kind + ':' + f.name); commentFrom[line] = commentCol; line++; }
      i++;
      continue;
    }
    if (ch === '/' && text[i + 1] === '/') {
      inLineComment = true;
      commentCol = i - (text.lastIndexOf('\n', i) + 1);
      i += 2; continue;
    }

    if (ch === '\n') { at[line] = stack.map(f => f.kind + ':' + f.name); line++; i++; continue; }

    if (ch === '{') {
      const before = text.slice(Math.max(0, i - 200), i);
      const mm = before.match(/(?:^|[^a-zA-Z0-9_])(?:pub\s*(?:\([^)]*\)\s*)?)?mod\s+([a-z_0-9]+)\s*$/);
      if (mm) {
        let cfgTest = false;
        for (let j = line - 1; j >= 0 && j >= line - 3; j--) {
          const t = (lines[j] || '').trim();
          if (t.length === 0) continue;
          cfgTest = t.startsWith('#[cfg(test)]');
          break;
        }
        stack.push({ kind: 'mod', name: mm[1], cfgTest });
        mods.push({ name: mm[1], cfgTest, line: line + 1 });
      } else {
        stack.push({ kind: 'other', name: '' });
      }
    } else if (ch === '}') {
      stack.pop();
    }
    i++;
  }
  at[line] = stack.map(f => f.kind + ':' + f.name);
  commentFrom[line] = commentCol;
  return { at, mods, commentFrom };
}

function enclosingFn(lines, idx) {
  for (let j = idx; j >= 0 && j > idx - 300; j--) {
    const m = lines[j].match(/^\s*(?:pub(?:\([^)]*\))?\s+)?(?:async\s+)?fn\s+([a-z_0-9]+)/);
    if (m) return m[1];
  }
  return '<no fn found>';
}

/* ------------------------------------------------------------------ */
/* 1. Enumerate call sites                                             */
/* ------------------------------------------------------------------ */

const files = walk(SRC, []);
const findings = [];

const sites = [];
let excluded = 0;
let unresolved = 0;
const perFile = new Map();

const CALL_RE = /\.([a-zA-Z_0-9]*)(execute_approved|execute)\s*\(/g;

for (const file of files) {
  const text = fs.readFileSync(file, 'utf8');
  const lines = text.split('\n');
  const rel = process.env.EXEC_GATE_SRC
    ? path.relative(SRC, file).replace(/\\/g, '/')
    : path.relative(ROOT, file).replace(/\\/g, '/');

  const bindings = new Set();
  for (const m of text.matchAll(/let\s+(?:mut\s+)?([a-z_][a-z0-9_]*)\s*(?::[^=]*?)?=\s*ToolContext::new\(/g)) {
    bindings.add(m[1]);
  }
  for (const m of text.matchAll(/([a-z_][a-z0-9_]*)\s*:\s*(?:&(?:Arc\s*<\s*)?(?:mut\s+)?)?(?:Arc\s*<\s*)?ToolContext\b/g)) {
    bindings.add(m[1]);
  }
  const hasToolsField = /^\s*(?:pub\s+)?(?:pub\(crate\)\s+)?tools\s*:\s*ToolContext\s*,/m.test(text);

  const mods = moduleContext(text, lines);
  const cfgTestMods = new Set(mods.mods.filter(m => m.cfgTest).map(m => m.name));

  for (const m of text.matchAll(CALL_RE)) {
    const line = text.slice(0, m.index).split('\n').length;

    // Skip anything inside a line comment: a module header that
    // QUOTES a call site is documentation, not a fifth caller.
    const lineStart = text.lastIndexOf('\n', m.index) + 1;
    const col = m.index - lineStart;
    const cFrom = mods.commentFrom[line - 1];
    if (cFrom !== undefined && cFrom >= 0 && col > cFrom) continue;

    const method = m[1] + m[2];
    // Trailing whitespace/newline must go before the receiver is read:
    // the common shape in this crate is the receiver on its own line,
    //     ctx
    //         .execute(ToolCall::ReadFile {
    // and an untrimmed `$` anchor then matches nothing. That single
    // missing trim moved 54 sites from IDENTIFIED to UNRESOLVED in the
    // first run of this gate.
    const before = text.slice(Math.max(0, m.index - 200), m.index).replace(/\s+$/, '');
    const recvM = before.match(/([a-zA-Z_][a-zA-Z0-9_]*)((?:\s*\.\s*[a-zA-Z0-9]+)*)$/);
    const recv = recvM ? recvM[1] : '';
    const isSelf = /(^|[\s.])self\s*$/.test(before);

    let isToolContext;
    if (method === 'execute_approved') {
      // Measured: zero non-ToolContext methods of this name in the crate.
      isToolContext = true;
    } else if (rel.endsWith('tools.rs') && isSelf) {
      isToolContext = true;
    } else if (bindings.has(recv)) {
      isToolContext = true;
    } else if (hasToolsField && (recv === 'tools' || recv === 'self')) {
      isToolContext = true;
    }

    if (!isToolContext) {
      if (bindings.size > 0 || hasToolsField) unresolved++;
      else excluded++;
      continue;
    }

    const ctx = mods.at[line - 1] || [];
    const inTestMod = ctx.some(c => c.startsWith('mod:') && cfgTestMods.has(c.slice(4)));
    let fnHasTestAttr = false;
    for (let j = line - 1; j >= 0 && j > line - 8; j--) {
      if (/^\s*#\[(tokio::)?test\]/.test(lines[j])) { fnHasTestAttr = true; break; }
      if (/^\s*(\}\s*)?$/.test(lines[j])) break;
    }

    const s = {
      file: rel,
      base: path.basename(file),
      line,
      method,
      recv,
      fn: enclosingFn(lines, line - 1),
      test: inTestMod || fnHasTestAttr,
    };
    sites.push(s);
    perFile.set(rel, (perFile.get(rel) || 0) + 1);
  }
}

/* ------------------------------------------------------------------ */
/* 2. The declared table                                                */
/* ------------------------------------------------------------------ */

/*
 * The table keys on BASENAME, not full path, so the self-test can point
 * the gate at a synthetic tree. That is only exact because every
 * basename below is unique in the tree; the duplicate check below turns
 * that precondition into something the gate verifies rather than
 * something it assumes. (`mod.rs` is the tree's only duplicate and is
 * not a key here.)
 */
const DECLARED = [
  { key: 'TICKET',      shape: 'TICKET      AuthorizedExecutor::execute, live ticket required',        base: 'authorized_executor.rs', fn: 'execute' },
  { key: 'CONSENT',     shape: 'CONSENT     Agent::execute_with_auth, no executor, consent upstream', base: 'agent.rs',               fn: 'execute_with_auth' },
  { key: 'CONSENT/BARE',shape: 'CONSENT/BARE parallel::dispatch_call, kill switch checked first',      base: 'parallel.rs',            fn: 'dispatch_call' },
  { key: 'DELEGATION',  shape: 'DELEGATION  ToolContext::execute -> execute_approved, internal',       base: 'tools.rs',               fn: 'execute' },
  { key: 'SUITE-PROBE', shape: 'SUITE-PROBE escape_suite throwaway context, named in lib.rs:315',     base: 'escape_suite.rs' },
  { key: 'TEST',        shape: 'TEST        cfg(test) fixture',                                      base: 'tools.rs' },
];

function classify(s) {
  if (s.test) return 'TEST';
  for (const d of DECLARED) {
    if (d.base !== s.base) continue;
    if (d.fn === undefined) return d.key;       // whole-file shape
    if (d.fn === s.fn) return d.key;
  }
  return null;
}

const unclassified = [];
const byShape = new Map();
for (const s of sites) {
  const key = classify(s);
  if (!key) { unclassified.push(s); continue; }
  byShape.set(key, (byShape.get(key) || 0) + 1);
}

for (const s of unclassified) {
  findings.push(
    'UNDECLARED CALLER  ' + s.file + ':' + s.line + '  ' + s.method + '() in fn ' + s.fn +
    (s.test ? ' [cfg(test)]' : ' [PRODUCTION]')
  );
}

/* ------------------------------------------------------------------ */
/* 3. The terminal primitive is unguarded                              */
/* ------------------------------------------------------------------ */

function bodyOf(lines, startIdx) {
  let depth = 0, started = false;
  for (let i = startIdx; i < lines.length; i++) {
    for (const c of lines[i]) {
      if (c === '{') { depth++; started = true; }
      else if (c === '}') { depth--; if (started && depth === 0) return lines.slice(startIdx, i + 1).join('\n'); }
    }
  }
  return null;
}

const toolsText = fs.readFileSync(path.join(SRC, 'tools.rs'), 'utf8');
const toolsLines = toolsText.split('\n');
const approvedIdx = toolsLines.findIndex(l => /pub async fn execute_approved\s*\(/.test(l));
const approvedBody = approvedIdx >= 0 ? bodyOf(toolsLines, approvedIdx) : null;

const GATE_TOKENS = ['kill_switch', 'ticket', 'capability', 'authorize', 'policy'];
let tokenHits = [];
if (approvedBody === null) {
  findings.push('UNANALYSABLE  tools.rs: could not brace-balance the execute_approved body');
} else {
  const lower = approvedBody.toLowerCase();
  tokenHits = GATE_TOKENS.filter(t => lower.includes(t));
  if (tokenHits.length > 0) {
    findings.push('PRIMITIVE CHANGED  execute_approved now mentions ' + tokenHits.join(', ') +
      ' - the declared caller invariant no longer describes the code');
  }
}

/* ------------------------------------------------------------------ */
/* 4. is_destructive: read the ARM VALUE, not the name's presence      */
/* ------------------------------------------------------------------ */

/*
 * `isDesBody.includes('ToolCall::WriteFile')` is NOT the measurement.
 * All six variants appear in the match - five in the `=> false` arm and
 * `GitReset`/`GitCommit` in the `=> true` arm - so a presence test
 * reports "6 of 6 covered" for a function whose entire point is that it
 * covers none of them. The arm value has to be read.
 *
 * Comments are stripped first: a variant named in a comment would
 * otherwise be read as an arm.
 *
 * There is deliberately NO "next variant" bail-out. An earlier version
 * had one, to stop a mention from being read as an arm, and it was
 * wrong: for `DeleteSymbol` - which has its own line
 * `ToolCall::DeleteSymbol { .. } => false,` followed by a further arm
 * starting `ToolCall::ReadFile` - the bail-out returned "unknown", and
 * unknown compared equal to "not flagged". Flipping that one arm to
 * `true` would then have passed this gate silently. The first `=>`
 * after a variant IS that variant's arm value, including when the arm
 * lists several variants, so scanning to it is the correct rule.
 */
function stripRustComments(s) {
  return s
    .replace(/\/\*[\s\S]*?\*\//g, ' ')
    .replace(/\/\/[^\n]*/g, ' ');
}

function armValue(body, variant) {
  const idx = body.indexOf('ToolCall::' + variant);
  if (idx < 0) return null;
  const armEnd = body.indexOf('=>', idx);
  if (armEnd < 0) return null;
  return body.slice(armEnd + 2, armEnd + 40).trim().startsWith('true');
}

const MUTATING = ['WriteFile', 'GitStage', 'EditSymbol', 'AddAfterSymbol', 'DeleteSymbol', 'RenameIdentifier'];
const isDesIdx = toolsLines.findIndex(l => /pub fn is_destructive\s*\(/.test(l));
const isDesRaw = isDesIdx >= 0 ? bodyOf(toolsLines, isDesIdx) : null;
const isDesBody = isDesRaw === null ? null : stripRustComments(isDesRaw);
let mutatingFlagged = [];
if (isDesBody === null) {
  findings.push('UNANALYSABLE  tools.rs: could not brace-balance the is_destructive body');
} else {
  mutatingFlagged = MUTATING.filter(v => armValue(isDesBody, v) === true);
  if (mutatingFlagged.length > 0) {
    findings.push('POLICY SHIFT  is_destructive now flags ' + mutatingFlagged.join(', ') +
      ' - the raw `execute` guard would now stop workspace mutation');
  }
}

/* ------------------------------------------------------------------ */
/* 5. The two headers must not contradict each other                   */
/* ------------------------------------------------------------------ */

/*
 * The header is the whole leading comment region, NOT a fixed line
 * window. A 60-line window was the first version and it passed for the
 * wrong reason: the CORRECTION block added 35 lines, pushed the
 * exhaustive-caller declaration past line 60, and the header-agreement
 * assertion stopped running without saying so - findings: 0, from a
 * check that never executed. A window that another edit can widen is a
 * vacuous check, so the scan follows the structure: comment, blank or
 * comment, comment ... then the first line of code.
 */
function leadingCommentRegion(text) {
  const lines = text.split('\n');
  let end = 0;
  for (let i = 0; i < lines.length; i++) {
    const t = lines[i].trim();
    const isDoc = t.startsWith('//') || t.startsWith('/*') || t.startsWith('*') || t.endsWith('*/');
    if (t === '' || isDoc) { end = i + 1; continue; }
    break;
  }
  return { header: lines.slice(0, end).join('\n'), headerLines: end };
}

const aeText = fs.readFileSync(path.join(SRC, 'authorized_executor.rs'), 'utf8');
const aeRegion = leadingCommentRegion(aeText);
const aeHeader = aeRegion.header;
const libText = fs.readFileSync(path.join(SRC, 'lib.rs'), 'utf8');

/*
 * A corrected header QUOTES the sentence it retracts, so matching the
 * phrase alone would flag the fix as the defect. A line only asserts
 * the claim if none of the four preceding lines mark it as quoted:
 * `CORRECTION`, `read:`, `the original text here`, `That sentence is
 * false`.
 *
 * There are TWO retracted claims, not one. The header sentence was
 * fixed in MIN-63; design contract 13 restated it verbatim -
 *
 *     "`ToolContext::execute` is the only execution primitive."
 *
 * - and the executor calls `execute_approved`, which is itself a public
 * execution primitive and is the one that runs. That second phrase was
 * invisible to this gate for the same reason the first one was: the
 * scan used a fixed 60-line window and contract 13 sits at line 102.
 * Structural region, both phrases, one loop.
 */
const RETRACTED = [
  {
    re: /is the \*\*only\*\* path that calls/i,
    label: 'only path that calls ToolContext::execute',
  },
  {
    /*
     * Keyed on the NAME, not the phrasing. A corrected contract that
     * says `execute_approved` is the primitive is telling the truth
     * and still contains the words; flagging it would flag the fix.
     * The defect was never the sentence, it was naming
     * `ToolContext::execute` - a function the executor does not call.
     */
    re: /is the only execution primitive/i,
    mustNotMention: /execute_approved/,
    label: 'only execution primitive named as ToolContext::execute',
  },
];
const QUOTE_MARKERS = [/CORRECTION/i, /the original text here/i, /\bread:/i, /That sentence is false/i];

const aeHeaderLines = aeHeader.split('\n');
for (const claim of RETRACTED) {
  for (let i = 0; i < aeHeaderLines.length; i++) {
    if (!claim.re.test(aeHeaderLines[i])) continue;
    if (claim.mustNotMention && claim.mustNotMention.test(aeHeaderLines[i])) continue;
    let quoted = false;
    for (let j = Math.max(0, i - 4); j <= i; j++) {
      if (QUOTE_MARKERS.some(re => re.test(aeHeaderLines[j]))) { quoted = true; break; }
    }
    if (quoted) continue;
    findings.push('STALE CLAIM  authorized_executor.rs:' + (i + 1) + ' ASSERTS "' + claim.label +
      '" - lib.rs records that sentence as FALSE (CORRECTION 17.10.2026)');
    break;
  }
}

const declaresExhaustive = /is a gate violation/i.test(aeHeader);
const prodSitesByFile = new Map();
for (const s of sites) {
  if (s.test) continue;
  if (s.base === 'authorized_executor.rs') continue;            // the path being described
  // `ToolContext::execute -> execute_approved` is the primitive's own
  // internal hop, not a caller. It is what contract 13 describes.
  if (classify(s) === 'DELEGATION') continue;
  prodSitesByFile.set(s.file, (prodSitesByFile.get(s.file) || 0) + 1);
}

if (aeRegion.headerLines >= aeText.split('\n').length - 1) {
  findings.push('UNANALYSABLE  authorized_executor.rs: no code line found after the comment region - ' +
    'the header scan consumed the whole file and cannot be trusted');
}

/*
 * Basename keying is exact only while each table key is unique. Verify
 * it rather than assume it.
 */
const baseCounts = new Map();
for (const [f] of perFile) baseCounts.set(path.basename(f), (baseCounts.get(path.basename(f)) || 0) + 1);
for (const d of DECLARED) {
  if ((baseCounts.get(d.base) || 0) > 1) {
    findings.push('TABLE AMBIGUOUS  basename ' + d.base + ' occurs in more than one scanned file - ' +
      'the declared-shape table can no longer key on it unambiguously');
  }
}
if (declaresExhaustive) {
  for (const [f, n] of prodSitesByFile) {
    const base = path.basename(f, '.rs');
    if (!aeHeader.includes(base)) {
      findings.push('HEADER OMITS SITE  authorized_executor.rs declares an exhaustive caller list, but ' +
        f + ' holds ' + n + ' PRODUCTION raw call site(s) and is not named');
    }
  }
} else {
  findings.push('DECLARATION NOT FOUND  authorized_executor.rs declares no exhaustive caller list, ' +
    'so assertion 4 has nothing to check. That is reported rather than passed: a check that ' +
    'silently stops running is the failure mode this gate exists to prevent.');
}

/* ------------------------------------------------------------------ */
/* Output                                                              */
/* ------------------------------------------------------------------ */

const perFileSum = [...perFile.values()].reduce((a, b) => a + b, 0);

console.log('executor-gate-paths  (static, no Rust toolchain)');
console.log('');
console.log('call sites');
console.log('  ToolContext::{execute,execute_approved}   ' + sites.length + '   identified');
console.log('  excluded, receiver is not ToolContext     ' + excluded + '   (declared, not dropped)');
console.log('  UNRESOLVED receiver in a ToolContext file ' + unresolved);
console.log('  denominator: .execute* sites scanned      ' + (sites.length + excluded + unresolved));
console.log('  self-check: per-file sum == identified   ' + (perFileSum === sites.length) + ' (' + perFileSum + ')');
console.log('');
console.log('by declared shape');
for (const d of DECLARED) {
  console.log('  ' + String(byShape.get(d.key) || 0).padStart(3) + '  ' + d.shape);
}
console.log('');
console.log('files holding raw call sites');
for (const [f, n] of [...perFile].sort()) console.log('  ' + f.padEnd(42) + n);
console.log('');
console.log('measured properties');
console.log('  execute_approved body read in full        ' + (approvedBody !== null));
console.log('  gate tokens inside it                     ' +
  (tokenHits.length ? tokenHits.join(',') : '0  -> validate / enabled / agent-level / dispatch only'));
/*
 * The quote is located BY TEXT, not by line number. A hardcoded index
 * (it was `toolsLines[1326]`) printed whatever had moved to that line -
 * after an unrelated edit upstream it quoted a doc comment about
 * symlink guards under the heading "DELIBERATE". A quoted line must
 * say the thing the heading claims, or the heading is decoration.
 */
const deliberateLine = toolsLines.find(l =>
  /local mutation but not destructive/.test(l));
const deliberateFound = deliberateLine
  ? toolsLines.indexOf(deliberateLine) + 1
  : null;

console.log('  mutating variants is_destructive FLAGS    ' + mutatingFlagged.length + ' of ' + MUTATING.length +
  '   (arm values read, not name presence)');
console.log('  DELIBERATE rationale located at          ' +
  (deliberateFound !== null ? 'tools.rs:' + deliberateFound : 'NOT FOUND') +
  (deliberateFound !== null ? '  "' + deliberateLine.trim() + '"' : ''));
if (deliberateFound === null) {
  findings.push('RATIONALE MOVED  tools.rs no longer contains "local mutation but not destructive" - ' +
    'the documented reason for treating workspace mutation as non-destructive is gone');
}
console.log('  so a raw ctx.execute(WriteFile{..}) carries no ticket, no policy, no audit.');
console.log('  The caller list above is therefore the entire protection, which is why');
console.log('  it is enumerated here rather than in prose.');
console.log('');
console.log('header agreement');
console.log('  lib.rs carries the CORRECTION              ' + /That sentence is false and was removed/.test(libText));
console.log('  authorized_executor.rs declares exhaustive ' + declaresExhaustive);
console.log('  production files it does not name          ' +
  (declaresExhaustive ? [...prodSitesByFile.keys()].filter(f => !aeHeader.includes(path.basename(f, '.rs'))).length : 'n/a'));
console.log('');
console.log('findings: ' + findings.length);
for (const f of findings) console.log('  FINDING  ' + f);

process.exit(findings.length > 0 ? 1 : 0);