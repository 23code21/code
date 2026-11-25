// ============================================================================
// Command-registry gate — the canonical table and its only consumer.
//
// WHY THIS FILE EXISTS AT ALL, when the compiler enforces most of it
// ------------------------------------------------------------------------
// Three things are now enforced by `cargo check` and need no gate:
//
//   * every registry command has a dispatch arm   (closed `CommandId` match)
//   * every arm names a registry command          (same)
//   * every section exists and is ordered         (closed `Section` enum)
//
// Three things are NOT, and this is where a fast gate earns its keep:
//
//   1. The desktop must not grow a SECOND registry. `list_commands` has to
//      read `command_registry::entries()`. A literal `vec![ cmd("/x", …) ]`
//      back in the shell compiles perfectly and quietly becomes the truth
//      for every front end. That is the exact regression this file exists
//      to catch, and it is one line.
//
//   2. The front end must not start inferring availability from prose or
//      from a UI grouping label. `c.ok === false` is the only sanctioned
//      test. `c.group === 'Unavailable'` and a regex over `help` are the
//      two historical ways of doing it, and both fail silently and
//      dramatically — sixteen stubs render as live buttons — with no
//      compiler error and no failing Rust test.
//
//   3. The IPC contract must stay chat-scoped. Every PTY argument struct
//      must carry `chat_id`, ownership must be checked before a write, and
//      both terminal event channels must have a listener. All three were
//      broken, and all three compile.
//
// Run from anywhere:  node docs/verification/command-registry-check.js
// Self-test:         node docs/verification/command-registry-check.js --self-test
//
// The self-test injects each violation into a throwaway copy of the tree
// and asserts the corresponding check fails. A gate that cannot fail is
// worse than no gate, so the self-test is part of the gate.
// ============================================================================

'use strict';

const fs = require('fs');
const path = require('path');
const os = require('os');

const ROOT = path.join(__dirname, '..', '..');

const PATHS = {
  registry: path.join('crates', 'core', 'src', 'command_registry.rs'),
  shell: path.join('apps', 'desktop', 'src-tauri', 'src', 'main.rs'),
  ideJs: path.join('apps', 'desktop', 'ui', 'ide.js'),
  engJs: path.join('apps', 'desktop', 'ui', 'ide-engineering.js'),
};

// ---------------------------------------------------------------------------
// Source scanning
// ---------------------------------------------------------------------------

/**
 * Blank out comments, preserving length and line structure.
 *
 * Several checks below are about CODE, not about prose: a doc comment is
 * allowed to say "(unavailable in this build)" when it is explaining why
 * that string was removed, and the check must not fire on the
 * explanation. Offsets are preserved so a stripped source can still be
 * sliced with the same indices as the original.
 */
function stripComments(src) {
  let out = '';
  let i = 0;
  const n = src.length;
  while (i < n) {
    const ch = src[i];
    if (ch === '"') {
      // Copy string literals verbatim; a `//` inside a string is data.
      let j = i + 1;
      while (j < n) {
        if (src[j] === '\\') { j += 2; continue; }
        if (src[j] === '"') { j++; break; }
        j++;
      }
      out += src.slice(i, j);
      i = j;
      continue;
    }
    if (ch === '`' || (ch === "'" && src[i + 1] === "'" && src[i + 2] === "'")) {
      // Template literal / JSX-free backtick string.
      let j = i + 1;
      while (j < n) {
        if (src[j] === '\\') { j += 2; continue; }
        if (src[j] === '`') { j++; break; }
        j++;
      }
      out += src.slice(i, j);
      i = j;
      continue;
    }
    if (src.startsWith('//', i)) {
      let j = i;
      while (j < n && src[j] !== '\n') j++;
      out += ' '.repeat(j - i);
      i = j;
      continue;
    }
    if (src.startsWith('/*', i)) {
      const end = src.indexOf('*/', i + 2);
      const j = end === -1 ? n : end + 2;
      out += src.slice(i, j).replace(/[^\n]/g, ' ');
      i = j;
      continue;
    }
    out += ch;
    i++;
  }
  return out;
}

/** A balanced `[...]`, `{...}` or `(...)` starting at `startIdx`. */
function balancedBlock(src, startIdx, open, close) {
  if (src[startIdx] !== open) return null;
  let depth = 0;
  let i = startIdx;
  while (i < src.length) {
    const ch = src[i];
    if (ch === '"') {
      i++;
      while (i < src.length) {
        if (src[i] === '\\') { i += 2; continue; }
        if (src[i] === '"') { i++; break; }
        i++;
      }
      continue;
    }
    if (src.startsWith('//', i)) { while (i < src.length && src[i] !== '\n') i++; continue; }
    if (src.startsWith('/*', i)) {
      const end = src.indexOf('*/', i + 2);
      i = end === -1 ? src.length : end + 2;
      continue;
    }
    if (ch === open) depth++;
    else if (ch === close) {
      depth--;
      if (depth === 0) return src.slice(startIdx, i + 1);
    }
    i++;
  }
  return null;
}

/**
 * Split a `match id { ... }` body into its arms.
 *
 * ONE splitter, two callers. They used to disagree about what a valid arm
 * looks like: the dispatch-coverage check accepted only `CommandId::X =>`
 * while the stub-refusal check accepted `CommandId::X` and `Self::X`. Rust
 * allows both, and `clippy::use_self` rewrites the path to `Self::` on
 * request — so the day anyone ran that lint over main.rs, one check would
 * silently stop seeing arms and report most of the registry as uncovered,
 * while the other carried on reporting the truth. Two checks, one file, two
 * answers, and nothing crashed to reveal it.
 *
 * A block-bodied arm is legal without a trailing comma — rustfmt drops it —
 * so arms are split on the next PATTERN, never on commas.
 *
 * Wildcards come back in `wildcards` with their text; they are not arms and
 * must never be counted as coverage.
 */
function splitArms(block) {
  const starts = [];
  let depth = 0;
  // `balancedBlock` returns the block WITH its braces, so the leading `{`
  // belongs to the enclosing `match`, not to the arms. Counting it puts
  // every arm one level too deep and the split comes back empty — which
  // looks exactly like "the dispatch lost all forty-one commands".
  let i = block[0] === '{' ? 1 : 0;
  let atLineStart = true;

  while (i < block.length) {
    const ch = block[i];
    if (ch === '"' || ch === '`') {
      const close = ch;
      i++;
      while (i < block.length) {
        if (close === '"' && block[i] === '\\') { i += 2; continue; }
        if (block[i] === close) { i++; break; }
        i++;
      }
      atLineStart = false;
      continue;
    }
    // `'{'` is a brace inside a char literal; a lifetime is not. Telling
    // them apart is what keeps depth honest.
    if (ch === "'") {
      if (block[i + 1] === '\\') { i += 3; }
      else if (block[i + 2] === "'") { i += 3; }
      else { i += 1; }
      atLineStart = false;
      continue;
    }
    if (ch === '\n') { atLineStart = true; i++; continue; }
    if (/\s/.test(ch)) { i++; continue; }

    // An arm pattern is only an arm at the match's own level, at the start
    // of a line. A `match` inside an arm has its own `_ =>` and its own
    // `CommandId::` patterns, and counting those is how `_ =>
    // String::new()` inside a payload formatter came to be reported as a
    // wildcard arm of the typed dispatch — a false positive on code that
    // was correct.
    //
    // Between them, the two rules close the reachable cases: `depth === 0`
    // rejects anything nested inside an arm, and `atLineStart` rejects
    // anything in the middle of a line. A string literal can neither begin
    // a line inside the dispatch (it would not be valid there) nor sit at
    // depth zero, so text like `CommandId::X =>` in a help string cannot
    // be mistaken for an arm. That was checked, not assumed — see the
    // self-test notes on why there is deliberately no case for it.
    if (atLineStart && depth === 0) {
      const m = /^((?:CommandId|Self)::[A-Za-z0-9]+|_)[ \t]*=>/.exec(block.slice(i));
      if (m) {
        starts.push({ at: i, id: m[1] });
        i += m[0].length;
        atLineStart = false;
        continue;
      }
    }
    atLineStart = false;
    if (ch === '{') { depth++; i++; continue; }
    if (ch === '}') { depth--; i++; continue; }
    i++;
  }

  const arms = [];
  const wildcards = [];
  for (let k = 0; k < starts.length; k++) {
    const name = starts[k].id;
    const text = block.slice(
      starts[k].at,
      k + 1 < starts.length ? starts[k + 1].at : block.length,
    );
    if (name === '_') { wildcards.push(text); continue; }
    arms.push({ name: name.split('::')[1], text });
  }
  return { arms, wildcards };
}

/** Body of the block that opens at the first `{` after `name`. */
function bodyAfter(src, name) {
  const at = src.indexOf(name);
  if (at === -1) return null;
  const brace = src.indexOf('{', at);
  if (brace === -1) return null;
  return balancedBlock(src, brace, '{', '}');
}

/**
 * Patterns a `match` covers, with the head of each arm's value.
 *
 * Arms are read from a whitespace-normalised body because rustfmt puts one
 * pattern per line for a long `|` chain:
 *
 *     CommandId::Status
 *     | CommandId::Context
 *     => Section::Session,
 *
 * A per-line regex sees zero patterns there and reports the whole function
 * as uncovered. Normalising first, then splitting on commas at depth zero,
 * handles the grouped and the single-pattern form with one code path.
 */
function matchArms(rawBody) {
  if (rawBody === null || rawBody === undefined) return null;
  const code = stripComments(rawBody);
  const matchAt = code.indexOf('match ');
  if (matchAt === -1) return null;
  // Take the MATCH block, not the function block. Splitting on commas in
  // the function body instead counts `match self {` as one level of
  // nesting, which puts every arm separator above depth zero and yields
  // zero arms from a perfectly good match.
  const block = balancedBlock(code, code.indexOf('{', matchAt), '{', '}');
  if (!block) return null;
  const inner = block.slice(1, -1);
  const parts = [];
  let depth = 0;
  let cur = '';
  for (const ch of inner) {
    if (ch === '(' || ch === '[' || ch === '{') depth++;
    else if (ch === ')' || ch === ']' || ch === '}') {
      depth--;
      // A block-bodied match arm needs no trailing comma, and rustfmt
      // REMOVES one when the arm ends in `}`. Splitting only on commas
      // then welds the next arm onto this one, the name list fails
      // validation, and both arms silently vanish from the coverage
      // report. The close brace is the real terminator; the comma is a
      // courtesy.
      if (ch === '}' && depth === 0) {
        if (cur.trim()) parts.push(cur);
        cur = '';
        continue;
      }
    }
    if (ch === ',' && depth === 0) { parts.push(cur); cur = ''; continue; }
    cur += ch;
  }
  if (cur.trim()) parts.push(cur);

  const arms = [];
  for (const raw of parts) {
    const s = raw.replace(/\s+/g, ' ').trim();
    const at = s.indexOf('=>');
    if (at === -1) continue;
    const patterns = s.slice(0, at).trim();
    const value = s.slice(at + 2).trim();
    if (!patterns) continue;
    if (patterns === '_') { arms.push({ kind: 'wildcard', value }); continue; }
    // `CommandId::X` and `Self::X` name the same variant. Inside `impl
    // CommandId` the workspace's `use_self` lint requires `Self`, so
    // accepting only one spelling would make this gate fail on correct,
    // clippy-clean code — a gate that punishes the lint policy is worse
    // than no gate.
    const names = patterns.split('|').map((p) => p.trim().replace(/^(CommandId|Self)::/, ''));
    if (!names.every((n) => /^[A-Z][A-Za-z0-9]*$/.test(n))) continue;
    for (const n of names) arms.push({ kind: 'variant', name: n, value });
  }
  return arms;
}

/** The registry model, read out of the single canonical table. */
function parseRegistry(rawSrc) {
  const src = stripComments(rawSrc);

  const idAt = src.indexOf('pub enum CommandId');
  const idBlock = idAt === -1 ? null : balancedBlock(src, src.indexOf('{', idAt), '{', '}');
  if (!idBlock) return { error: 'CommandId enum not found' };
  const variants = [];
  for (const line of idBlock.split('\n').slice(1)) {
    const m = /^\s{4}([A-Z][A-Za-z0-9]*)\s*,?\s*$/.exec(line);
    if (m) variants.push(m[1]);
  }

  // The `= &[` anchor matters. `indexOf('[')` finds the `[` of the type
  // `&[CommandSpec]`, and the resulting "table" has no entries in it —
  // which reads as "the table is empty", not as "the parser is wrong".
  const specsAt = src.indexOf('pub const SPECS');
  if (specsAt === -1) return { error: 'SPECS table not found' };
  const arrAnchor = src.indexOf('= &[', specsAt);
  if (arrAnchor === -1) return { error: 'SPECS assignment not found' };
  // The `[` AFTER the anchor, not the one inside `&[CommandSpec]`. Counting
  // an offset by hand is how this ended up reading a three-word "table"
  // with no entries and reporting it as an empty registry.
  const arrStart = src.indexOf('[', arrAnchor);
  if (arrStart === -1) return { error: 'SPECS array literal not found' };
  const specsBlock = balancedBlock(src, arrStart, '[', ']');
  if (!specsBlock) return { error: 'SPECS block unbalanced' };
  const specs = [];
  const entryRe = /CommandSpec\s*\{\s*id:\s*CommandId::([A-Za-z0-9]+)/g;
  let m;
  while ((m = entryRe.exec(specsBlock)) !== null) specs.push(m[1]);

  const statusArms = matchArms(bodyAfter(src, 'pub const fn status')) || [];
  const stubs = statusArms
    .filter((a) => a.kind === 'variant' && /CommandStatus::Unavailable/.test(a.value || ''))
    .map((a) => a.name);

  return { variants, specs, stubs, src };
}

// ---------------------------------------------------------------------------
// Checks
// ---------------------------------------------------------------------------
function runChecks(raw) {
  const registrySrc = raw.registry;
  const shellRaw = raw.shell;
  const uiJs = raw.ideJs;
  const uiEng = raw.engJs;

  const results = [];
  const check = (name, ok, detail) => {
    results.push({ check: name, ok: !!ok, detail: detail === undefined ? null : detail });
    return !!ok;
  };

  const reg = parseRegistry(registrySrc);
  if (reg.error) {
    check('registry:parses', false, reg.error);
    return results;
  }
  const { variants, specs, stubs } = reg;
  const V = new Set(variants);

  // -- the table --------------------------------------------------------
  check('registry:parses', variants.length > 0 && specs.length > 0,
    { variants: variants.length, specs: specs.length });
  check('registry:one-spec-per-variant', specs.length === variants.length,
    { variants: variants.length, specs: specs.length });
  const dupSpecs = specs.filter((v, i) => specs.indexOf(v) !== i);
  check('registry:no-duplicate-spec', dupSpecs.length === 0, dupSpecs);
  const notACommand = specs.filter((s) => !V.has(s));
  check('registry:every-spec-is-a-variant', notACommand.length === 0, notACommand);
  const noSpec = variants.filter((v) => !specs.includes(v));
  check('registry:every-variant-has-a-spec', noSpec.length === 0, noSpec);

  // -- the derived tables ----------------------------------------------
  // A wildcard in `section()` or `status()` silently reclassifies every
  // command added tomorrow. In this codebase that wildcard was, literally,
  // "Unavailable" — so the failure mode was a command shipping grey.
  for (const fn of ['section', 'status', 'name', 'bare']) {
    const arms = matchArms(bodyAfter(reg.src, 'pub const fn ' + fn));
    if (arms === null) { check(`registry:${fn}-parses`, false, 'not found'); continue; }
    const covered = new Set(arms.filter((a) => a.kind === 'variant').map((a) => a.name));
    const wildcards = arms.filter((a) => a.kind === 'wildcard').length;
    const missing = variants.filter((v) => !covered.has(v));
    const unknown = [...covered].filter((c) => !V.has(c));
    check(`registry:${fn}-is-exhaustive`,
      missing.length === 0 && unknown.length === 0 && wildcards === 0,
      { missing, unknown, wildcards });
  }

  // The two functions that must agree. `section()` bucketing a command as
  // Unavailable while `status()` calls it Available is the one
  // inconsistency that would show up in the UI as a grey button that works.
  const sectionArms = (matchArms(bodyAfter(reg.src, 'pub const fn section')) || [])
    .filter((a) => a.kind === 'variant');
  const unavailableBySection = new Set(
    sectionArms.filter((a) => /(?:Section|Self)::Unavailable/.test(a.value || '')).map((a) => a.name),
  );
  const availableByStatus = new Set(variants.filter((v) => !stubs.includes(v)));
  const disagreement = [...availableByStatus].filter((v) => unavailableBySection.has(v));
  check('registry:section-and-status-agree', disagreement.length === 0, disagreement);

  // -- the shell has exactly one registry ------------------------------
  const shellCode = stripComments(shellRaw);
  for (const ghost of ['STUB_COMMANDS', 'REAL_COMMANDS', 'COMMAND_SECTIONS', 'SECTION_ORDER']) {
    check(`shell:no-second-registry(${ghost})`, !shellCode.includes(ghost), ghost);
  }
  const listBody = bodyAfter(shellCode, 'async fn list_commands');
  check('shell:list_commands-exists', listBody !== null, null);
  if (listBody !== null) {
    check('shell:list_commands-reads-the-canonical-table',
      /command_registry::entries\(\)/.test(listBody), null);
    check('shell:list_commands-has-no-registry-literal',
      !/cmd\(\s*"\//.test(listBody), null);
  }
  check('shell:no-prose-availability-suffix',
    !shellCode.includes('(unavailable in this build)'), null);

  // -- tests that scan this file's own source ----------------------------
  //
  // Four of these tests read `include_str!("main.rs")` and assert on it.
  // That makes the file's own comments part of the fixture, which is a
  // trap with no visible edge: the comment explaining WHY `/status` used
  // to ask which tab was in front has to name `current_chat_id` to be
  // useful — and that sentence alone fails a test whose assertion is
  // `!contains("current_chat_id")`.
  //
  // So all four were red before anything else was broken, and no amount of
  // correctness elsewhere in the file would have shown it. `code_only`
  // strips comments and string literals so the assertion sees CODE. This
  // checks that every test reading the source actually routes through it:
  // the failure mode is otherwise discovered by cargo, minutes or hours
  // later, in a workspace that is frequently red for someone else's
  // reasons.
  {
    const TEST_FN = /#\[test\][\s\S]{0,80}?fn\s+([A-Za-z0-9_]+)\s*\(\s*\)\s*\{/g;
    // Only a NEGATIVE assertion is fragile here.
    //
    // `assert!(sig.contains("chat_id: Option<ChatId>"))` cannot be broken
    // by a comment: comments add text, and the assertion wants text to be
    // there. `assert!(!dispatch.contains("current_chat_id"))` can, and did.
    //
    // The first version of this check flagged every test that reads the
    // source and required `code_only` of all of them. Two tests did not
    // need it — they assert that something EXISTS — so the check reported
    // them and invited a pointless edit. Broad is not the same as careful.
    const NEGATIVE = /!\s*[A-Za-z_][A-Za-z0-9_]*\s*\.\s*(contains|matches)\s*\(/;
    const scanners = [];
    let tm;
    while ((tm = TEST_FN.exec(shellCode)) !== null) {
      const open = shellCode.indexOf('{', tm.index + tm[0].length - 1);
      const body = balancedBlock(shellCode, open, '{', '}');
      if (body === null) continue;
      if (!body.includes('include_str!("main.rs")')) continue;
      if (!NEGATIVE.test(body)) continue; // asserts presence; prose cannot fail it
      scanners.push({
        name: tm[1],
        strips: body.includes('code_only('),
      });
    }
    check('ipc:source-scanning-tests-see-code-not-prose',
      scanners.length > 0 && scanners.every((s) => s.strips),
      {
        negativelyAsserting: scanners.length,
        unstripped: scanners.filter((s) => !s.strips).map((s) => s.name),
      });
  }

  // -- the typed dispatch ----------------------------------------------
  const matchAt = shellCode.indexOf('let (ok, output) = match id {');
  check('shell:dispatch-matches-the-typed-id', matchAt !== -1, null);
  // Every check below is inside a conditional, so a rename of the dispatch
  // marker does not fail them — it makes them vanish. The report then gets
  // SHORTER, with no failure added, and a reader counts fewer green checks
  // and concludes everything is fine. A check that could not run is not a
  // check that passed.
  //
  // They are declared here and filled in below, so the count stays 45
  // whatever shape main.rs is in.
  const DISPATCH_CHECKS = [
    'shell:dispatch-parses',
    'shell:dispatch-covers-every-command',
    'shell:stub-arms-use-the-registry-refusal',
    'shell:no-string-dispatch-arms',
  ];
  const skipDispatch = (reason) => {
    for (const c of DISPATCH_CHECKS) {
      if (!results.some((r) => r.check === c)) check(c, false, reason);
    }
  };
  if (matchAt === -1) {
    skipDispatch('typed dispatch not found');
  } else {
    const block = balancedBlock(shellCode, shellCode.indexOf('{', matchAt), '{', '}');
    check('shell:dispatch-parses', block !== null, null);
    if (block === null) {
      skipDispatch('dispatch block did not parse');
    } else {
      const { arms, wildcards } = splitArms(block);
      const covered = new Set(arms.map((a) => a.name));
      const missing = variants.filter((v) => !covered.has(v));
      const unknown = [...covered].filter((c) => !V.has(c));
      const dup = arms.map((a) => a.name).filter(
        (v, i, list) => list.indexOf(v) !== i,
      );
      check('shell:dispatch-covers-every-command',
        missing.length === 0 && unknown.length === 0
          && wildcards.length === 0 && dup.length === 0,
        { missing, unknown, wildcards: wildcards.length, duplicate: dup });

      // A stub arm that hand-writes its sentence is a second copy of the
      // reason. It has to go through the registry.
      //
      // Asserted over each arm's whole text rather than one line. The
      // previous form required `(false,` and `refusal(` on the same line,
      // so the day rustfmt wrapped these arms onto three lines the gate
      // reported fifteen correct arms as violations. A gate that breaks when
      // the formatter runs teaches people to distrust it, and they stop
      // reading it.
      const notUsingRegistry = arms
        .filter((a) => stubs.includes(a.name))
        .filter((a) => !a.text.includes('refusal(CommandId::' + a.name + ')'))
        .map((a) => a.name);
      check('shell:stub-arms-use-the-registry-refusal',
        notUsingRegistry.length === 0, notUsingRegistry);

      check('shell:no-string-dispatch-arms',
        !/^\s*"[a-z0-9_-]+"\s*=>/m.test(block), null);
    }
  }

  // -- front end reads the typed fields --------------------------------
  // Scoped to `c.` — the engineering module has its own local `{ group }`
  // wrapper for a section heading, which is a different thing entirely.
  for (const [label, src] of [['ide.js', uiJs], ['ide-engineering.js', uiEng]]) {
    const code = stripComments(src);
    check(`ui:${label}-uses-ok-not-group`,
      !/\bc\.group\b|\bcmd\.group\b/.test(code), null);
    check(`ui:${label}-does-not-parse-help-prose`,
      !code.includes('unavailable in this build'), null);
  }
  check('ui:stub-test-reads-the-ok-field',
    /c\.ok === false/.test(stripComments(uiJs) + stripComments(uiEng)), null);

  // -- per-chat isolation of the IPC surface ---------------------------
  const ptySeen = [];
  const ptyMissingChat = [];
  for (const [, name, body] of shellCode.matchAll(/struct (Pty\w*Args) \{([^}]*)\}/g)) {
    ptySeen.push(name);
    if (!/chat_id\s*:\s*ChatId/.test(body)) ptyMissingChat.push(name);
  }
  check('ipc:pty-arg-structs-found', ptySeen.length >= 4, ptySeen);
  check('ipc:every-pty-arg-struct-carries-chat-id',
    ptyMissingChat.length === 0, ptyMissingChat);
  check('ipc:pty-slots-carry-an-owner',
    /struct PtySlot \{[^}]*chat_id\s*:\s*ChatId/.test(shellCode), null);
  check('ipc:pty-writes-are-owner-checked',
    /get_owned\(/.test(shellCode) && /remove\(args\.id, args\.chat_id\)/.test(shellCode), null);

  // The terminal emitted `pty-data` / `pty-exit` on every byte for the
  // life of this product with nothing listening anywhere. Both channels
  // must have a subscription or the Terminal view is a dead control.
  for (const ev of ['pty-data', 'pty-exit']) {
    check(`ipc:${ev}-is-emitted`, shellCode.includes(`"${ev}"`), null);
    check(`ui:${ev}-has-a-listener`, uiJs.includes(`listen('${ev}'`), null);
  }

  // -- every mutating payload must name its chat -------------------------
  //
  // Four payloads used to take `chat_id: Option<ChatId>` and fall back to
  // the session's focused chat. All four can mutate a workspace or grant a
  // permission, so the fallback was a way to act on a repository the
  // caller never named.
  //
  // The Rust tests drive serde and prove the boundary refuses. These
  // checks exist so the same regression is visible in five seconds rather
  // than after a 30-minute build — and, unlike the Rust test, they catch
  // a `#[serde(default)]` creeping back in, because the two are separate
  // failures and only the serde test sees the second one.
  const MUTATING_PAYLOADS = [
    'SendMessageArgs',
    'ConsentArgs',
    'ApprovalRespondArgs',
    'ConfirmExecArgs',
  ];
  const notRequired = [];
  for (const name of MUTATING_PAYLOADS) {
    const struct = shellCode.match(new RegExp('struct\\s+' + name + '\\s*\\{([^}]*)\\}'));
    if (!struct) { notRequired.push(name + ' (struct not found)'); continue; }
    const body = struct[1];
    if (!/\bchat_id\s*:\s*ChatId\s*,/.test(body)) {
      notRequired.push(name + ' (chat_id is not a required ChatId)');
      continue;
    }
    // A `#[serde(default)]` directly above the field would make an absent
    // chat_id deserialise to the type's Default anyway.
    if (/#\[serde\(default\)\]\s*\n\s*chat_id\s*:/.test(body)) {
      notRequired.push(name + ' (chat_id is serde-defaulted)');
    }
  }
  check('ipc:mutating-payloads-require-chat-id',
    notRequired.length === 0, notRequired);

  // And the runtime half: no mutating handler may reach for the focused
  // chat to decide who it is.
  const reachesForFocus = [];
  for (const fn of ['async fn send_message', 'async fn consent_response',
    'async fn ide_respond_approval', 'async fn confirm_review_exec']) {
    const at = shellCode.indexOf(fn);
    if (at === -1) { reachesForFocus.push(fn + ' (not found)'); continue; }
    const body = shellCode.slice(at, at + 4000);
    if (body.includes('current_chat_id')) reachesForFocus.push(fn);
  }
  check('ipc:no-mutating-handler-falls-back-to-the-focused-chat',
    reachesForFocus.length === 0, reachesForFocus);

  // The read-only diagnostic keeps its optional chat. Pinned so the
  // tightening above cannot be "finished" by applying it uniformly, which
  // would make a legitimate session-wide read refuse.
  check('ipc:read-only-snapshot-stays-optional',
    /async fn ide_snapshot[\s\S]{0,240}chat_id: Option<ChatId>/.test(shellCode), null);

  // -- the slash dispatch reads the chat that asked ---------------------
  //
  // Sixteen arms opened with the same six lines that re-derived the chat
  // from `current_chat_id` — "the tab that happens to be in front". Typing
  // `/diff` in tab A while tab B was focused returned TAB B's working
  // tree, its file list and its changed paths, formatted exactly like a
  // correct answer and written into A's transcript.
  //
  // The Rust tests drive the source of `send_message`; these read it
  // statically so the property is checked in five seconds rather than
  // after a build, and so it is checked even while the workspace is
  // red for an unrelated reason.
  const dispatchAt = shellCode.indexOf('let (ok, output) = match id {');
  if (dispatchAt !== -1) {
    // Closed by brace counting, not by searching for `\n        };`.
    //
    // That line-anchored close is an assumption about how the file happens
    // to be indented today. The day rustfmt reindents the match, the search
    // finds nothing, `stop` is -1, and `dispatch` becomes the entire rest
    // of main.rs — including `current_chat_id` in code that has nothing to
    // do with slash dispatch. The checks below would then report a
    // regression that does not exist. Same brittleness as the stub-arm
    // check above, and it was sitting here untouched.
    const dOpen = shellCode.indexOf('{', dispatchAt);
    // `balancedBlock` returns the block TEXT, not an offset — the same
    // value the dispatch-coverage check uses a few dozen lines up. Adding
    // it to an index (it is a string) silently yields `NaN` and an empty
    // slice, which would make every check below report `bound: 0`.
    const dispatch = balancedBlock(shellCode, dOpen, '{', '}');
    check('ipc:dispatch-block-closes', dispatch !== null, null);
    check('ipc:no-slash-arm-derives-its-chat-from-focus',
      dispatch !== null && !dispatch.includes('current_chat_id'), null);
    check('ipc:no-slash-arm-derives-its-chat-from-focus-or',
      dispatch !== null && !dispatch.includes('.and_then(|s| s.current_chat_id)'), null);
    // And the positive form, stated as an implication rather than as a count.
    //
    // `bound >= 15` was satisfied by any fifteen occurrences anywhere in
    // the dispatch. Unbind one workspace arm and add a stray `Some(
    // args.chat_id)` anywhere else in the match, and the count still stood
    // at fifteen — the gate reported a project-bound dispatch while one more
    // command was answering with the wrong project's files.
    //
    // The implication cannot be gamed that way: an arm that asks WHICH chat
    // it is running for has to ask the caller. `match chat_id` is the marker
    // for "this arm depends on a bound chat" — it is the fail-closed guard
    // every workspace-bound arm opens with.
    const chatArms = splitArms(dispatch).arms
      .filter((a) => a.text.includes('match chat_id'));
    const unbound = chatArms
      .filter((a) => !a.text.includes('Some(args.chat_id)'))
      .map((a) => a.name);
    check('ipc:workspace-bound-arms-bind-the-invoking-chat',
      chatArms.length > 0 && unbound.length === 0,
      { guardedArms: chatArms.length, unbound });

    // The implication above keys on `match chat_id`, which is how sixteen
    // of the seventeen workspace arms are written. `/status` is not: it
    // binds the same `Some(args.chat_id)` and passes it to `workspace_for`
    // the same way, but reaches the absent case with `if let Some(cid)`
    // instead of a `match`. Both are safe — the chat is the caller's, and
    // "no chat" is handled rather than guessed — so both are correct, and a
    // gate that only recognises one shape silently covers seventeen arms as
    // sixteen.
    //
    // This one keys on what an arm DOES rather than how it is phrased: read
    // the workspace, and it must have bound a chat to read it through. It
    // survives the phrasing, which is the point.
    const readers = splitArms(dispatch).arms
      .filter((a) => a.text.includes('workspace_for('));
    const readersUnbound = readers
      .filter((a) => !a.text.includes('Some(args.chat_id)'))
      .map((a) => a.name);
    check('ipc:every-workspace-reading-arm-binds-its-own-chat',
      readers.length > 0 && readersUnbound.length === 0,
      { readingArms: readers.length, unbound: readersUnbound });

    // Kept as a floor, because it fails differently: if the arms stop
    // binding a chat at all, the two checks above pass vacuously over
    // empty sets, and this one notices.
    //
    // The threshold is `readers.length`, not the literal 15 it used to be.
    // Every workspace-reading arm contributes at least one binding, so
    // that is the number that actually means something — and it moves by
    // itself when an arm is added or removed. A constant here would have to
    // be edited by hand at the same moment somebody adds a command, which
    // is exactly when nobody is reading gates.
    const bound = ((dispatch || '').match(/Some\(args\.chat_id\)/g) || []).length;
    check('ipc:the-chat-binding-is-not-being-deleted',
      bound >= readers.length, { bound, readingArms: readers.length });
  } else {
    // All six, not one. When the dispatch marker moves — renamed, or
    // reindented out of the literal the search looks for — the checks that
    // depend on it cannot run. Reporting only the first would let the other
    // five vanish from the output: a shorter report, no failures, and a
    // reader who concludes they are fine. A check that could not run is not
    // a check that passed, and the two must not look the same on the page.
    const NOT_RUN = 'typed dispatch not found';
    for (const c of [
      'ipc:dispatch-block-closes',
      'ipc:no-slash-arm-derives-its-chat-from-focus',
      'ipc:no-slash-arm-derives-its-chat-from-focus-or',
      'ipc:workspace-bound-arms-bind-the-invoking-chat',
      'ipc:every-workspace-reading-arm-binds-its-own-chat',
      'ipc:the-chat-binding-is-not-being-deleted',
    ]) check(c, false, NOT_RUN);
  }

  return results;
}

// ---------------------------------------------------------------------------
// Driver
// ---------------------------------------------------------------------------
function evaluate(tree) {
  const read = (rel) => fs.readFileSync(path.join(tree, rel), 'utf8');
  return runChecks({
    registry: read(PATHS.registry),
    shell: read(PATHS.shell),
    ideJs: read(PATHS.ideJs),
    engJs: read(PATHS.engJs),
  });
}

function main() {
  const missing = Object.values(PATHS).filter((p) => !fs.existsSync(path.join(ROOT, p)));
  if (missing.length) {
    console.log(JSON.stringify({
      check: 'inputs:exist', ok: false,
      detail: missing.map((p) => path.relative(ROOT, p)),
    }));
    process.exit(1);
  }
  const results = evaluate(ROOT);
  const failures = results.filter((r) => !r.ok);
  for (const r of results) console.log(JSON.stringify(r));
  console.log(JSON.stringify({ summary: true, checks: results.length, failures: failures.length }));
  process.exit(failures.length === 0 ? 0 : 1);
}

// ---------------------------------------------------------------------------
// Self-test: prove each check can fail.
//
// Each case mutates ONE file in a throwaway copy of the tree and asserts
// that the named check reports `ok: false`. A gate whose checks pass no
// matter what is decoration. This repository has already shipped one.
// ---------------------------------------------------------------------------
const CASES = [
  {
    name: 'registry command loses its dispatch arm',
    expect: 'shell:dispatch-covers-every-command',
    file: 'shell',
    mutate: (s) => s.replace(
      /\r?\n\s*CommandId::Status =>/,
      '\n            CommandId::StatusGone =>',
    ),
  },
  {
    name: 'dispatch grows a wildcard arm',
    expect: 'shell:dispatch-covers-every-command',
    file: 'shell',
    // Anchored on the Voice arm's own text rather than on the layout: the
    // arm may be one line or several, and the mutation must not depend on
    // which the formatter last chose.
    mutate: (s) => s.replace(
      /(CommandId::Voice =>(?:[^\n]*\n)*?[^\n]*?refusal\(CommandId::Voice\))/,
      '_ => (false, "catch-all".into()),\n            $1',
    ),
  },
  {
    name: 'an arm names a command that does not exist',
    expect: 'shell:dispatch-covers-every-command',
    file: 'shell',
    mutate: (s) => s.replace(
      /(\r?\n(\s*)CommandId::Help =>)/,
      '\n$2CommandId::Nonsense => (false, "x".into()),$1',
    ),
  },
  {
    name: 'section() grows a wildcard that reclassifies the stubs',
    expect: 'registry:section-is-exhaustive',
    file: 'registry',
    // Scoped to the `section()` body. An unscoped `[\s\S]*?` replacement
    // runs on to the first `=> Section::Unavailable,` it meets, which may
    // be in a different function, and then eats the code between — the
    // mutation stops being the thing it claims to be.
    // SCOPED to the `section()` body. An unscoped `[\s\S]*?` finds the first
    // `Self::Approve` anywhere in the file — which is in `name()` — and runs
    // to the first `Section::Unavailable,` it meets, swallowing `name()`,
    // `bare()` and most of `section()` on the way. The result is not the
    // mutation it claims to be: three `*-parses` checks fail and the check
    // under test passes. That is why the driver reports which check it
    // expected.
    mutate: (s) => {
      const at = s.indexOf('pub const fn section');
      const brace = s.indexOf('{', at);
      const end = s.indexOf('\r\n        }', brace) >= 0
        ? s.indexOf('\r\n        }', brace)
        : s.indexOf('\n        }', brace);
      const body = s.slice(brace, end);
      const mutatedBody = body.replace(
        /Self::Approve[\s\S]*?=> Section::Unavailable,/,
        '_ => Section::Unavailable,',
      );
      return s.slice(0, brace) + mutatedBody + s.slice(end);
    },
  },
  {
    name: 'status() grows a wildcard',
    expect: 'registry:status-is-exhaustive',
    file: 'registry',
    mutate: (s) => s.replace(
      /Self::Approve => CommandStatus::Unavailable \{/,
      '_ => CommandStatus::Available,',
    ),
  },
  {
    name: 'section() and status() stop agreeing',
    expect: 'registry:section-and-status-agree',
    file: 'registry',
    mutate: (s) => s.replace(
      /Self::Status \| Self::Context => Section::Session,/,
      'Self::Status => Section::Unavailable,\n            Self::Context => Section::Session,',
    ),
  },
  {
    name: 'a spec entry is deleted for a live command',
    expect: 'registry:one-spec-per-variant',
    file: 'registry',
    mutate: (s) => s.replace(
      /CommandSpec \{\s*id: CommandId::Coverage,[\s\S]*?label: "Coverage",\s*\},/,
      '',
    ),
  },
  {
    name: 'the shell grows a second registry list',
    expect: 'shell:no-second-registry(STUB_COMMANDS)',
    file: 'shell',
    mutate: (s) => s.replace(
      /\r?\n#\[tauri::command\]\r?\nasync fn list_commands/,
      '\r\nconst STUB_COMMANDS: &[&str] = &["/nope"];\r\n\r\n#[tauri::command]\r\nasync fn list_commands',
    ),
  },
  {
    name: 'list_commands stops reading the canonical table',
    expect: 'shell:list_commands-reads-the-canonical-table',
    file: 'shell',
    mutate: (s) => s.replace(/milo_core::command_registry::entries\(\)/, 'Vec::new()'),
  },
  {
    name: 'the front end infers availability from the section label again',
    expect: 'ui:ide.js-uses-ok-not-group',
    file: 'ideJs',
    mutate: (s) => s.replace(/return !!c && c\.ok === false;/, "return !!c && c.group === 'Unavailable';"),
  },
  {
    name: 'the front end parses the help sentence again',
    expect: 'ui:ide-engineering.js-does-not-parse-help-prose',
    file: 'engJs',
    mutate: (s) => s.replace(
      /const isStub = \(c\) => !!c && c\.ok === false;/,
      "const isStub = (c) => String(c.help).endsWith('(unavailable in this build)');",
    ),
  },
  {
    name: 'a mutating payload makes chat_id optional again',
    expect: 'ipc:mutating-payloads-require-chat-id',
    file: 'shell',
    // The exact regression this work package closed: a `#[serde(default)]`
    // plus `Option<ChatId>` turns "this send names no project" from a
    // refusal into a guess at whichever tab is in front.
    //
    // Scoped to the struct. An unscoped `\s*chat_id: ChatId,` walks
    // backwards over newlines and matches an earlier occurrence in the
    // file — mutating a comment or a different struct — which is how a
    // self-test case passes without testing anything.
    mutate: (s) => {
      const at = s.indexOf('struct SendMessageArgs {');
      if (at === -1) return s;
      const end = s.indexOf('\r\n}', at) >= 0 ? s.indexOf('\r\n}', at) : s.indexOf('\n}', at);
      const body = s.slice(at, end);
      const mutated = body.replace(
        /\s*chat_id: ChatId,\s*$/,
        '\n    #[serde(default)]\n    chat_id: Option<ChatId>,\n  ',
      );
      return s.slice(0, at) + mutated + s.slice(end);
    },
  },
  {
    name: 'a mutating handler falls back to the focused chat again',
    expect: 'ipc:no-mutating-handler-falls-back-to-the-focused-chat',
    file: 'shell',
    // Simpler and less clever than the obvious regex: drop one line in.
    // A handler body is the space between its signature and its first
    // statement, and that is where a fallback would live.
    mutate: (s) => s.replace(
      /async fn consent_response\(args: ConsentArgs\) -> Result<\(\), String> \{\r?\n/,
      '$&    let _focused = state.session.lock().await.as_ref().and_then(|s| s.current_chat_id);\n',
    ),
  },
  {
    name: 'a slash arm goes back to asking which tab is in front',
    expect: 'ipc:no-slash-arm-derives-its-chat-from-focus',
    file: 'shell',
    // The exact regression this work package closed: `/diff` typed in one
    // project tab answered with another project's working tree, formatted
    // exactly like a correct answer.
    mutate: (s) => s.replace(
      /let chat_id = Some\(args\.chat_id\);/,
      'let chat_id = state\n                        .session\n                        .lock()\n' +
      '                        .await\n                        .as_ref()\n' +
      '                        .and_then(|s| s.current_chat_id);',
    ),
  },
  {
    name: 'a PTY argument struct loses chat_id',
    expect: 'ipc:every-pty-arg-struct-carries-chat-id',
    file: 'shell',
    mutate: (s) => s.replace(
      /(struct PtyWriteArgs \{[^}]*?)\n\s*chat_id: ChatId,/s,
      '$1\n    // chat_id removed',
    ),
  },
  {
    name: 'PTY ownership enforcement is removed',
    expect: 'ipc:pty-writes-are-owner-checked',
    file: 'shell',
    mutate: (s) => s.split('get_owned(').join('get('),
  },
  {
    name: 'the terminal output channel loses its listener',
    expect: 'ui:pty-data-has-a-listener',
    file: 'ideJs',
    mutate: (s) => s.replace(/^\s*listen\('pty-data'[^\n]*\n/m, ''),
  },
  {
    name: 'every arm respelled Self:: is still the same arm',
    stillPass: [
      'shell:dispatch-covers-every-command',
      'shell:stub-arms-use-the-registry-refusal',
    ],
    file: 'shell',
    // Scoped to the dispatch block by brace counting rather than by a
    // regex. An unscoped replace would also rewrite `CommandId::X =>`
    // wherever else it appears in main.rs — and if that is inside the test
    // module, `Self::` does not mean anything there. The mutation would stop
    // testing the thing it names.
    mutate: (s) => {
      const at = s.indexOf('let (ok, output) = match id {');
      if (at === -1) throw new Error('dispatch marker moved');
      const open = s.indexOf('{', at);
      let depth = 0;
      let end = -1;
      for (let i = open; i < s.length; i++) {
        if (s[i] === '{') depth++;
        else if (s[i] === '}') {
          depth--;
          if (depth === 0) { end = i; break; }
        }
      }
      if (end === -1) throw new Error('dispatch block is unbalanced');
      const block = s.slice(open, end);
      // `Self::` is what `clippy::use_self` produces. Both spellings are
      // the same arm to the compiler, so both must be the same arm here.
      const rewritten = block.replace(
        /CommandId::([A-Za-z0-9]+)(\s*)=>/g, 'Self::$1$2=>');
      if (rewritten === block) throw new Error('no arm patterns were rewritten');
      return s.slice(0, open) + rewritten + s.slice(end);
    },
  },
  {
    name: 'reindenting the whole dispatch changes nothing it should care about',
    stillPass: [
      'ipc:no-slash-arm-derives-its-chat-from-focus',
      'ipc:no-slash-arm-derives-its-chat-from-focus-or',
      'ipc:workspace-bound-arms-bind-the-invoking-chat',
      'shell:dispatch-covers-every-command',
    ],
    file: 'shell',
    // What this case does and does not prove
    // ---------------------------------------
    // It pins a real property: none of these four checks may depend on how
    // the match happens to be indented. Reindenting is something a
    // formatter does without anyone deciding to, and a check that breaks
    // under reflow is a check people learn to run with `|| true`.
    //
    // It does NOT prove the previous `indexOf('\n        };')` was broken.
    // It was not — by luck. That search finds SOME later eight-space `};`
    // and truncates there, so the window it produces happens to still
    // contain every arm. There are fourteen `current_chat_id` references
    // further down the file, so had that stray `};` not existed, the
    // search would have returned `stop === -1`, taken the entire rest of
    // main.rs as "the dispatch", and reported a cross-project regression
    // that is not in the code. The old code survived on a coincidence
    // about this file's current shape; the new code does not depend on it.
    //
    // Verified rather than assumed: I re-applied the old search and this
    // case still passed. That is why the comment above does not claim a
    // fixed bug.
    mutate: (s) => {
      const at = s.indexOf('let (ok, output) = match id {');
      if (at === -1) throw new Error('dispatch marker moved');
      const open = s.indexOf('{', at);
      let depth = 0;
      let end = -1;
      for (let i = open; i < s.length; i++) {
        if (s[i] === '{') depth++;
        else if (s[i] === '}') {
          depth--;
          if (depth === 0) { end = i + 1; break; }
        }
      }
      if (end === -1) throw new Error('dispatch block is unbalanced');
      const block = s.slice(open, end);
      const shifted = block
        .split('\n')
        .map((l, i) => (i === 0 || l.trim() === '' ? l : '    ' + l))
        .join('\n');
      if (shifted === block) throw new Error('the block did not reindent');
      return s.slice(0, open) + shifted + s.slice(end);
    },
  },
  {
    name: 'an unbound arm is compensated by a stray binding elsewhere',
    expect: 'ipc:workspace-bound-arms-bind-the-invoking-chat',
    file: 'shell',
    // The case the count-based check could not see.
    //
    // Unbind one workspace arm, then put the same string back somewhere
    // harmless so `bound >= 15` still holds. The old check passed: the
    // number was right and the isolation was broken. That is the whole
    // difference between a threshold and an implication — a threshold is
    // good at proving something was not deleted, and useless at proving it
    // ended up in the right place.
    mutate: (s) => {
      const at = s.indexOf('let (ok, output) = match id {');
      if (at === -1) throw new Error('dispatch marker moved');
      const open = s.indexOf('{', at);
      let depth = 0;
      let end = -1;
      for (let i = open; i < s.length; i++) {
        if (s[i] === '{') depth++;
        else if (s[i] === '}') { depth--; if (depth === 0) { end = i; break; } }
      }
      if (end === -1) throw new Error('dispatch block is unbalanced');
      const block = s.slice(open, end);
      const first = block.indexOf('let chat_id = Some(args.chat_id);');
      if (first === -1) throw new Error('no bound arm to unbind');
      const BIND = 'let chat_id = Some(args.chat_id);';
      const unbound = block.slice(0, first)
        + 'let chat_id = state.session.lock().await.as_ref()'
        + '.and_then(|s| s.current_chat_id);'
        + block.slice(first + BIND.length);
      // Put the count back so the old threshold is satisfied again.
      const comp = unbound.replace(
        /(CommandId::Help =>)/,
        '$1\n                let _stray = Some(args.chat_id);',
      );
      if (comp === unbound) throw new Error('no decoy site');
      return s.slice(0, open) + comp + s.slice(end);
    },
  },
  {
    name: '/status, which has no match chat_id, still has to bind its own',
    expect: 'ipc:every-workspace-reading-arm-binds-its-own-chat',
    file: 'shell',
    // The arm the phrasing-based check does not see.
    //
    // `/status` reaches its absent-chat case with `if let Some(cid)` rather
    // than `match chat_id`, so a gate keyed on that marker counts seventeen
    // workspace arms as sixteen and never looks at this one. Rewrite it to
    // ask the session which tab is in front — the exact defect this work
    // package closed — and only the behaviour-based check notices.
    mutate: (s) => {
      const at = s.indexOf('CommandId::Status =>');
      const next = s.indexOf('CommandId::', at + 1);
      if (at === -1 || next === -1) throw new Error('Status arm not located');
      const arm = s.slice(at, next);
      if (!arm.includes('workspace_for(')) {
        throw new Error('fixture moved: Status no longer reads the workspace');
      }
      const BIND = 'Some(args.chat_id)';
      if (!arm.includes(BIND)) throw new Error('Status no longer binds a chat');
      const rewritten = arm.replace(
        BIND,
        'state.session.lock().await.as_ref().and_then(|s| s.current_chat_id)',
      );
      return s.slice(0, at) + rewritten + s.slice(next);
    },
  },
  {
    name: 'a source-scanning test stops stripping comments',
    expect: 'ipc:source-scanning-tests-see-code-not-prose',
    file: 'shell',
    // The regression that cost four red tests.
    //
    // `include_str!("main.rs")` hands back the comments along with the
    // code, so `!dispatch.contains("current_chat_id")` fails on the very
    // sentence that explains why the symbol is gone. The natural response
    // is to delete the explanation, which is exactly backwards.
    mutate: (s) => {
      if (!s.includes('&code_only(&src[at..end])')) {
        throw new Error('fixture moved: the dispatch scan is not wrapped');
      }
      return s.replace('&code_only(&src[at..end])', '&src[at..end]');
    },
  },
  {
    name: 'a nested match with its own wildcard is not a wildcard arm',
    stillPass: ['shell:dispatch-covers-every-command'],
    file: 'shell',
    // The arm splitter scans a `match` body for arm patterns, and a `match`
    // INSIDE an arm has its own. Its `_ =>` belongs to some unrelated
    // decision — which payload to show, which error to pick — and counting
    // it reports the typed dispatch as having a catch-all, which is exactly
    // the property the exhaustive `CommandId` exists to guarantee.
    //
    // This was a live false positive, not a hypothetical: an event
    // formatter inside an arm matched, and the gate went red on correct
    // code. It survived only because that arm happened to still be there —
    // a `stillPass` case plants its own copy so the protection does not
    // depend on someone else's formatting choices.
    mutate: (s) => {
      // Insert INTO an existing block-bodied arm. An earlier version opened
      // a brace and never closed it, which unbalances the whole dispatch —
      // and then every arm after the damage is unreadable, so the case
      // "passed" for a reason that had nothing to do with wildcards.
      const open = /(CommandId::[A-Za-z0-9]+[ \t]*=>[ \t]*\{)/.exec(s);
      if (!open) throw new Error('no block-bodied arm to plant into');
      return s.replace(open[1], open[1] + '\n'
        + '                let __nested_probe = match 1 {\n'
        + '                    1 => 2,\n'
        + '                    _ => 0,\n'
        + '                };\n'
        + '                let _ = __nested_probe;');
    },
  },
];

function selfTest() {
  const baseline = evaluate(ROOT).filter((r) => !r.ok);
  if (baseline.length) {
    console.error('baseline is not green; a self-test result would mean nothing:');
    for (const b of baseline) console.error('  ' + JSON.stringify(b));
    process.exit(1);
  }

  const tmp = fs.mkdtempSync(path.join(os.tmpdir(), 'milo-registry-selftest-'));
  let failures = 0;
  try {
    for (const c of CASES) {
      const src = fs.readFileSync(path.join(ROOT, PATHS[c.file]), 'utf8');
      const mutated = c.mutate(src);
      if (mutated === src) {
        console.error('SELFTEST BUG — mutation was a no-op: ' + c.name);
        failures++;
        continue;
      }
      const tree = fs.mkdtempSync(path.join(tmp, 't-'));
      const files = {};
      for (const key of Object.keys(PATHS)) {
        files[key] = fs.readFileSync(path.join(ROOT, PATHS[key]), 'utf8');
      }
      files[c.file] = mutated;
      for (const key of Object.keys(PATHS)) {
        const dst = path.join(tree, PATHS[key]);
        fs.mkdirSync(path.dirname(dst), { recursive: true });
        fs.writeFileSync(dst, files[key]);
      }
      const results = evaluate(tree);
      if (c.stillPass) {
        // The other direction, and the one that was missing entirely.
        //
        // Every existing case proves the gate can FAIL. None of them prove
        // it can stay quiet, so a check that reported false violations on
        // perfectly good code looked exactly like a check that was working.
        // That is not hypothetical: this gate once demanded that `(false,`
        // and `refusal(` sit on one line, so the day rustfmt wrapped the
        // stub arms it reported fifteen correct arms as violations — and
        // every mutation case still passed, because they were all about
        // catching things.
        //
        // `stillPass` takes a legal variant of the source and asserts the
        // named checks are still green. Rust does not care how you break a
        // match arm across lines, or whether you write `CommandId::X` or
        // `Self::X`, so neither may the gate.
        const brokenBy = c.stillPass
          .filter((id) => results.some((r) => r.check === id && !r.ok));
        if (brokenBy.length) failures++;
        console.log(JSON.stringify({
          selftest: c.name,
          mustStillPass: c.stillPass,
          ok: brokenBy.length === 0,
          falsePositives: brokenBy,
        }));
      } else {
        const hit = results.find((r) => r.check === c.expect && !r.ok);
        if (!hit) failures++;
        console.log(JSON.stringify({
          selftest: c.name,
          expectedCheck: c.expect,
          caught: !!hit,
          failingChecks: results.filter((r) => !r.ok).length,
        }));
      }
    }
  } finally {
    fs.rmSync(tmp, { recursive: true, force: true });
  }
  console.log(JSON.stringify({ selftestSummary: true, cases: CASES.length, failures }));
  process.exit(failures === 0 ? 0 : 1);
}

if (require.main === module) {
  if (process.argv.includes('--self-test')) selfTest();
  else main();
}

module.exports = {
  runChecks, parseRegistry, matchArms, balancedBlock, stripComments, bodyAfter,
};