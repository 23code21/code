// Post-edit self-audit: every symbol this pass removed or changed, checked
// for dangling references.
//
// No compiler may be run, so `cargo check` cannot answer "did I leave a
// reference behind". This answers the mechanical part of that question
// and nothing more.
//
// The first version of this script reported EIGHT problems and all eight
// were its own bugs. Three causes, all of them mistakes made repeatedly
// elsewhere in this pass, which is why they are written down here:
//
//   1. SCOPE. It asked "does this name still appear anywhere in the
//      workspace?" for symbols removed from ONE file. But `temp_path`,
//      `fsync_dir` and `RESERVED_WINDOWS_NAMES` legitimately exist in
//      other modules - those are separate helpers, not dangling
//      references. The question has to be file-scoped.
//   2. COMMENTS. Three checks matched the prose that explains the removal
//      ("the old code used `with_extension(\"milo.tools.tmp\")`") and
//      called the removal incomplete. Comments must be stripped first.
//   3. A STALE NAME. The forwarder check looked for `checkpoint::` where
//      the code says `plan::`.
//
// A checker that reports its own author's prose as a defect will be
// switched off, and then it reports nothing.
//
// Run: node docs/verification/edit-audit.js

const fs = require('fs');
const path = require('path');

const ROOT = process.env.MILO_REPO_ROOT
  ? path.resolve(process.env.MILO_REPO_ROOT)
  : path.join(__dirname, '..', '..');

function rustFiles(dir, out = []) {
  for (const e of fs.readdirSync(dir, { withFileTypes: true })) {
    const p = path.join(dir, e.name);
    if (e.isDirectory()) rustFiles(p, out);
    else if (e.name.endsWith('.rs')) out.push(p);
  }
  return out;
}

const files = rustFiles(path.join(ROOT, 'crates'))
  .concat(rustFiles(path.join(ROOT, 'apps', 'desktop', 'src-tauri', 'src')));

// Full text INCLUDING tests: `cargo clippy --all-targets` sees test code,
// so a symbol used only by a test is not dead.
const raw = new Map();
for (const f of files) raw.set(f, fs.readFileSync(f, 'utf8'));

// Code with comments removed, so explanatory prose is never a hit.
function code(file) {
  return raw.get(file).replace(/\/\*[\s\S]*?\*\//g, ' ').replace(/\/\/[^\n]*/g, ' ');
}
const codeCache = new Map();
function codeOf(rel) {
  if (!codeCache.has(rel)) codeCache.set(rel, code(path.join(ROOT, rel)));
  return codeCache.get(rel);
}

let problems = 0;
function report(ok, what, note) {
  if (!ok) problems++;
  console.log(`  ${ok ? 'ok  ' : 'FAIL'}  ${what}${note ? '  — ' + note : ''}`);
}

// ---- 1. symbols deleted from one file must be gone FROM THAT FILE ------
console.log('deleted symbols — gone from the file they were deleted from:');
const DELETED = [
  { file: 'crates/core/src/capability.rs', sym: 'RESERVED_WINDOWS_NAMES', note: 'replaced by a pub use of the canonical list' },
  { file: 'crates/core/src/invariants.rs', sym: 'RESERVED_WINDOWS_NAMES', note: 'removed with the validate_rel_path copy' },
  { file: 'crates/core/src/invariants.rs', sym: 'fn temp_path', note: 'removed with the write_atomic delegation' },
  { file: 'crates/core/src/invariants.rs', sym: 'fn fsync_dir', note: 'removed with the write_atomic delegation' },
  { file: 'crates/core/src/invariants.rs', sym: 'fn temp_path_is_randomized', note: 'property still pinned by checkpoint::temp_path_is_randomized' },
  { file: 'crates/core/src/tools.rs', sym: 'milo.tools.tmp', note: 'temp-name collision removed' },
  { file: 'crates/core/src/edit.rs', sym: 'milo.edit.tmp', note: 'temp naming delegated' },
];
for (const d of DELETED) {
  const c = codeOf(d.file);
  const re = new RegExp('\\b' + d.sym.replace(/[.*+?^${}()|[\]\\]/g, '\\$&') + '\\b');
  report(!re.test(c), `${d.file} :: ${d.sym}`, d.note);
}

// ---- 2. a forwarder keeps its name and gains a call to the canonical ----
console.log('\nforwarders — name kept, body delegates:');
const FORWARDERS = [
  { file: 'crates/core/src/invariants.rs', fn: 'validate_rel_path', to: 'plan::validate_rel_path' },
  { file: 'crates/core/src/invariants.rs', fn: 'safe_join', to: 'tools::safe_join' },
  { file: 'crates/core/src/task_graph.rs', fn: 'validate_rel_path', to: 'plan::validate_rel_path' },
  { file: 'crates/core/src/tools.rs', fn: 'write_atomic', to: 'checkpoint::write_atomic' },
  { file: 'crates/core/src/invariants.rs', fn: 'write_atomic', to: 'checkpoint::write_atomic' },
  { file: 'crates/core/src/worktree.rs', fn: 'write_atomic', to: 'checkpoint::write_atomic' },
];
for (const f of FORWARDERS) {
  const c = codeOf(f.file);
  const hasName = new RegExp('fn ' + f.fn + '\\s*\\(').test(c);
  const hasCall = c.includes(f.to + '(');
  const tiny = (() => {
    const { fnBody } = require('./lib/rustsrc.js');
    const b = fnBody(c, f.fn);
    return b !== null && b.length < 200;
  })();
  report(hasName && hasCall && tiny, `${f.file} :: ${f.fn} -> ${f.to}`,
    hasName && hasCall && tiny ? '' : `name=${hasName} call=${hasCall} small=${tiny}`);
}

// ---- 3. the added predicate exists and is fail-closed ------------------
console.log('\nadded symbols:');
{
  const c = codeOf('crates/core/src/agent.rs');
  report(/fn\s+touches_workspace\s*\([^)]*\)\s*->\s*bool\s*\{\s*!matches!\s*\(/.test(c),
    'agent.rs :: touches_workspace is `!matches!(read-only allowlist)`');
  report(!/t_file\s*=\s*call_file_path\s*\([^)]*\)\s*\.is_once?\s*\(\s*\)/.test(c),
    'agent.rs :: t_file no longer derived from a path field');
}
{
  const c = codeOf('crates/core/src/checkpoint.rs');
  report(/pub\(crate\)\s+async\s+fn\s+write_atomic/.test(c),
    'checkpoint.rs :: write_atomic is pub(crate)');
}

// ---- 4. call_file_path must still be used (it drives undo + before_hash) --
console.log('\nretained helpers still used:');
{
  const c = codeOf('crates/core/src/agent.rs');
  const uses = (c.match(/call_file_path\s*\(/g) || []).length;
  report(uses >= 2, `agent.rs :: call_file_path has ${uses} uses`, 'def + at least one caller');
}

// ---- 5. exactly one substantial write_atomic remains --------------------
console.log('\natomic write:');
{
  const { fnBody, productionSection } = require('./lib/rustsrc.js');
  const substantial = [];
  const forwarders = [];
  for (const f of files) {
    const body = fnBody(productionSection(raw.get(f)), 'write_atomic');
    if (!body) continue;
    const rel = path.relative(ROOT, f).replace(/\\/g, '/');
    if (/\b\w+::write_atomic\s*\(/.test(body)) forwarders.push(rel);
    else substantial.push(`${rel} (${body.length} B)`);
  }
  report(substantial.length === 1 && substantial[0].startsWith('crates/core/src/checkpoint.rs'),
    `exactly one implementation: ${substantial.join(', ')}`);
  // Was `forwarders.length === 4`. That number encoded a state that no
  // longer exists: `edit.rs` gave up its write helper on purpose, so
  // there are three forwarders, not four. A bare count is the wrong
  // assertion either way - it cannot tell a DELEGATE from a new
  // IMPLEMENTATION, which is the distinction this gate exists for.
  // So the set is named instead: a fourth forwarder means some module
  // re-acquired a write path, and the diff says which one.
  const EXPECTED_FORWARDERS = [
    'crates/core/src/invariants.rs',
    'crates/core/src/tools.rs',
    'crates/core/src/worktree.rs',
  ];
  const got = forwarders.slice().sort();
  report(got.length === EXPECTED_FORWARDERS.length &&
         got.every((f, i) => f === EXPECTED_FORWARDERS[i]),
    `three modules forward, none implements: ${got.join(', ')}`,
    'a fourth forwarder means a module re-acquired a write path; update this list');
  // And the counterpart. `edit.rs` must NOT grow a write helper back.
  // Its writes are journalled, leased and hash-guarded by
  // `edit_transaction`; a private helper here would be a second write
  // path in the one module whose entire argument is that it has none.
  // `raw` is keyed by ABSOLUTE path (see the loop above), so this lookup
  // has to resolve the same way - a relative key silently yields
  // undefined and the failure surfaces three frames away as a TypeError.
  const editSrc = raw.get(path.join(ROOT, 'crates/core/src/edit.rs'));
  report(!/async fn write_atomic\s*\(/.test(productionSection(editSrc)),
    'edit.rs owns no write_atomic of its own',
    'its writes commit through edit_transaction; a local helper would be a second write path');
  report(/write_atomic_removed/.test(editSrc) && /ATOMICITY - WHERE IT NOW LIVES/.test(editSrc),
    'and the tombstone says why',
    'the removal must stay documented, not silent');
}

// ---- 6. the attestation before/after pair must be two measurements -----
console.log('\nattestation evidence:');
{
  const c = codeOf('crates/core/src/agent_wiring_v2.rs');
  // Captured before the run, passed in, and the after-value computed fresh.
  report(/let\s+ws_before_preflight\s*=/.test(c),
    'agent_wiring_v2.rs :: ws_before_preflight captured in run()');
  report(/spawn_blocking\(move\s*\|\|\s*workspace_fingerprint\(&root\)\)/.test(c),
    'agent_wiring_v2.rs :: pre-flight capture does not block the executor');
  report(/build_attestation\(\s*&ws_before_preflight\s*,/.test(c),
    'agent_wiring_v2.rs :: pre-flight value is passed to build_attestation');
  report(!/let\s+ws_after\s*=\s*ws_before/.test(c),
    'agent_wiring_v2.rs :: ws_after is not a copy of ws_before');
  report(/let\s+ws_after\s*=\s*if\s+self\.agent\.tools\.enabled\s*\{/.test(c),
    'agent_wiring_v2.rs :: ws_after is measured after the run');
}

// ---- 7. known capability ceiling, recorded so it cannot drift silently ---
console.log('\nknown ceiling (not a defect, must stay honest):');
{
  const prod = codeOf('apps/desktop/src-tauri/src/main.rs');
  const wired = codeOf('crates/core/src/agent_wiring_v2.rs');
  const emptyInvariants = /\.with_invariants_hash\(String::new\(\)\)/.test(prod)
    && /let\s+invariants_hash\s*=\s*String::new\(\)/.test(wired);
  const levelGate = /!att\.invariants_hash\.is_empty\(\)/.test(codeOf('crates/core/src/reproducibility_v2.rs'));
  report(levelGate, 'reproducibility_v2.rs :: empty invariants_hash caps the SLSA level (fail-closed)');
  console.log(`        note: both producers pass an empty invariants_hash (${emptyInvariants}),`);
  console.log('        so a production run reaches at most SLSA-2. L3/L4 are unreachable.');
  console.log('        This is honest degradation, not a bug — wiring it is a design decision.');
}

// ---- 8. REACHABILITY: a change to a dead path changes nothing ---------
//
// This section exists because of MIN-36. The `ResultCache` was audited
// for its invalidation rule, the rule was described as a live
// stale-read hazard — and the cache turned out to have no production
// caller at all. The diagnosis of the RULE was right; the claim about
// its IMPACT was wrong, because nobody had checked whether the code ran.
//
// So: every function this pass changed must have at least one call site
// in production code. If one of these ever drops to zero, the change to
// it is inert and must not be described as a behaviour change.
console.log('\nreachability of the changed paths:');
{
  const { productionSection } = require('./lib/rustsrc.js');
  const CHANGED = [
    { fn: 'write_atomic', note: 'symlink/create_new/fsync_dir now centralised' },
    { fn: 'validate_rel_path', note: 'now forwards to plan::' },
    { fn: 'safe_join', note: 'now forwards to tools::' },
    { fn: 'build_attestation', note: 'before/after are now two measurements' },
    { fn: 'touches_workspace', note: 'fail-closed cache invalidation' },
  ];
  // Per file: how many production call sites each name has.
  const prodCallSites = new Map();
  for (const f of files) {
    const code = productionSection(raw.get(f)).replace(/\/\/[^\n]*/g, '');
    for (const c of CHANGED) {
      const re = new RegExp('(?<![\\w:])' + c.fn + '\\s*\\(', 'g');
      const n = (code.match(re) || []).length;
      if (n === 0) continue;
      // One of those is the definition itself; a definition is not a caller.
      const rel = path.relative(ROOT, f).replace(/\\/g, '/');
      prodCallSites.set(c.fn, (prodCallSites.get(c.fn) || 0) + Math.max(0, n - 1));
    }
  }
  for (const c of CHANGED) {
    const n = prodCallSites.get(c.fn) || 0;
    report(n > 0, `${c.fn}: ${n} production call site(s)`, c.note);
  }
}

console.log(`\n${problems === 0 ? 'no problems' : problems + ' problem(s)'}`);
process.exit(problems === 0 ? 0 : 1);