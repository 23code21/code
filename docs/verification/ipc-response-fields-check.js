// Cross-boundary field check: what the UI reads off an IPC result versus
// what the Rust side can actually put there.
//
// WHY THIS EXISTS. `command_registry::CommandEntry` was reshaped from a
// string table into a typed one and gained
// `#[serde(rename_all = "camelCase")]`. The UI still read `c.group`. The
// result was silent and total: every command bar rendered empty, and
// sixteen unavailable commands would have appeared in Ctrl+K as ordinary
// enabled entries that answer `ok = false`.
//
// Twenty-two gates passed throughout, because they check invoke *targets*,
// argument casing and event payload shapes. None looks at a response's
// field names. That was verified rather than assumed: injecting a read of
// a field no backend sends into ide-engineering.js left every gate green.
//
// WHAT IT COVERS. Every `#[tauri::command]` returning `Result<T, String>`
// whose `T` resolves to a struct. `serde_json::Value` returns are NOT
// covered - the payload is assembled inline with `json!({...})` and is not
// statically enumerable - and neither are types imported from elsewhere in
// the crate that this does not resolve. Both are counted and named, so a
// reader can tell the difference between "checked and clean" and "not
// checked", which is the difference that matters in a harness.
//
// The `serde_json::Value` gap is the interesting one: it is exactly where
// the registry bug lived before the type was introduced. A follow-up
// should read `json!({...})` literals from the command bodies.
//
// Run from anywhere:
//   node docs/verification/ipc-response-fields-check.js

const fs = require('fs');
const path = require('path');

// `MILO_ROOT` points the whole checker at a fixture tree.
//
// This exists so `ipc-response-fields-selftest.js` can run the real checker
// end to end against synthetic sources, instead of testing a copy of its
// logic. A copy drifts, and this file's history is four bugs that a drifted
// copy would have hidden. Unset, the paths are the repository - which is the
// only tree this is ever meant to draw conclusions from.
const ROOT = process.env.MILO_ROOT
  ? path.resolve(process.env.MILO_ROOT)
  : path.join(__dirname, '..', '..');
const MAIN = path.join(ROOT, 'apps/desktop/src-tauri/src/main.rs');
const CORE = path.join(ROOT, 'crates/core/src');
const UI = path.join(ROOT, 'apps/desktop/ui');

const BS = String.fromCharCode(92); // built explicitly; see the note at readsOf

/**
 * Blanks Rust comments, preserving length and string literals.
 *
 * Every structural scan below runs on this mask rather than on the source.
 * The reason is one specific comment in this workspace:
 *
 *     // "60 of 200 tools" reads as a claim that 200 is the total
 *
 * A scanner that skips string literals but not comments treats that opening
 * quote as code, skips to the next quote somewhere further down, and
 * swallows real braces on the way. The result is a body that ends early and
 * a payload that reads as "not statically complete".
 *
 * This is the fourth time in this pass that prose inside code has broken a
 * parser, after a `#[tauri::command]` in a comment, a `KNOWN_SECTION_ORDER`
 * in an explanatory comment, and a doc comment preceding a struct field.
 * Blanking comments once, up front, is cheaper than remembering it at each
 * call site - and it removes the whole class rather than this instance.
 */
function maskRustComments(src) {
  const out = src.split('');
  let i = 0;
  const n = src.length;
  while (i < n) {
    const c = src[i];
    if (c === '"') {                       // string literal: skip verbatim
      i++;
      while (i < n && src[i] !== '"') { if (src[i] === '\\') i++; i++; }
      i++;
      continue;
    }
    if (c === '/' && src[i + 1] === '/') {
      while (i < n && src[i] !== '\n') { out[i] = ' '; i++; }
      continue;
    }
    if (c === '/' && src[i + 1] === '*') {
      while (i < n && !(src[i] === '*' && src[i + 1] === '/')) {
        if (src[i] !== '\n') out[i] = ' ';
        i++;
      }
      if (i < n) { out[i] = ' '; out[i + 1] = ' '; i += 2; }
      continue;
    }
    i++;
  }
  return out.join('');
}


let pass = 0;
let fail = 0;
let warn = 0;

function t(name, cond, detail) {
  if (cond) { pass++; console.log('  ok   ' + name); }
  else { fail++; console.log('  FAIL ' + name + (detail ? '  <- ' + detail : '')); }
}

const read = (p) => fs.readFileSync(p, 'utf8');

function rustFiles(dir, out = []) {
  for (const e of fs.readdirSync(dir, { withFileTypes: true })) {
    const p = path.join(dir, e.name);
    if (e.isDirectory()) rustFiles(p, out);
    else if (e.name.endsWith('.rs')) out.push(p);
  }
  return out;
}

// --- brace matching --------------------------------------------------------
// Every structural scan below uses this rather than a non-greedy regex.
// `struct X { ... \n}` stops at the first column-zero `}` or the first
// indented one, whichever comes first, so a nested block truncates the
// type and a truncated type is indistinguishable from a missing one -
// which is how fifty-three collected structs all reported as "unresolved".

function matchBrace(src, open) {
  let depth = 0;
  for (let i = open; i < src.length; i++) {
    const c = src[i];
    if (c === '{') depth++;
    else if (c === '}') { depth--; if (depth === 0) return i; }
  }
  return -1;
}

/** Split a struct body on commas at depth 0. */
/**
 * Splits a comma-separated Rust item list at the commas that separate items.
 *
 * Comment- and string-aware, which took two bugs to learn.
 *
 * `/// Argument template, `""` when none.` is one comment, and splitting on
 * its comma cut the item in half - the half carrying `pub args` arrived
 * starting with the tail of the prose, the field regex is anchored, and
 * `args` was dropped. The struct then claimed to send three fields instead
 * of eight, and the UI's `c.args`, `c.name` and `c.label` were reported as
 * fields that cannot exist: the checker manufacturing the exact finding it
 * exists to detect, because it could not read a comment.
 */
function splitTopLevel(body) {
  const items = [];
  let depth = 0, cur = '';
  for (let i = 0; i < body.length; i++) {
    const c = body[i];
    if (c === '"') {                       // string or char literal: verbatim
      cur += c;
      i++;
      while (i < body.length && body[i] !== '"') { if (body[i] === '\\') cur += body[i++]; cur += body[i]; i++; }
      cur += body[i] === undefined ? '' : body[i];
      continue;
    }
    if (c === '/' && body[i + 1] === '/') {  // line comment: keep, do not split
      while (i < body.length && body[i] !== '\n') cur += body[i++];
      // The newline has to be carried over. Leaving it out joined the
      // comment and the field it documents onto one line, and the strip in
      // `structFields` - which removes whole lines - then removed the field
      // along with the comment. Eight of nine fields vanished and the
      // struct claimed to send one.
      if (i < body.length) cur += body[i++];
      continue;
    }
    if (c === '/' && body[i + 1] === '*') {
      while (i < body.length && !(body[i] === '*' && body[i + 1] === '/')) cur += body[i++];
      cur += '*/';
      i++;
      continue;
    }
    if (c === '(' || c === '{' || c === '[' || c === '<') depth++;
    else if (c === ')' || c === '}' || c === ']' || c === '>') { if (depth > 0) depth--; }
    if (c === ',' && depth === 0) { items.push(cur); cur = ''; }
    else cur += c;
  }
  if (cur.trim()) items.push(cur);
  return items;
}

// --- Rust: commands, their return types, the fields those serialize to ------

const mainSrc = read(MAIN);
// Every `.rs` in the Tauri src tree, `main.rs` first.
//
// Commands are not all declared in `main.rs`. `studio.rs` defines
// `milo_studio_overview` and eight siblings, and `main.rs` registers them as
// `studio::milo_studio_overview` inside `generate_handler!`. Scanning
// `main.rs` alone made the UI's nine `invoke` calls into those invisible to
// this checker - no verdict, no limit, nothing. It only surfaced because a
// new assertion counts the buckets: 38 checked + 40 listed + 1 hole against
// 87 invoked, with eight unaccounted.
const tauriSources = new Map([[MAIN, mainSrc]]);
for (const f of rustFiles(path.dirname(MAIN))) tauriSources.set(f, read(f));
const mainMasked = maskRustComments(mainSrc);
const rustSources = new Map([[MAIN, mainSrc]]);
for (const f of rustFiles(CORE)) rustSources.set(f, read(f));

// `use milo_core::command_registry::CommandEntry as CommandSpecOut;`
// Without alias resolution the one command whose reshape broke the UI
// reports as an unknown type.
const aliases = new Map();
for (const m of mainSrc.matchAll(
  new RegExp('use\\s+[a-z_][a-z0-9_]*::[a-z_][a-z0-9_]*::([A-Za-z_][A-Za-z0-9_]*)\\s+as\\s+([A-Za-z_][A-Za-z0-9_]*)', 'g')
)) {
  aliases.set(m[2], m[1]);
}

// Which module a bare name was imported FROM.
//
//     use milo_core::video_studio::{
//         capabilities::GenerationRequest, chat, jobs, media, store,
//         AssetKind, AssetRecord, JobRecord, StudioOverview, ...
//     };
//
// says `JobRecord` is `video_studio`'s, which is exactly the information
// needed to choose between two structs of that name in the crate. Without it
// the choice is "whichever the file walk reached last", which is a coin toss
// on a directory listing.
const imports = new Map();
for (const m of mainSrc.matchAll(
  new RegExp('use\\s+milo_core::([a-z_][a-z0-9_]*(?:::[a-z_][a-z0-9_]*)*)\\s*::\\s*\\{([^}]*)\\}', 'g')
)) {
  for (const raw of m[2].split(',')) {
    const item = raw.trim();
    if (!/^[A-Z][A-Za-z0-9_]*$/.test(item)) continue;   // a module, or a nested path
    if (!imports.has(item)) imports.set(item, m[1]);
  }
}
for (const m of mainSrc.matchAll(
  new RegExp('use\\s+milo_core::([a-z_][a-z0-9_]*(?:::[a-z_][a-z0-9_]*)*)::([A-Z][A-Za-z0-9_]*)\\s*;', 'g')
)) {
  if (!imports.has(m[2])) imports.set(m[2], m[1]);
}

// `pub type ChatId = i64;` - a Rust type alias, which is not a struct and
// so was reported as "no type named ChatId". `create_chat` returns one, the
// UI receives a JSON number, and there is nothing to read off it - which is
// only knowable by following the alias.
//
// Aliases are followed to a fixed depth rather than to a fixpoint: a cycle
// (`type A = B; type B = A;`) is legal Rust and would otherwise loop.
const typeAlias = new Map();
for (const [file, src] of rustSources) {
  // `m` is a TRAILING flag in JavaScript. `(?m)` is a PCRE inline flag and
  // is a syntax error here - which `node --check` caught before the
  // checker was ever run, which is the whole point of running it.
  for (const m of src.matchAll(
    /^\s*(?:pub(?:\([^)]*\))?\s+)?type\s+([A-Z][A-Za-z0-9_]*)\s*=\s*([^;]+);/gm)) {
    if (!typeAlias.has(m[1])) typeAlias.set(m[1], m[2].trim());
  }
}

const structs = new Map();
const structDecls = new Map();   // name -> every declaration, in walk order
// Names declared more than once. `struct EvidenceSnapshot` exists in both
// `evidence.rs` and `ide_bridge.rs`; `struct Quote` in both `metering.rs` and
// `video_studio/pricing.rs`. There are 81 such names in this crate.
//
// A `Map` keyed by the bare name keeps whichever was parsed LAST and drops
// the other without a word, so a command whose payload is a duplicated name
// is compared against a struct from a different module - the exact failure
// this checker exists to catch, manufactured by the checker. The first
// declaration is kept so the shape is still inspectable, and the name is
// marked ambiguous so `resolveType` refuses it instead of guessing.
// Every `.rs` this checker may have to read a struct out of: the Tauri src
// tree first, then the core crate. `studio.rs` declares `OverviewWire`,
// `ProjectWire`, `PlanResultWire` and the rest - nine commands' payloads that
// were "no type named" until the table knew where to look.
const allRustSources = new Map(tauriSources);
for (const [f, s] of rustSources) if (!allRustSources.has(f)) allRustSources.set(f, s);

const ambiguousStruct = new Set();
for (const [file, src] of allRustSources) {
  const masked = maskRustComments(src);
  for (const m of masked.matchAll(new RegExp('\\bstruct\\s+([A-Z][A-Za-z0-9_]*)\\s*\\{', 'g'))) {
    if (structs.has(m[1])) { ambiguousStruct.add(m[1]); }
    const open = src.indexOf('{', m.index);
    const end = matchBrace(masked, open);
    if (end < 0) continue;
    const entry = { name: m[1], body: src.slice(open + 1, end), file, src, decl: m.index };
    if (!structDecls.has(m[1])) structDecls.set(m[1], []);
    structDecls.get(m[1]).push(entry);
    if (!structs.has(m[1])) structs.set(m[1], entry);
  }
}

/**
 * The one declaration of `name` that the import statement points at.
 *
 * `use milo_core::video_studio::{... JobRecord ...}` says `JobRecord` is
 * `video_studio`'s. The candidates are every file under that module
 * directory; exactly one of them declares the struct, and that is the
 * answer. Two candidates, or none, means the import did not settle it and
 * the name stays ambiguous - guessing is what produced the original bug.
 */
function pickByModule(name) {
  const mod = imports.get(name);
  if (!mod) return null;
  const decls = structDecls.get(name) || [];
  const rel = mod.split('::').join(path.sep);
  const inside = decls.filter((d) => {
    const f = path.relative(CORE, d.file);
    return f === rel || f.startsWith(rel + path.sep);
  });
  return inside.length === 1 ? inside[0] : null;
}

// A scalar or unit carries no fields; a read off one is a type error the
// compiler already catches. Only structs matter here.
const SCALARS = new Set(['()', 'bool', 'String', 'str', 'usize', 'u64', 'u32', 'i64', 'i32', 'f64', 'f32', 'u8']);

function camel(s) {
  return s.replace(/_([a-z0-9])/g, (_, c) => c.toUpperCase());
}

function structFields(name) {
  return fieldsOf(structs.get(name));
}

function fieldsOf(s) {
  if (!s) return null;
  const name = s.name;

  // Attributes belong to the item, so read the span just before `struct`.
  const before = s.src.slice(Math.max(0, s.decl - 300), s.decl);
  const atStart = before.lastIndexOf('#[');
  const attrs = atStart < 0 ? '' : before.slice(atStart);
  // `[A-Za-z_]+`, not `[a-z_]+`. `rename_all = "camelCase"` has a capital
  // C, so the lowercase class stopped at `camel`, failed the closing quote,
  // and the attribute was never found: every `rename_all` struct reported
  // snake_case field names while the wire carries camelCase. A UI read of
  // `c.sectionOrder` would have been reported as a field that cannot exist.
  const ra = new RegExp('\\brename_all\\s*=\\s*"([A-Za-z_]+)"').exec(attrs);

  const fields = [];
  const optional = new Set();
  for (const raw of splitTopLevel(s.body)) {
    // Comments and attributes sit on the same item as the field they
    // belong to, and both hide it from an anchored pattern:
    //
    //   /// The UI runs this canonical command next.
    //   reload: String,
    //
    // arrives starting with `///`, and an attribute on its own line makes
    // the item start with `#[`. `reload` was dropped that way and reported
    // as a field the UI reads but the backend cannot send - which is the
    // exact shape of bug this checker exists to find, manufactured by the
    // checker.
    //
    // So: strip comments, lift the attributes aside, then match the field.
    //
    // The strip is `[^\n]*` and not `.*$`. In a CRLF file the anchored form
    // never matches: `.` does not match `\r` - a line terminator in
    // JavaScript regex - and `$` with the `m` flag anchors before `\n`, not
    // before `\r`. Ninth time in this codebase, and the fourth in this
    // file. It failed silently, which is why it survived three edits.
    let it = raw.replace(/^[ \t]*\/\/[^\n]*/gm, ' ').replace(/\s+/g, ' ').trim();
    if (!it) continue;
    const attrsHere = [];
    it = it.replace(/#\[[^\]]*\]/g, (a) => { attrsHere.push(a); return ' '; }).replace(/\s+/g, ' ').trim();
    if (!it) continue;
    const m = /^(?:pub(?:\([^)]*\))?\s+)?([A-Za-z_][A-Za-z0-9_]*)\s*:/.exec(it);
    if (!m) continue;
    const attrText = attrsHere.join(' ');
    const rn = new RegExp('rename\\s*=\\s*"([^"]+)"').exec(attrText);
    const wire = rn ? rn[1] : (ra && ra[1] === 'camelCase' ? camel(m[1]) : m[1]);
    // `skip_serializing_if` means the field can legitimately be absent, so
    // a read of one is a different finding from a read of a field that can
    // never exist.
    if (/skip_serializing_if/.test(attrText)) optional.add(wire);
    fields.push(wire);
  }
  if (!fields.length) return null;
  return { name, fields, optional, file: s.file };
}

function resolveType(ret) {
  const raw = ret.trim();
  const vec = /^Vec<\s*(.+?)\s*>$/.exec(raw);
  let inner = vec ? vec[1] : raw;

  // Follow a Rust type alias. Bounded, and the bound is the honest answer
  // for a cycle rather than a hang.
  for (let hop = 0; hop < 8; hop++) {
    if (structs.has(inner) || typeAlias.has(inner) === false) break;
    const target = typeAlias.get(inner);
    if (target === undefined) break;
    const v2 = /^Vec<\s*(.+?)\s*>$/.exec(target);
    inner = v2 ? v2[1] : target.replace(/^[A-Za-z_][A-Za-z0-9_]*::/, '');
  }

  // `serde_json::Value` is a PATH, and the check has to happen before the
  // path is stripped: `Value` on its own is not a type this checker knows,
  // and nine commands quietly dropped out of the checked set when the strip
  // ran first.
  if (/serde_json::Value/.test(inner)) return { kind: 'value' };

  // `milo_core::video_studio::QuoteResponse` - a type's name is the last
  // segment of its path. Four of the five unresolved payloads were written
  // this way and no tool should treat that as an unknown type.
  //
  // The last segment is only a NAME, so it is accepted only when exactly one
  // struct in the crate answers to it. There are 81 names declared more than
  // once; taking the last one parsed would compare a video-studio payload
  // against an unrelated struct from another module.
  if (inner.includes('::')) inner = inner.slice(inner.lastIndexOf('::') + 2);

  const via = aliases.get(inner);
  const target = via || inner;
  if (SCALARS.has(inner) || SCALARS.has(target)) return { kind: 'scalar' };
  if (ambiguousStruct.has(target)) {
    // The import statement can still settle it. `video_cancel` returns a
    // bare `JobRecord`; two structs in the crate have that name, and the
    // `use milo_core::video_studio::{...}` above it says which one.
    const picked = pickByModule(target);
    if (picked) {
      const pf = fieldsOf(picked);
      if (pf) return { kind: 'struct', struct: pf, isList: !!vec, scopedBy: imports.get(target) };
    }
    return {
      kind: 'unknown',
      type: inner,
      why: 'name ' + target + ' is declared more than once in the crate'
        + (imports.has(target)
          ? '; even the `use` for it did not settle which'
          : ' and nothing says which module it came from')
        + '; picking one would compare the UI against the wrong struct',
    };
  }
  const f = structFields(target);
  if (!f) {
    // Say which step failed. "Unknown type" alone hides the four
    // distinct causes - no alias, no struct, an ambiguous name, or a struct
    // whose body yielded no fields.
    const why = via
      ? ('alias ' + inner + ' -> ' + via + (structs.has(via) ? ' but its body yielded no fields' : ' not found'))
      : (structs.has(target) ? 'struct ' + target + ' yielded no fields' : 'no type named ' + target);
    return { kind: 'unknown', type: inner, why };
  }
  // `isList` is not decoration. `Result<Vec<ChatRow>, String>` means the
  // bound variable holds an ARRAY, so `state.chats.length` is a read of
  // Array.prototype and `c.id` inside `state.chats.find((c) => c.id)` is the
  // read of a ChatRow. Reading the array variable as if it were the struct
  // produced four findings against a field that cannot exist - the classic
  // false positive, and the reason a harness that cries wolf gets ignored.
  return { kind: 'struct', struct: f, isList: !!vec };
}

// --- JS: which fields the UI reads off each result --------------------------

// `app.js` is the legacy surface: it declares itself not loaded and no
// entry point references it. Including it would read fields nothing uses.
const liveJs = fs.readdirSync(UI)
  .filter((f) => f.endsWith('js'.length ? '.js' : '.js'))
  .filter((f) => f !== 'app.js')
  .map((f) => path.join(UI, f));

const invoked = new Map();   // cmd -> [{ file, line }]
const binds = new Map();     // cmd -> [{ file, local, line }]
const destr = new Map();     // cmd -> [{ file, keys, line }]

// Filled after the per-line pass, which cannot see a `Promise.all`.
const promiseAll = [];

for (const file of liveJs) {
  const rel = path.basename(file);
  const text = read(file);
  promiseAll.push(...promiseAllBinds(text, rel));
  const lines = text.split('\n');
  lines.forEach((line, i) => {
    const inv = new RegExp("invoke\\(\\s*'([a-z_0-9]+)'").exec(line);
    if (!inv) return;
    const cmd = inv[1];
    if (!invoked.has(cmd)) invoked.set(cmd, []);
    invoked.get(cmd).push({ file: rel, line: i + 1 });

    const d = /(?:^|[^.\w$])(?:const|let|var)?\s*\{([^}]*)\}\s*=\s*(?:await\s+)?invoke\(\s*'[a-z_0-9]+'/.exec(line);
    if (d) {
      const keys = d[1].split(',').map((s) => s.split(':')[0].trim())
        .filter((s) => /^[A-Za-z_$][A-Za-z0-9_$]*$/.test(s));
      if (!destr.has(cmd)) destr.set(cmd, []);
      destr.get(cmd).push({ file: rel, keys, line: i + 1 });
      return;
    }

    // Any assignment to a plain identifier or a dotted path, declared on
    // this line or not. The dominant shape here is `let data;` on one line
    // and `data = await invoke(...)` on the next. The dotted form matters
    // too: `state.commands = await invoke('list_commands', ...)` is how a
    // result is handed to a renderer rather than read in place, and the
    // reads of `state.commands.<field>` are still this file's reads.
    // The call may carry a receiver. The mounted engineering module receives
    // `invoke` through its mount context and calls `ctx.invoke(...)`, so
    // requiring a bare `invoke(` skipped exactly the three commands whose
    // results it reads - `ide_snapshot`, `send_message` and `pty_spawn` -
    // and `ide_snapshot` is the most-read payload in the UI.
    const b = /(?:^|[^.\w$])((?:[A-Za-z_$][A-Za-z0-9_$]*)(?:\s*\.\s*[A-Za-z_$][A-Za-z0-9_$]*)*)\s*=\s*(?:await\s+)?(?:[A-Za-z_$][A-Za-z0-9_$]*\s*\.\s*)?invoke\(\s*'[a-z_0-9]+'/.exec(line);
    if (b && b[1] !== 'invoke') {
      if (!binds.has(cmd)) binds.set(cmd, []);
      binds.get(cmd).push({ file: rel, local: b[1], line: i + 1 });
    }
  });
}

for (const b of promiseAll) {
  if (!invoked.has(b.cmd)) invoked.set(b.cmd, []);
  invoked.get(b.cmd).push({ file: b.file, line: b.line });
  if (!binds.has(b.cmd)) binds.set(b.cmd, []);
  binds.get(b.cmd).push({ file: b.file, local: b.local, line: b.line });
}


/**
 * Property reads of a bound local, within the scope where it is bound.
 *
 * Scoping is not optional. Searching the whole file for `local.field`
 * reported `out.reload`, `out.push`, `out.slice` and `out.warning` for a
 * `const out = await invoke('billing_checkout')` binding - twenty-six
 * findings that were all reads of the module-level notification buffer.
 *
 * "Until the next column-zero }" was the second attempt and it is also
 * wrong: `ide-engineering.js` nests its functions inside `build(ctx)`, so
 * there is no column-zero brace between one function and the next. That is
 * how `startPty`'s `r` came to own `r.width` and `r.height`, measured on
 * a DOMRect inside `cellSize` three functions later.
 *
 * Scoping to the innermost block was the third, and too narrow: a binding
 * inside a `try` whose reads are after the `catch` - which is exactly how
 * `ide_snapshot` is written - yielded an empty read set, so the command
 * counted as covered and could never fail. The scope is the enclosing
 * FUNCTION; see the notes inside for how it is found.
 */
/**
 * Words that open a block but not a function.
 *
 * Without this, `} catch (e) {` and `if (!state.chatId) {` are both
 * "a line ending in `) {`" and both get mistaken for the enclosing
 * function - see the note in `readsOf` for what that cost.
 */
const CONTROL_KEYWORD = /\b(?:if|for|while|switch|catch|else|try|do|finally|with)\b/;

/** Does this line open a function body (as opposed to a plain block)? */
function isFunctionOpener(line) {
  const t = line.trim();
  if (!t) return false;
  if (CONTROL_KEYWORD.test(t)) return false;
  if (/^(?:export\s+)?(?:default\s+)?(?:async\s+)?function\b/.test(t)) return true;
  if (/=>\s*\{?\s*$/.test(t)) return true;
  if (/^(?:static\s+)?(?:async\s+)?[\w$]+\s*\([^)]*\)\s*(?::\s*[^{}]+)?\{\s*$/.test(t)) return true;
  if (/\)\s*(?::\s*[^{}]+)?\{\s*$/.test(t)) return true;
  return false;
}

/**
 * Net brace depth of one line, ignoring what is inside a string, a char
 * literal, a template or a comment.
 *
 * A `}` in a string is text, not structure. Ending a scope at one is the
 * same mistake as counting a `#[tauri::command]` that only appears inside a
 * comment.
 */
function lineDelta(line) {
  let d = 0;
  for (let i = 0; i < line.length; i++) {
    const k = skipNonCode(line, i);
    if (k > 0) { i = k - 1; continue; }
    const c = line[i];
    if (c === '{' || c === '(' || c === '[') d++;
    else if (c === '}' || c === ')' || c === ']') d--;
  }
  return d;
}

/**
 * Property reads of a bound local, within the function that binds it.
 *
 * Scoping is not optional. Searching the whole file for `local.field`
 * reported `out.reload`, `out.push`, `out.slice` and `out.warning` for a
 * `const out = await invoke('billing_checkout')` binding - twenty-six
 * findings that were all reads of the module-level notification buffer.
 *
 * "Until the next column-zero }" was the second attempt and it is also
 * wrong: `ide-engineering.js` nests its functions inside `build(ctx)`, so
 * there is no column-zero brace between one function and the next. That is
 * how `startPty`'s `r` came to own `r.width` and `r.height`, measured on
 * a DOMRect inside `cellSize` three functions later.
 *
 * Scoping to the innermost block was the third, and too narrow: a binding
 * inside a `try` whose reads come after the `catch` - exactly how
 * `ide_snapshot` is written - gave an empty read set, so the command
 * counted as covered and could never fail. Nine commands were in that
 * state before the checker was made to name them.
 *
 * What delimits a binding is the enclosing FUNCTION.
 */
/**
 * The source text a binding is live in: from its line to the end of the
 * enclosing function. Returned with its line range so callers that need to
 * reason about lines - the hand-off pass below - do not have to re-walk.
 */
function scopeOf(src, startLine) {
  const lines = src.split('\n');
  const from = Math.max(0, (startLine || 1) - 1);

  // Absolute depth before every line, computed once. Recomputing a prefix
  // inside the scan below is quadratic in the file length for every
  // binding, and there are sixty of them.
  const db = new Array(lines.length + 1);
  {
    let acc = 0;
    for (let i = 0; i < lines.length; i++) {
      db[i] = acc;
      acc += lineDelta(lines[i]);
    }
    db[lines.length] = acc;
  }

  // The enclosing function is found by DEPTH, and only classified by pattern.
  //
  // The earlier version scanned backwards for a line that looked like an
  // opener. It matched `if (!state.chatId || !state.workspace) {` and
  // `} catch (e) {`, then used that line's depth as the scope floor - which
  // was *shallower* than the binding's own, so the forward walk stopped on
  // the very next `}` and found nothing. Nine commands silently lost every
  // read they had.
  //
  // So containment decides: walk back while `db[j] < need`, lowering `need`
  // each time, and stop at the first line that both crosses a level and
  // opens a function. A misclassification can only narrow the scope -
  // fewer reads, the safe direction - because the depth guard still holds.
  let need = db[from];
  let base = 0;
  for (let j = from - 1; j >= 0; j--) {
    if (db[j] >= need) continue;
    need = db[j];
    if (isFunctionOpener(lines[j])) { base = need + 1; break; }
  }

  // Forward walk at absolute depth, stopping when the function closes.
  let tail = '';
  let d = db[from];
  let to = lines.length;
  outer:
  for (let li = from; li < lines.length; li++) {
    const line = lines[li];
    for (let i = 0; i < line.length; i++) {
      const k = skipNonCode(line, i);
      if (k > 0) { i = k - 1; continue; }
      const c = line[i];
      if (c === '{' || c === '(' || c === '[') d++;
      else if (c === '}' || c === ')' || c === ']') {
        d--;
        if (d < base) { tail += line.slice(0, i); to = li + 1; break outer; }
      }
    }
    tail += line + '\n';
  }
  return { text: tail, from, to };
}

/**
 * Names of functions in `src` that index their FIRST parameter by a key.
 *
 *     function pick(obj, keys) {
 *       for (const k of list) { if (obj[k] !== undefined) return obj[k]; }
 *     }
 *
 * A call to one of these is a field read written without a dot:
 * `pick(view, 'id')` reads `view.id`. The studio surface uses that form for
 * every field it touches - 39 calls - so a misspelled key is invisible to a
 * checker that only looks for `view.id`, and four commands reported zero
 * reads while counting as covered.
 *
 * Detected by shape rather than by name, so a different helper with the same
 * behaviour is found and an unrelated function called `pick` is not.
 */
// A `Map`, not a `WeakMap`: the key is the source TEXT, which is a string
// primitive, and a WeakMap rejects those outright - `TypeError: Invalid
// value used as weak map key`.
const keyReaderCache = new Map();
function keyReaders(src) {
  const hit = keyReaderCache.get(src);
  if (hit) return hit;
  const out = new Set();
  for (const m of src.matchAll(/function\s+([A-Za-z_$][A-Za-z0-9_$]*)\s*\(\s*([A-Za-z_$][A-Za-z0-9_$]*)\s*[,)]/g)) {
    const body = sliceFnBody(src, maskRustComments(src), m.index);
    if (!body) continue;
    const p0 = m[2];
    if (new RegExp('\\b' + p0 + '\\s*\\[').test(body)) out.add(m[1]);
  }
  keyReaderCache.set(src, out);
  return out;
}

function readsOf(src, local, startLine, fileWide, region) {
  // A module-level holder outlives every function, so its reads are found
  // in the whole file - the same reasoning the first version of this used
  // for a binding at column zero. An explicit `region` wins over both: the
  // caller has already narrowed the text by hand, and re-deriving a scope
  // from a line number would silently widen it back to the file.
  const tail = region
    ? region.text
    : (fileWide ? src : scopeOf(src, startLine).text);

  // A method call is not a field read: `state.chats.find(...)` is
  // Array.prototype.find. Applied in code rather than as a `(?!\s*\()`
  // lookahead, because a lookahead makes the engine backtrack and hand back
  // a shorter name: fed `find(` it returned `fin`, which is neither a
  // field nor a call.
  const re = new RegExp(
    '\\b' + local.replace(/\$/g, '\\$')
    + '\\s*(?:\\?\\.)?\\.\\s*([A-Za-z_$][A-Za-z0-9_$]*)',
    'g'
  );
  const out = new Set();
  let m;
  while ((m = re.exec(tail)) !== null) {
    const after = tail.slice(m.index + m[0].length);
    if (/^\s*\(/.test(after)) continue;   // a call, not a read
    out.add(m[1]);
  }

  // `pick(view, 'id')` and `pick(view, ['a', 'b'])` - reads written through
  // a helper that indexes by key. The local is the helper's FIRST argument,
  // so the receiver and the field are both literal.
  const esc = local.replace(/\$/g, '\\$');
  for (const name of keyReaders(src)) {
    const kr = new RegExp(
      '\\b' + name + '\\s*\\(\\s*' + esc
      + '\\s*,\\s*(?:\'([^\']+)\'|\\[([^\\]]*)\\]|([A-Za-z_$][A-Za-z0-9_$]*))', 'g');
    for (const k of tail.matchAll(kr)) {
      if (k[1]) { out.add(k[1]); continue; }
      if (k[2]) {
        for (const q of k[2].matchAll(/'([^']+)'/g)) out.add(q[1]);
        continue;
      }
      // A key held in a variable: `pick(view, k)` - not statically knowable,
      // and silently claiming a field there would invent a finding.
    }
  }
  return out;
}

/**
 * Body of a `fn`, with strings and char literals skipped.
 *
 * Plain brace counting closes early on any `}` inside a string literal,
 * which is how `workspace_rights` - which does have an inline payload -
 * looked like it had none.
 */
function fnBody(src, name) {
  const masked = src === mainSrc ? mainMasked : maskRustComments(src);
  const m = new RegExp('\\bfn\\s+' + name + '\\s*\\(').exec(masked);
  if (m) return sliceFnBody(src, masked, m.index);
  // Not in this file. A command declared in `studio.rs` and a helper it
  // calls are not in `main.rs` at all, and returning null here is what made
  // every inline payload outside `main.rs` look "assembled across
  // statements".
  for (const [f, s] of tauriSources) {
    if (s === src) continue;
    const mk = f === MAIN ? mainMasked : maskRustComments(s);
    const hit = new RegExp('\\bfn\\s+' + name + '\\s*\\(').exec(mk);
    if (hit) return sliceFnBody(s, mk, hit.index);
  }
  return null;
}

function sliceFnBody(src, masked, at) {
  const open = src.indexOf('{', at);
  if (open < 0) return null;
  let d = 0;
  for (let i = open; i < masked.length; i++) {
    const c = masked[i];
    if (c === '{') d++;
    else if (c === '}') { d--; if (d === 0) return src.slice(open + 1, i); }
  }
  return null;
}

/**
 * Top-level keys of the last inline `Ok(json!({ ... }))` in a body.
 *
 * Returns null unless the literal is statically complete: a `..` spread, a
 * computed key, or an early close means the key set is incomplete, and an
 * incomplete key set would produce findings that are not defects.
 */
function jsonLiteralKeys(body) {
  if (!body) return null;
  const re = /Ok\(\s*serde_json::json!\s*\(\s*\{/g;
  let last = null, m;
  while ((m = re.exec(body)) !== null) last = m;
  if (!last) return null;
  const open = last.index + last[0].length - 1;

  // Brace-scan the masked body so a `}` inside a comment cannot close the
  // literal early, then take the text from the real body.
  const maskedBody = maskRustComments(body);
  let d = 0, close = -1;
  for (let i = open; i < maskedBody.length; i++) {
    const c = maskedBody[i];
    if (c === '{' || c === '[' || c === '(') d++;
    else if (c === '}' || c === ']' || c === ')') { d--; if (d === 0) { close = i; break; } }
  }
  if (close < 0) return null;

  const lit = body.slice(open + 1, close);

  // Comments out before any scanning.
  //
  // The strip is `/\/\/[^\n]*/` and NOT `/\/\/.*$/`. In a CRLF file the
  // anchored form never matches: `.` stops at `\r` - a line terminator in
  // JavaScript regex - and `$` only anchors at end-of-string or before a
  // final `\n`, so with `\r` left over the whole match fails. The symptom
  // was a strip that silently did nothing while appearing correct, and a
  // payload that then read as "not statically complete".
  //
  // That is the sixth CRLF assumption to fail in this codebase and the
  // second in this file. The first was `lines[i] === '}'`, which never held
  // for the same reason one character over.
  const clean = lit
    .replace(/\/\*[\s\S]*?\*\//g, ' ')
    .split('\n')
    .map((l) => l.replace(/\/\/[^\n]*/, ''))
    .join('\n');

  const keys = [];
  let depth = 0, cur = '', inStr = false;
  for (let i = 0; i < clean.length; i++) {
    const c = clean[i];
    // String state tracked with a flag rather than by scanning ahead and
    // rewriting `cur`: the earlier version manipulated the accumulator
    // while walking it and mis-split every literal that contained a
    // quoted value, which is most of them.
    if (inStr) {
      cur += c;
      if (c === '\\') { cur += clean[++i] || ''; continue; }
      if (c === '"') inStr = false;
      continue;
    }
    if (c === '"') { inStr = true; cur += c; continue; }
    if (c === '{' || c === '[' || c === '(') depth++;
    else if (c === '}' || c === ']' || c === ')') depth--;
    if (c === ',' && depth === 0) { keys.push(cur); cur = ''; }
    else cur += c;
  }
  if (cur.trim()) keys.push(cur);

  const names = [];
  for (const k of keys) {
    const t = k.trim();
    if (t.startsWith('..') || t.startsWith('[') || t.startsWith('(')) return null;  // not complete
    const km = /^"([^"\\]*)"\s*:/.exec(t);
    if (!km) { if (t && !t.startsWith('//')) return null; continue; }
    names.push(km[1]);
  }
  return names.length ? names : null;
}

/**
 * Keys a body adds on top of a payload it forwards.
 *
 * `workspace_rights_set` publishes a policy and then answers with
 * `Ok(out)` where `out` came from a helper, plus one inserted key. The
 * shape is the helper's keys plus the insertions, so both halves have to
 * be followed or the reported field set would be wrong in the direction
 * that invents findings.
 */
function forwardedKeys(body, depth = 0) {
  if (!body || depth > 2) return null;

  const added = [];
  for (const ins of body.matchAll(/\.insert\(\s*"([^"\\]*)"/g)) added.push(ins[1]);

  // Shape A: `let mut out = helper(...); ... Ok(out)`.
  const fwd = /Ok\(\s*([a-z_][a-z0-9_]*)\s*\)/.exec(body);
  if (fwd) {
    const varName = fwd[1];
    // Bind the variable the function actually returns. Searching for the
    // first `let x = helper(` instead took `let workspace = workspace_for(`
    // in workspace_rights_set and reported it as a forwarding shape that
    // did not exist, so the rights payload went unchecked.
    const bind = new RegExp(
      'let\\s+(?:mut\\s+)?' + varName + '\\s*(?::\\s*[^=]+?)?=\\s*'
      + '(?:[A-Za-z_][A-Za-z0-9_]*\\s*\\.\\s*)?'
      + '([A-Za-z_][A-Za-z0-9_]*)\\s*\\('
    );
    const b = bind.exec(body);
    if (b) {
      const helperBody = fnBody(mainSrc, b[1]);
      const base = jsonLiteralKeys(helperBody);
      if (base) return [...new Set([...base, ...added])];
    }
  }

  // Shape B: the body is only a forwarding call - `workspace_rights` is
  // `workspace_rights_json(&state, chat_id).await` and nothing else.
  const direct = /(?:^|[;{}\s])([a-z_][a-z0-9_]*)\s*\([^;{}]*\)\s*(?:\.await)?\s*;?\s*$/.exec(body.trim());
  if (direct) {
    const helperBody = fnBody(mainSrc, direct[1]);
    const base = jsonLiteralKeys(helperBody);
    if (base) return [...new Set([...base, ...added])];
  }

  return null;
}

/** Distinct return types of the method this body hands its result to. */
function methodCandidates(body) {
  if (!body) return [];
  const tv = /to_value\(\s*&\s*([a-z_][a-z0-9_]*)\s*\)/.exec(body);
  if (!tv) return [];
  const bind = new RegExp(
    'let\\s+(?:mut\\s+)?' + tv[1] + '\\s*(?::\\s*[^=]+?)?=\\s*'
    + '(?:[A-Za-z_][A-Za-z0-9_]*\\s*\\.\\s*)?'
    + '([A-Za-z_][A-Za-z0-9_]*)\\s*\\('
  );
  const b = bind.exec(body);
  if (!b) return [];
  const out = new Set();
  for (const [, s] of rustSources) {
    for (const re of [
      new RegExp('\\bfn\\s+' + b[1] + '\\s*\\([^)]*\\)\\s*(?:->\\s*)?(?:async\\s*)?Result<\\s*([A-Za-z_][A-Za-z0-9_]*)'),
      new RegExp('\\bfn\\s+' + b[1] + '\\s*\\([^)]*\\)\\s*->\\s*([A-Z][A-Za-z0-9_]*)'),
    ]) {
      const r = re.exec(s);
      if (r) out.add(r[1]);
    }
  }
  return [...out].sort();
}

/**
 * The struct a body hands to `to_value`, resolved by the receiver's type.
 *
 * `ide_snapshot` is the most-read payload in the UI and was the last
 * command the checker could not resolve, because `snapshot` answers to 18
 * methods across the crate. Binding the first would compare the UI against
 * the wrong struct and invent findings indistinguishable from real ones, so
 * the honest answer was "unresolved" - correct, and not very useful.
 *
 * Both receivers here are resolvable without guessing:
 *
 *     let snap = state.bridge_for(id).await.snapshot().await;
 *     let boot = state.boot_bridge.snapshot().await;
 *
 * `bridge_for` has a declared return type (`-> IdeBridge`) and
 * `boot_bridge` is a field with a declared type. So: resolve the receiver
 * to a type, then look the method up *inside that type's own `impl` block*.
 * That is type-directed resolution, not a first-match heuristic.
 *
 * Every call site must agree. If they do not, the answer is still null.
 */
function toValueStruct(body) {
  if (!body) return null;
  if (!/to_value\(/.test(body)) return null;

  // Declared return type of any `fn name(...) -> Type` anywhere.
  function methodReturnType(name) {
    const found = new Set();
    for (const [, s] of rustSources) {
      const re = new RegExp(
        '\\bfn\\s+' + name + '\\s*\\([^)]*\\)\\s*->\\s*(?:Result<\\s*)?([A-Z][A-Za-z0-9_]*)', 'g');
      let m;
      while ((m = re.exec(s)) !== null) found.add(m[1]);
    }
    return found.size === 1 ? [...found][0] : null;
  }

  // Declared type of a field, by name.
  function fieldType(name) {
    const found = new Set();
    for (const [, s] of rustSources) {
      const re = new RegExp('\\b' + name + '\\s*:\\s*([A-Z][A-Za-z0-9_]*)', 'g');
      let m;
      while ((m = re.exec(s)) !== null) found.add(m[1]);
    }
    return found.size === 1 ? [...found][0] : null;
  }

  /** The type that owns `fn name`, by looking only inside `impl Type {`. */
  function methodOnType(type, name) {
    for (const [, s] of rustSources) {
      const re = new RegExp('\\bimpl(?:<[^>]*>)?\\s+' + type + '\\s*\\{', 'g');
      let m;
      while ((m = re.exec(s)) !== null) {
        const open = s.indexOf('{', m.index);
        let d = 0, end = -1;
        for (let i = open; i < s.length; i++) {
          if (s[i] === '{') d++;
          else if (s[i] === '}') { d--; if (d === 0) { end = i; break; } }
        }
        if (end < 0) continue;
        const block = s.slice(open, end);
        const fr = new RegExp('\\bfn\\s+' + name + '\\s*\\([^)]*\\)\\s*->\\s*([A-Z][A-Za-z0-9_]*)');
        const hit = fr.exec(block);
        if (hit) return hit[1];
      }
    }
    return null;
  }

  const resolved = new Set();
  // `let snap = state.bridge_for(id).await.snapshot().await;`
  const chained = /let\s+(?:mut\s+)?[a-z_][a-z0-9_]*\s*(?::\s*[^=]+?)?=\s*([a-z_][a-z0-9_]*)\.([a-z_][a-z0-9_]*)\s*\([^;]*\)\s*(?:\.await)?\s*\.\s*([a-z_][a-z0-9_]*)\s*\(/g;
  for (const mm of body.matchAll(chained)) {
    const recvType = methodReturnType(mm[2]);
    if (!recvType) continue;
    const t = methodOnType(recvType, mm[3]);
    if (t) resolved.add(t);
  }
  // `let boot = state.boot_bridge.snapshot().await;`
  const direct = /let\s+(?:mut\s+)?[a-z_][a-z0-9_]*\s*(?::\s*[^=]+?)?=\s*[a-z_][a-z0-9_]*\.([a-z_][a-z0-9_]*)\s*\.\s*([a-z_][a-z0-9_]*)\s*\(\s*\)/g;
  for (const mm of body.matchAll(direct)) {
    const recvType = fieldType(mm[1]);
    if (!recvType) continue;
    const t = methodOnType(recvType, mm[2]);
    if (t) resolved.add(t);
  }

  return resolved.size === 1 ? [...resolved][0] : null;
}

/**
 * Binds for results collected by `Promise.all`.
 *
 * `refreshPlan` fetches two commands together and then assigns by index:
 *
 *     const pair = await Promise.all([
 *       invoke('account_status').catch(() => null),
 *       invoke('billing_status').catch(() => null),
 *     ]);
 *     state.account = pair[0];
 *     state.billing = pair[1];
 *
 * Neither result is ever bound to a name next to its `invoke`, so the
 * per-line binding pass sees neither - and the account header and the whole
 * credits view went unchecked as a result. Both facts are recoverable
 * statically: the commands in order from the array literal, the targets
 * from the `pair[n]` assignments.
 */
function promiseAllBinds(src, rel) {
  const out = [];
  const re = /(?:const|let|var)\s+([A-Za-z_$][A-Za-z0-9_$]*)\s*=\s*(?:await\s+)?Promise\.all\s*\(\s*\[/g;
  let m;
  while ((m = re.exec(src)) !== null) {
    const arrName = m[1];
    const open = src.indexOf('[', m.index + m[0].length - 1);
    let d = 0, close = -1;
    for (let i = open; i < src.length; i++) {
      const c = src[i];
      if (c === '"') { i++; while (i < src.length && src[i] !== '"') { if (src[i] === '\\') i++; i++; } continue; }
      if (c === '[' || c === '(' || c === '{') d++;
      else if (c === ']' || c === ')' || c === '}') { d--; if (d === 0) { close = i; break; } }
    }
    if (close < 0) continue;
    const arr = src.slice(open + 1, close);

    // Commands in array order.
    const cmds = [];
    for (const c of arr.matchAll(/invoke\(\s*'([a-z_0-9]+)'/g)) cmds.push(c[1]);
    if (!cmds.length) continue;

    // `target = pair[n]`
    const lines = src.split('\n');
    for (let li = 0; li < lines.length; li++) {
      const asg = new RegExp(
        '^\\s*([A-Za-z_$][A-Za-z0-9_$]*(?:\\s*\\.\\s*[A-Za-z_$][A-Za-z0-9_$]*)*)'
        + '\\s*=\\s*' + arrName + '\\s*\\[\\s*(\\d+)\\s*\\]'
      ).exec(lines[li]);
      if (!asg) continue;
      const idx = Number(asg[2]);
      if (idx >= cmds.length) continue;
      out.push({ cmd: cmds[idx], file: rel, local: asg[1].replace(/\s+/g, ''), line: li + 1 });
    }
  }
  return out;
}

/**
 * Reads through a one-hop alias.
 *
 * `refreshPlan` stores the result and the renderer reads it through a local:
 *
 *     state.billing = pair[1];
 *     ...
 *     const bill = state.billing;
 *     bill.credits_label
 *
 * so the fields are read off `bill` in a different function from the one
 * that received the result. One hop covers the shape that is actually
 * used. Deeper aliasing is not followed: a chain would need real dataflow
 * analysis, and a wrong answer here invents findings.
 */
/**
 * Field reads of the ELEMENTS of an array payload.
 *
 * `state.chats.find((c) => c.id === id)` - `c` is a ChatRow, `state.chats`
 * is an array. Only the callback parameter carries the payload's fields, so
 * for a `Vec<T>` command those are the reads that can be checked, and the
 * reads of the array itself (`length`, a method name) are not fields of `T`.
 *
 * Reading the array variable as if it were the struct produced four
 * findings against a field that cannot exist - the classic false positive,
 * and the reason a harness that cries wolf gets ignored.
 *
 * Bounded to inline callbacks on the array variable, and to the reads inside
 * that one callback. Scanning the file for `c.<field>` after seeing the
 * parameter `c` attributed twenty unrelated reads to whichever command
 * happened to own the array - `ok`, `name`, `args`, `label`, `help`, all
 * from other callbacks that also call their parameter `c`. A callback that
 * escapes into a named function is dataflow this does not follow, and the
 * consequence is a missed read, which is the safe direction.
 */
/**
 * Names a payload is re-bound to, still as the payload itself.
 *
 *     const all = Array.isArray(registry) ? registry : [];
 *     const rows = state.commands || [];
 *
 * The guarded-default form is used throughout this UI, and it is a rename,
 * not a projection: the value IS the payload. Requiring the local to appear
 * without a following `.` is what keeps it sound - `registry.title` on the
 * right of the `=` yields a field, not a payload, and would make every read
 * of the result look like a read of the wrong thing.
 */
function derivedNames(text, local) {
  const esc = local.replace(/\$/g, '\\$');
  const out = new Set();
  const re = new RegExp(
    '^[ \\t]*(?:const|let|var)\\s+([A-Za-z_$][A-Za-z0-9_$]*)\\s*=\\s*'
    + '(?:Array\\.isArray\\(\\s*' + esc + '\\s*\\)\\s*\\?\\s*' + esc
    + '|' + esc + '\\s*\\?\\s*' + esc
    + '|' + esc + '\\s*\\|\\|)'
    + '[^=]*;[ \\t\\r]*$', 'gm');
  for (const m of text.matchAll(re)) if (m[1] !== local) out.add(m[1]);
  return out;
}

function elementReads(src, local, startLine, fileWide, region) {
  const text = (region || scopedRegion(src, startLine, fileWide)).text;
  const out = new Set();
  const sources = [local, ...derivedNames(text, local)];

  // Two forms bind an element to a name: a callback parameter and a `for..of`
  // loop variable. `state.commands` is only ever walked by the second -
  //     for (const c of state.commands || []) { ... c.name ... }
  // so recognising callbacks alone left it with no reads at all.
  const bodies = [];

  for (const src_name of sources) {
    const esc = src_name.replace(/\$/g, '\\$');

    const cbRe = new RegExp(
      '\\b' + esc + '\\s*\\.\\s*[A-Za-z_$][A-Za-z0-9_$]*\\s*\\(\\s*\\(\\s*([A-Za-z_$][A-Za-z0-9_$]*)\\s*\\)\\s*=>\\s*',
      'g');
    for (const m of text.matchAll(cbRe)) {
      const body = callbackBody(text, m.index + m[0].length);
      if (body) bodies.push([m[1], body]);
    }

    const forRe = new RegExp(
      'for\\s*\\(\\s*(?:const|let|var)\\s+([A-Za-z_$][A-Za-z0-9_$]*)\\s+of\\s+' + esc + '\\b', 'g');
    for (const m of text.matchAll(forRe)) {
      const body = nextBlock(text, m.index + m[0].length);
      if (body) bodies.push([m[1], body]);
    }
  }

  for (const [p, body] of bodies) {
    const re = new RegExp('\\b' + p.replace(/\$/g, '\\$')
      + '\\s*(?:\\?\\.)?\\.\\s*([A-Za-z_$][A-Za-z0-9_$]*)', 'g');
    let r;
    while ((r = re.exec(body)) !== null) {
      if (/^\s*\(/.test(body.slice(r.index + r[0].length))) continue;   // a call
      out.add(r[1]);
    }
  }
  return out;
}

/**
 * Advances past a string, template, line comment or block comment starting
 * at `i`, returning the index just after it. `-1` if none starts there.
 *
 * The comment cases exist because of one apostrophe. A comment reading
 *
 *     // command's real home even when `ok` is false, so a stub is routed
 *
 * hands a scanner that only knows about `"` and `'` a quote that is never
 * closed. The phantom string swallowed every brace for the next twenty
 * kilobytes, so the `for..of` body two lines above it appeared to have no
 * end, and the command reported no element reads - silently, in a direction
 * that reads as "nothing to check".
 *
 * Regular-expression literals are still not recognised. None in these files
 * contains a quote or a brace that would change the count; a scanner that
 * handled them would need to know which `/` divides, and guessing that is
 * its own class of bug.
 */
function skipNonCode(text, i) {
  const c = text[i];
  if (c === '"' || c === "'" || c === '`') {
    let j = i + 1;
    while (j < text.length) {
      if (text[j] === '\\') { j += 2; continue; }
      if (text[j] === c) return j + 1;
      j++;
    }
    return text.length;
  }
  if (c === '/' && text[i + 1] === '/') {
    const nl = text.indexOf('\n', i);
    return nl < 0 ? text.length : nl;
  }
  if (c === '/' && text[i + 1] === '*') {
    const e = text.indexOf('*/', i + 2);
    return e < 0 ? text.length : e + 2;
  }
  return -1;
}

/** The next `{ ... }` block at or after `from`, by brace matching. */
function nextBlock(text, from) {
  const i = text.indexOf('{', from);
  if (i < 0) return null;
  let d = 0;
  for (let j = i; j < text.length; j++) {
    const k = skipNonCode(text, j);
    if (k > 0) { j = k - 1; continue; }
    if (text[j] === '{') d++;
    else if (text[j] === '}') { d--; if (d === 0) return text.slice(i + 1, j); }
  }
  return null;
}

/** The extent of an arrow function's body, starting just after its `=>`. */
function callbackBody(text, from) {
  let i = from;
  while (i < text.length && /\s/.test(text[i])) i++;
  if (text[i] === '{') {
    let d = 0;
    for (let j = i; j < text.length; j++) {
      const k = skipNonCode(text, j);
      if (k > 0) { j = k - 1; continue; }
      if (text[j] === '{') d++;
      else if (text[j] === '}') { d--; if (d === 0) return text.slice(from, j + 1); }
    }
    return null;
  }
  // Concise body: it ends where the enclosing call's argument list does.
  let d = 0;
  for (let j = from; j < text.length; j++) {
    const k = skipNonCode(text, j);
    if (k > 0) { j = k - 1; continue; }
    const c = text[j];
    if (c === '(' || c === '[' || c === '{') d++;
    else if (c === ')' || c === ']' || c === '}') { if (d === 0) return text.slice(from, j); d--; }
    else if ((c === ';' || c === ',') && d === 0) return text.slice(from, j);
  }
  return text.slice(from);
}

/**
 * Reads of a holder from OTHER files.
 *
 * The mounted module receives the same `state` object as its mount context,
 * so `ctx.state.commands` in `ide-engineering.js` is a read of exactly what
 * `state.commands` holds in `ide.js` - and that is where `c.sectionOrder`
 * and `c.needsArg` are read. Following the hand-off only inside the file
 * that received the result reported the command as having no element reads,
 * while its most interesting reads sat one file over.
 *
 * Bounded to `<anything>.state.<holder>`, and only for holders with a
 * single writer. Without the second condition a holder shared between two
 * commands would attribute each one's reads to the other.
 */
/**
 * Reads of a holder that another file reads directly, or hands to a
 * function.
 *
 *     commandBarFor(view, ctx.state.commands);      // ide-engineering.js
 *     function checkUnroutedSections(registry) {    // same file
 *       for (const c of registry) c.section
 *     }
 *
 * The mounted module receives the same `state` object as its mount context,
 * so `ctx.state.commands` holds exactly what `state.commands` holds in
 * `ide.js` - and that is where `c.sectionOrder`, `c.needsArg` and `c.ok` are
 * read. Following the hand-off only inside the receiving file left the
 * command with no element reads at all.
 *
 * ONE hop, deliberately. The parameter may itself be forwarded
 * (`registry` into `sectionsFor`, `rows` into `orderedSections`), and an
 * element may be forwarded again (`c` into `isStub`, `runCommand`,
 * `stubReason`). Following that is real interprocedural dataflow, and a
 * partial walker that silently stops reports zero reads as confidently as a
 * complete one - which is how a checker ends up covering less than it says.
 * The depth that is not followed is named in the output instead.
 *
 * The callee must have exactly one declaration across the live files, and
 * its parameter list must be plain identifiers. Both conditions exist so
 * that an ambiguity is skipped rather than guessed at.
 */
function handedHolderReads(holder, isList) {
  const out = new Set();
  const prop = holder.split('.')[1];
  // `(?:^|\.)`, not a bare `\.`. The cross-module call is
// `checkUnrouted(ctx.state.commands)` - a dot before `state` - and that is
// the form that was matched, so a hand-off read in the *same* file
// (`check(state.rows)`, the common shape) was never followed at all. A guard
// that only recognises the spelling it was written against is a guard that
// covers one call site.
const argRe = new RegExp('(?:^|\\.)\\s*state\\s*\\.\\s*' + prop + '\\s*$');

  const callRe = /\b([A-Za-z_$][A-Za-z0-9_$]*)\s*\(([^()]*)\)/g;
  for (const file of liveJs) {
    const text = read(file);
    for (const m of text.matchAll(callRe)) {
      const args = m[2].split(',');
      const idx = args.findIndex((a) => argRe.test(a));
      if (idx < 0) continue;
      const def = paramAt(m[1], idx);
      if (!def) continue;
      const dsrc = read(path.join(UI, def.file));
      const got = isList
        ? elementReads(dsrc, def.param, 1, false, def.region)
        : readsIncludingAliases(dsrc, def.param, 1, false, def.region);
      for (const f of got) out.add(f);
    }
  }
  return out;
}

/**
 * The name of parameter `idx` of function `name`, plus its body, if the
 * function is declared exactly once across the live files and its parameters
 * are plain identifiers.
 *
 * The BODY is returned rather than a line number to scope from, because a
 * line number makes `scopeOf` guess: for a module-level function it finds no
 * enclosing function opener and falls back to "the rest of the file", so a
 * same-named variable in a sibling function is read as a field of the
 * payload. That over-read is how one unguarded rule produced twenty findings
 * in a single run. Brace matching from the declaration is exact.
 */
function paramAt(name, idx) {
  const declRe = new RegExp(
    '(?:^|\\n)[ \\t]*(?:export\\s+)?(?:async\\s+)?function\\s+' + name + '\\s*\\(([^)]*)\\)|'
    + '(?:^|\\n)[ \\t]*(?:export\\s+)?const\\s+' + name + '\\s*=\\s*(?:async\\s*)?\\(([^)]*)\\)\\s*=>',
    'g');
  const found = [];
  for (const file of liveJs) {
    const text = read(file);
    for (const m of text.matchAll(declRe)) {
      const params = (m[1] !== undefined ? m[1] : m[2]).split(',').map((s) => s.trim());
      if (params.some((p) => !/^[A-Za-z_$][A-Za-z0-9_$]*$/.test(p))) continue;
      const body = callbackBody(text, m.index + m[0].length);
      if (!body) continue;
      // `m.index` sits on the newline BEFORE the declaration, so the slice
      // counts the lines above it. The body text starts on the declaration
      // line, so that is the region's base.
      const bodyLine = text.slice(0, m.index).split('\n').length + 1;
      found.push({
        file: path.basename(file),
        param: params[idx],
        body,
        region: { text: body, lineAt: (o) => bodyLine + countLines(body, 0, o) },
      });
    }
  }
  return found.length === 1 ? found[0] : null;
}

/**
 * Reads one hop from a LOCAL, inside the function that bound it.
 *
 *     const v = await invoke('milo_studio_plan_apply', ...);
 *     adopt(v);                    // -> adopt's `view` parameter
 *
 * The holder walk only recognised `state.X`, because that is module-level
 * and provably unambiguous. A local is not, so this is bounded twice over:
 * the calls are searched only inside the binding's own function (so a `v` in
 * a different function cannot be mistaken for this one), and a callee with
 * more than one declaration is skipped.
 */
function localHopReads(local, file, startLine, isList) {
  const out = new Set();
  const src = read(path.join(UI, file));
  const scope = scopeOf(src, startLine).text;
  const esc = local.replace(/\$/g, '\\$');
  const exact = new RegExp('^' + esc + '$');
  for (const m of scope.matchAll(/\b([A-Za-z_$][A-Za-z0-9_$]*)\s*\(([^()]*)\)/g)) {
    const args = m[2].split(',').map((s) => s.trim());
    const idx = args.findIndex((a) => exact.test(a));
    if (idx < 0) continue;
    const def = paramAt(m[1], idx);
    if (!def) continue;
    const dsrc = read(path.join(UI, def.file));
    const got = isList
      ? elementReads(dsrc, def.param, 1, false, def.region)
      : readsIncludingAliases(dsrc, def.param, 1, false, def.region);
    for (const f of got) out.add(f);
  }
  return out;
}

function readsIncludingAliases(src, local, fromLine, fileWide, region) {
  const r = region || scopedRegion(src, fromLine, fileWide);
  const out = new Set(readsOf(src, local, fromLine, fileWide, region));
  const escaped = local.replace(/\$/g, '\\$');
  // The guarded-default rename (`const all = Array.isArray(x) ? x : []`)
  // carries the payload, not a field of it.
  for (const d of derivedNames(r.text, local)) {
    for (const f of readsOf(src, d, fromLine)) out.add(f);
  }
  // `const data = state.tools;` - a rename, searched for INSIDE the region.
  // Searching the whole file re-introduces the sibling over-read this region
  // exists to prevent: a same-named binding three functions down would have
  // its reads attributed to this payload.
  const aliasRe = new RegExp(
    '^[ \\t]*(?:const|let|var)[ \\t]+([A-Za-z_$][A-Za-z0-9_$]*)[ \\t]*=[ \\t]*'
    + escaped + '[ \\t]*;', 'gm');
  for (const m of r.text.matchAll(aliasRe)) {
    const line = r.lineAt(m.index);
    // NOT file-wide. The holder is module-level, but `const snap =
    // state.bench` is a local binding in whichever function it appears in.
    // Searching the whole file for `snap.<field>` picks up every other
    // snapshot in the file - `servers`, `tools`, `skills`, `dirs_scanned` -
    // and reports them all against this payload. That was twenty findings
    // for `bench_overview`, none of them real.
    for (const f of readsOf(src, m[1], line)) out.add(f);
  }
  return out;
}

/**
 * A region of a source file, plus the mapping from an offset inside it back
 * to a line number.
 *
 * Callers narrow the text by hand - a function's body, a holder's whole
 * file - and `readsOf` works in lines. Without this the two cannot meet, and
 * the only way to bridge them is to re-derive the scope from a line number,
 * which is what produced the over-read.
 */
function scopedRegion(src, startLine, fileWide) {
  // `+ 1` in the file-wide case, and it is load-bearing. The region starts at
  // line 1, so the 1-based line of an offset is the newlines before it plus
  // one - the same shape as the other two branches. Without it an alias on a
  // function's FIRST line resolved one line too high, landed on the `}`
  // closing the previous function, and the backward walk failed to find any
  // enclosing function. `scopeOf` then falls back to "the rest of the file",
  // and every payload in the file is read as a field of this one: twenty
  // findings for `bench_overview`, none of them real.
  if (fileWide) return { text: src, lineAt: (o) => countLines(src, 0, o) + 1 };
  const s = scopeOf(src, startLine);
  return {
    text: s.text,
    base: s.from + 1,
    lineAt: (o) => s.from + 1 + countLines(s.text, 0, o),
  };
}

function countLines(text, from, to) {
  let n = 0;
  for (let i = from; i < to; i++) if (text[i] === '\n') n++;
  return n;
}






























/**
 * Hand-offs into module state.
 *
 *     async function refreshTools() {
 *       let data;
 *       try { data = await invoke('connect_status', ...); } catch (e) { ... }
 *       state.tools = data;                 // <-- the result is stored
 *       renderTools();
 *     }
 *
 *     function renderTools() {
 *       const data = state.tools;           // <-- and read somewhere else
 *       data.servers.length
 *     }
 *
 * The binding's own scope contains no reads at all, so the command counted
 * as covered with nothing compared - seven of them, including the tools
 * view and the chat list, and it stayed that way through two rewrites of
 * the scope walk before it was looked at directly.
 *
 * `state.*` is followed file-wide, because `state` is module-level: a read
 * of `state.tools.foo` anywhere is a read of whatever `state.tools` holds,
 * and the alias pass then picks up `const data = state.tools`. A holder
 * written from more than one command is left alone - its reads would be
 * ambiguous, and an ambiguous read is worse than a missing one.
 */
// `[ \t\r]*$`, not `[ \t]*$`. The files are CRLF, `split('\n')` leaves the
// `\r` on every line, and `\r` is neither whitespace-for-`[ \t]` nor an
// anchor for `$` - so the whole regex silently matched nothing and the
// hand-off pass found no hand-offs. Eighth time in this codebase, and the
// third in this file. Same rule as always: never anchor against a line
// ending.
const HOLDER = /^[ \t]*(state\.[A-Za-z_$][A-Za-z0-9_$]*)[ \t]*=[ \t]*([^=;\n]+);?[ \t\r]*$/;

const handoff = new Map();     // cmd -> [{ file, local, line }]
const writers = new Map();     // 'state.x' -> Set(cmd)

// A binding whose root is `state` is module-level by construction, so its
// reads are found in the whole file. `state.chats = await invoke('list_chats')`
// in one function and `state.chats.find(...)` in three others is the same
// situation as `state.tools`, reached without the hand-off.
for (const list of binds.values()) {
  for (const b of list) {
    if (/^state\.[A-Za-z_$]/.test(b.local)) b.fileWide = true;
  }
}

for (const [cmd, list] of binds) {
  for (const b of list) {
    const src = read(path.join(UI, b.file));
    const esc = b.local.replace(/\$/g, '\\$');
    const localRe = new RegExp('\\b' + esc + '\\b');
    // The local must reach the holder WHOLE. Without this,
    // `state.workspace = info && info.path ? info.path : null;` registered
    // `state.workspace` as holding the `get_workspace` payload - and
    // `state.workspace` is a path STRING used in two hundred places. The
    // one-hop walk then followed it into every function that takes it and
    // compared their parameters against `WorkspaceInfo`, which produced
    // twenty findings: every field of every payload in the file.
    //
    // Same rule as `derivedNames`: `info.path` is a projection, not a
    // rename.
    const projected = new RegExp(esc + '\\s*\\.');
    const lines = src.split('\n');
    // Scoped to the binding's own function. A whole-file search made `data`
    // - a very common local name - look like the writer of every holder it
    // appears in, so `writers` filled up and every hand-off was discarded as
    // ambiguous. The hand-off has to happen where the result arrived.
    const scope = scopeOf(src, b.line);
    for (let i = scope.from; i < scope.to && i < lines.length; i++) {
      const m = HOLDER.exec(lines[i]);
      if (!m) continue;
      if (m[2].indexOf('invoke(') >= 0) continue;   // that is a direct bind
      if (!localRe.test(m[2])) continue;             // our local does not flow in
      if (projected.test(m[2])) continue;            // a field of it, not it
      const holder = m[1];
      if (!writers.has(holder)) writers.set(holder, new Set());
      writers.get(holder).add(cmd);
      if (!handoff.has(cmd)) handoff.set(cmd, []);
      handoff.get(cmd).push({ file: b.file, local: holder, line: i + 1 });
    }
  }
}
for (const [cmd, list] of handoff) {
  for (const h of list) {
    if (writers.get(h.local).size !== 1) continue;
    binds.get(cmd).push({ file: h.file, local: h.local, line: h.line, fileWide: true });
  }
}

// --- the comparison --------------------------------------------------------

const commands = [];
for (const [srcFile, src] of tauriSources) {
  for (const m of src.matchAll(
    /#\[tauri::command\][\s\S]{0,200}?\bfn\s+([a-z_][a-z0-9_]*)\s*\([^)]*\)\s*->\s*Result<\s*([^,]+?),\s*String\s*>/g
  )) {
    commands.push({ name: m[1], ret: m[2], file: srcFile });
  }
}

console.log('IPC response fields');
console.log('  ' + commands.length + ' commands, ' + liveJs.length + ' live UI modules, '
  + invoked.size + ' commands the UI invokes');

const checked = [];
const notChecked = [];
const zeroReadChecked = [];

for (const cmd of commands) {
  if (!invoked.has(cmd.name)) continue;
  const r = resolveType(cmd.ret);
  let wire = null;
  let optional = new Set();
  let how = '';

  if (r.kind === 'struct') {
    wire = new Set(r.struct.fields);
    optional = r.struct.optional;
    how = r.struct.name;
  } else if (r.kind === 'value') {
    // The payload is assembled inline. Two shapes are statically
    // complete: an `Ok(json!({...}))` literal, and a serialized struct
    // handed to `to_value`. Anything else is reported as not checked.
    const body = fnBody(mainSrc, cmd.name);
    const lit = jsonLiteralKeys(body);
    if (lit) {
      wire = new Set(lit);
      how = 'inline json!';
    } else {
      const fwd = forwardedKeys(body);
      if (fwd) {
        wire = new Set(fwd);
        how = 'forwarded json!';
      } else {
        const tv = toValueStruct(body);
        const f = tv ? structFields(aliases.get(tv) || tv) : null;
        if (f) { wire = new Set(f.fields); optional = f.optional; how = f.name + ' via to_value'; }
        else {
          // Say which of the three shapes it failed to follow, so the gap
          // is actionable rather than a shrug.
          const tv = toValueStruct(body);
          const cands = methodCandidates(body);
          const why = tv
            ? 'type ' + tv + ' not found among the structs'
            : (cands && cands.length > 1
              ? 'handed to to_value, but ' + cands.length
                + ' methods answer to that name (' + cands.slice(0, 4).join(', ')
                + (cands.length > 4 ? ', ...' : '') + '); binding the first would compare against the wrong struct'
              : (body && /to_value\(/.test(body)
                ? 'handed to to_value, but the method name could not be resolved'
                : 'payload assembled across statements, not one literal'));
          notChecked.push(cmd.name + ' -> serde_json::Value: ' + why);
          continue;
        }
      }
    }
  } else {
    notChecked.push(cmd.name + ' -> ' + r.why);
    continue;
  }

  const localBinds = binds.get(cmd.name) || [];
  const destructured = destr.get(cmd.name) || [];
  if (!localBinds.length && !destructured.length) {
    // Say which of the two it is. "Result used" for a call whose result is
    // discarded (`try { await invoke('vault_create', {...}); }`) reads as a
    // gap where there is nothing to read - and a reader who believes there
    // is a gap will go looking for one.
    const uses = (invoked.get(cmd.name) || []).some((u) =>
      new RegExp('=\\s*(?:await\\s+)?invoke\\(\\s*[\'\"]' + cmd.name + '[\'\"]').test(
        read(path.join(UI, u.file)).split('\n')[u.line - 1] || ''
      )
    );
    notChecked.push(cmd.name + ' -> ' + how
      + (uses ? ' (bound, but no resolvable local)' : ' (result discarded)'));
    continue;
  }

  let reads = 0;
  for (const b of localBinds) {
    const src = read(path.join(UI, b.file));
    // For `Vec<T>` the bound variable is the array, so its own reads are
    // Array.prototype and the payload's fields are read off the callback
    // parameter. Comparing the array against `T` is how `state.chats.length`
    // became a finding against a field that cannot exist.
    const fields = r.isList
      ? elementReads(src, b.local, b.line, b.fileWide)
      : readsIncludingAliases(src, b.local, b.line, b.fileWide);
    // A holder in `state` is also read from the mounted module, one file
    // over, usually through a function parameter. Both files hold the same
    // object; see `handedHolderReads` for why it stops at one hop.
    if (b.fileWide && b.local.indexOf('state.') === 0) {
      for (const f of handedHolderReads(b.local, r.isList)) fields.add(f);
    }
    // One hop from a plain local, inside the binding's own function.
    for (const f of localHopReads(b.local, b.file, b.line, r.isList)) fields.add(f);
    const via = r.isList ? 'element' : b.local;
    for (const field of fields) {
      const where = b.file + ':' + b.line + ' reads ' + via + '.' + field;
      // `optional` BEFORE `wire`. A `skip_serializing_if` field is in both
      // sets, so testing `wire` first made the optional arm unreachable and
      // the counter printed 0 - not because nothing was optional, but because
      // the branch could not run. That is the worst shape a check can have:
      // it reported a number it had never computed.
      if (optional.has(field)) {
        warn++;
        reads++;
        console.log('  note ' + cmd.name + ': ' + where
          + ' - optional field, absent when None; a read yields undefined');
      } else if (wire.has(field)) {
        reads++;
      } else {
        fail++;
        console.log('  FAIL ' + cmd.name + ': ' + where + ' - ' + how
          + ' has no such field (sends: ' + [...wire].sort().join(', ') + ')');
      }
    }
  }
  for (const d of destructured) {
    for (const k of d.keys) {
      if (wire.has(k)) { reads++; continue; }
      fail++;
      console.log('  FAIL ' + cmd.name + ': ' + d.file + ':' + d.line
        + ' destructures ' + k + ' - ' + how + ' has no such field');
    }
  }
  checked.push({ cmd: cmd.name, struct: how, reads });

  // A command whose reads could not be collected is NOT the same as a
  // command with nothing to read. `ide_snapshot` sat here for a while:
  // its type resolved, its binding was found, and `readsOf` returned an
  // empty set - so the command counted as "checked" and could never fail.
  // A silent hole that reports green is the exact failure this whole file
  // exists to prevent, so it is counted and named.
  if (reads === 0) zeroReadChecked.push(cmd.name + ' -> ' + how);
}

console.log('');
console.log('summary');
t('at least one command is actually checked', checked.length > 0,
  'nothing resolved - the harness would report clean without testing anything');
console.log('  commands checked against their struct    : ' + checked.length);
console.log('  field reads confirmed against the struct : ' + checked.reduce((a, b) => a + b.reads, 0));
console.log('  reads of an optional field               : ' + warn);
console.log('  reads of a field that cannot exist       : ' + fail);
// Every invoked command has to land in exactly one bucket: checked, named as
// a limit, or named as a silent hole. Nine of them landed in none.
//
// A command that is silently skipped is the worst state this file can be in,
// because the summary still reads "0 findings" and the counts still look
// plausible. 38 checked + 40 listed + 1 hole = 79 against 87 invoked, and
// nothing in the output said where the other eight went.
const accounted = new Set();
for (const c of checked) accounted.add(c.cmd);
for (const n of notChecked) accounted.add(String(n).split(' -> ')[0]);
for (const n of zeroReadChecked) accounted.add(String(n).split(' -> ')[0]);
const unaccounted = [...invoked.keys()].filter((c) => !accounted.has(c));

console.log('');
console.log('  invoked but NOT checked (not a pass, a limit):');
for (const n of notChecked) console.log('    - ' + n);

console.log('');
console.log('  checked, but NO field reads could be collected (a silent hole):');
console.log('  A command here can never fail. Its type resolved and its binding');
console.log('  was found, so it reads as covered - but nothing about it is');
console.log('  actually compared, and the count above counts it.');
for (const n of zeroReadChecked) console.log('    - ' + n);

t('every invoked command is accounted for',
  unaccounted.length === 0,
  'these appear in no bucket at all: ' + unaccounted.join(', '));
if (unaccounted.length) {
  console.log('');
  console.log('  UNACCOUNTED - invoked, and in none of the lists above:');
  for (const c of unaccounted) console.log('    - ' + c);
}

console.log('');
console.log('  not followed (a limit, measured, not a guess):');
console.log('    Reads ONE hop from a holder are checked: `ctx.state.commands`');
console.log('    passed as a parameter, then its guarded-default alias, then the');
console.log('    element variable - that path is verified by injection.');
console.log('    Beyond one hop it stops. `registry` -> `orderedSections(rows)`');
console.log('    -> `c.sectionOrder`, and the element passed on to a helper');
console.log('    (`c` -> `isStub(c)` -> `c.ok`), are NOT checked. That is');
console.log('    interprocedural dataflow, and a walker that half-does it reports');
console.log('    zero reads as confidently as one that does all of it.');

console.log('');
console.log(pass + ' passed, ' + fail + ' failed');
process.exit(fail === 0 ? 0 : 1);
