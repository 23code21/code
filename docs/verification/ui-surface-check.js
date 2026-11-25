// Surface verification (read-only) for the Milo desktop shell.
//
// Checks, in order:
//   1. HTML: duplicate ids, unclosed tags, tag mismatches.
//   2. DOM: every id the controller looks up actually exists in the
//      markup, including the ids it builds by prefix (`view-`/`tab-`).
//   3. IPC: every invoke() target exists in the backend AND is
//      registered in `generate_handler!` (a definition nobody can reach
//      is dead code — the exact defect this check exists to catch).
//   4. CSS: brace balance and comment balance.
//   5. CSP: no inline style attributes, no inline event handlers, no
//      remote script/style/font references in the shell.
//
// Run from anywhere: paths resolve from this file's location.
//
// `MILO_REPO_ROOT` overrides that. It exists so this script can be run
// against a THROWAWAY copy of the sources — `boundary-selftest.js` does
// exactly that, injecting synthetic violations and asserting that each
// one is caught. A gate that cannot be tested is a gate you cannot
// trust; without the override the self-test could never run. The default
// is unchanged.

const fs = require('fs');
const path = require('path');

const ROOT = process.env.MILO_REPO_ROOT
  ? path.resolve(process.env.MILO_REPO_ROOT)
  : path.join(__dirname, '..', '..');

const uiDir = path.join(ROOT, 'apps', 'desktop', 'ui');
const bePath = path.join(ROOT, 'apps', 'desktop', 'src-tauri', 'src', 'main.rs');
const confPath = path.join(ROOT, 'apps', 'desktop', 'src-tauri', 'tauri.conf.json');

const html = fs.readFileSync(path.join(uiDir, 'ide.html'), 'utf8');
const js = fs.readFileSync(path.join(uiDir, 'ide.js'), 'utf8');
const css = fs.readFileSync(path.join(uiDir, 'ide.css'), 'utf8');
const be = fs.readFileSync(bePath, 'utf8');
const conf = fs.readFileSync(confPath, 'utf8');

let failures = 0;
function check(name, ok, detail) {
  if (!ok) failures++;
  console.log(JSON.stringify({ check: name, ok, detail: detail || null }));
}

/* ---------------------------------------------------------------- 1. HTML */

const seen = Object.create(null);
const dup = [];
let m;
const idRe = /id="([^"]+)"/g;
let idCount = 0;
while ((m = idRe.exec(html)) !== null) {
  idCount++;
  if (seen[m[1]]) dup.push(m[1]);
  seen[m[1]] = true;
}

const voids = new Set(['meta', 'link', 'input', 'br', 'hr', 'img', 'source', 'path', 'circle', 'rect']);
const stack = [];
const mismatches = [];
// Strip comments before scanning tags. A comment's PROSE is not markup,
// and `tagRe` cannot match `<!--` at all (it requires a letter after `<`),
// so the old `full.startsWith('<!--')` guard never fired. The consequence
// was silent and nasty: `ide.html` explains in a comment that the CSS has
// to be a real file "rather than a <style> element the module injects",
// that prose was parsed as an open `<style>`, it never closed, and
// `html` and `head` underneath it were reported unclosed too. The file was
// fine; the gate was wrong. A gate that reports the main UI file as
// malformed trains you to ignore it.
//
// Scoped to this loop on purpose: `html` itself is used by the id and
// `$('id')` checks, and rewriting it there would change those silently.
const htmlNoComments = html.replace(/<!--[\s\S]*?-->/g, '');

const tagRe = /<(\/?)([a-zA-Z][a-zA-Z0-9]*)(\s[^<>]*?)?(\/?)>/g;
while ((m = tagRe.exec(htmlNoComments)) !== null) {
  const close = m[1] === '/';
  const tag = m[2].toLowerCase();
  const self = m[4] === '/';
  if (tag === 'svg' || tag === '!doctype') continue;
  if (close) {
    if (stack.length && stack[stack.length - 1] === tag) stack.pop();
    else mismatches.push(tag);
  } else if (!voids.has(tag) && !self) {
    stack.push(tag);
  }
}

check('html:no-duplicate-ids', dup.length === 0, dup);
check('html:tags-balanced', stack.length === 0 && mismatches.length === 0, {
  unclosed: stack, mismatches: mismatches.slice(0, 10),
});

/* ----------------------------------------------------------------- 2. DOM */

// Literal `$('id')` lookups.
const literal = new Set();
const litRe = /(?:\$\(|getElementById\()['"]([A-Za-z0-9_-]+)['"]/g;
while ((m = litRe.exec(js)) !== null) literal.add(m[1]);

// Ids created at runtime. The controller builds whole views
// imperatively and stamps the id onto the node it just made, so those
// ids resolve even though no markup declares them. Missing this class
// produces phantom failures, which is worse than no check at all: a gate
// that always cries wolf gets ignored.
const runtimeIds = new Set();
const assignRe = /\.id\s*=\s*'([A-Za-z0-9_-]+)'|\.setAttribute\(\s*['"]id['"]\s*,\s*['"]([A-Za-z0-9_-]+)['"]/g;
while ((m = assignRe.exec(js)) !== null) runtimeIds.add(m[1] || m[2]);
// Object-literal form used by some factories.
const objRe = /\bid:\s*'([A-Za-z0-9_-]+)'/g;
while ((m = objRe.exec(js)) !== null) runtimeIds.add(m[1]);

// Ids built from a prefix + a view name. Two sources, because the
// controller generation on disk may or may not expose a literal list:
//
//   * the markup itself (`id="view-x"` and rail `id="tab-x"`), and
//   * a `const VIEWS = [...]` literal in the controller, if present.
//
// The markup is authoritative for "does a panel exist"; the controller
// list is authoritative for "which views does the code switch to".
// Anything in one and not the other is a real defect.
const markupViews = new Set();
for (const id of Object.keys(seen)) {
  if (id.startsWith('view-')) markupViews.add(id.slice(5));
}

const viewsLiteral = (js.match(/const VIEWS\s*=\s*\[([^\]]*)\]/) || [, ''])[1];
const declaredViews = viewsLiteral
  ? viewsLiteral.split(',').map((s) => s.trim().replace(/^['"]|['"]$/g, '')).filter(Boolean)
  : null;

// Ids assembled at lookup time from a prefix plus a key, e.g.
// `getElementById('limit-' + field.key)` or `$('view-' + v)`. The
// concrete id depends on a runtime value, so an exact-match rule cannot
// judge it. The prefix is recorded from BOTH sides — the creation
// (`x.id = 'limit-' + k`) and the lookup — because either one alone is
// enough to explain the other.
const idPrefixes = new Set();
const addPrefix = (s) => { if (s && /^[a-z0-9_-]*-$/.test(s)) idPrefixes.add(s); };
const prefixSrc = [
  /(?:getElementById|\$)\(\s*'([a-z0-9_-]*-)\'\s*\+/g,  // lookup
  /\.id\s*=\s*'([a-z0-9_-]*-)\'\s*\+/g,                    // creation
];
for (const re of prefixSrc) {
  while ((m = re.exec(js)) !== null) addPrefix(m[1]);
}

const views = [...(declaredViews || [...markupViews])];
for (const v of views) {
  literal.add('view-' + v);
  literal.add('tab-' + v);
}

const orphanDom = [...literal]
  .filter((id) => !seen[id] && !runtimeIds.has(id))
  .filter((id) => ![...idPrefixes].some((p) => id.startsWith(p)))
  .sort();
check('dom:every-lookup-resolves', orphanDom.length === 0, orphanDom);

// A view the code switches to must have a panel; a panel must have a way
// to be reached. Checked against the union so the check stays meaningful
// whichever side is mid-refactor.
const deadViews = views.filter((v) => !seen['view-' + v] || !seen['tab-' + v]).sort();
check('dom:every-view-has-a-panel-and-a-rail-button', deadViews.length === 0, deadViews);

// Panels that exist but cannot be reached from the rail.
const unreachable = [...markupViews].filter((v) => !seen['tab-' + v]).sort();
check('dom:no-unreachable-panels', unreachable.length === 0, unreachable);

const railButtons = [...markupViews].filter((v) => seen['tab-' + v]).sort();
if (declaredViews) {
  const mismatch = declaredViews.filter((v) => !markupViews.has(v));
  check('dom:controller-views-exist-in-markup', mismatch.length === 0, mismatch);
}

/* ----------------------------------------------------------------- 3. IPC */

// camelCase is legal in a Tauri command name, so the pattern must not
// stop at the first lowercase run.
const invoked = new Set();
const invRe = /invoke\(\s*'([A-Za-z0-9_]+)'/g;
while ((m = invRe.exec(js)) !== null) invoked.add(m[1]);

// Definitions come from EVERY .rs file in the desktop crate, not from
  // main.rs alone. The crate declares command modules beside main.rs
  // (`mod studio;`, `mod studio_ipc;`, `mod milo_studios_ipc;`), and a
  // scanner that reads one file reports every command in the others as a
  // dangling registration.
  const desktopSrcDir = path.join(ROOT, 'apps/desktop/src-tauri/src');
  const desktopSources = (() => {
    try {
      return fs.readdirSync(desktopSrcDir, { withFileTypes: true })
        .filter((e) => e.isFile() && e.name.endsWith('.rs'))
        .map((e) => fs.readFileSync(path.join(desktopSrcDir, e.name), 'utf8'))
        .join('\n');
    } catch (_) {
      return be; // fall back to main.rs; the checks below still run
    }
  })();

  const defined = new Set();
  // `async fn` AND plain `pub fn`: a Tauri command may be either, and
  // `open_milo_studios_window` is a plain `pub fn`. Requiring `async`
  // silently hides every synchronous command from this gate.
  const defRe = /#\[tauri::command\]\s*(?:\/\/[^\n]*\n\s*)*(?:pub(?:\([^)]*\))?\s+)?(?:async\s+)?fn ([a-z0-9_]+)\s*\(/g;
  while ((m = defRe.exec(desktopSources)) !== null) defined.add(m[1]);

const handlerStart = be.indexOf('invoke_handler(tauri::generate_handler![');
const handlerEnd = be.indexOf('.run(tauri::generate_context!', handlerStart);
const handler = be.slice(handlerStart, handlerEnd);
const registered = new Set();
// A registration may be path-qualified. `studio::milo_studio_overview`
// registers the SAME command as a bare `milo_studio_overview` would: the
// `::` prefix names the module the fn lives in, and the handler name
// Tauri exposes over IPC is the part after the last `::`.
//
// A regex that only accepted bare identifiers reported all 14
// `studio::milo_studio_*` commands as UNREACHABLE DEFINITIONS while they
// are registered and reachable. That is the one false positive in this
// file that makes somebody delete working code, so the prefix is captured
// and stripped here rather than documented.
const regRe = /^\s+(?:[a-z_][a-z0-9_]*::)*([a-z_][a-z0-9_]*),\s*$/gm;
while ((m = regRe.exec(handler)) !== null) registered.add(m[1]);

const uiMissing = [...invoked].filter((c) => !defined.has(c)).sort();
const uiUnregistered = [...invoked].filter((c) => defined.has(c) && !registered.has(c)).sort();
const orphanCommands = [...defined].filter((c) => !registered.has(c)).sort();
const dangling = [...registered].filter((c) => !defined.has(c)).sort();

check('ipc:every-ui-command-exists', uiMissing.length === 0, uiMissing);
check('ipc:every-ui-command-is-registered', uiUnregistered.length === 0, uiUnregistered);
check('ipc:no-unreachable-command-definitions', orphanCommands.length === 0, orphanCommands);
check('ipc:no-dangling-registrations', dangling.length === 0, dangling);

/* ------------------------------------------------------- 3b. human gates */

// Rule (no placebo controls): if the shell renders state for a pending
// approval-engine ticket, it must also be able to ANSWER that ticket. A
// status dot with no action behind it tells the operator that somebody is
// waiting while the only way forward is the CLI.
const readsApprovalState = /approvals?\s*\|\|\s*\[/.test(js) || /ide_snapshot/.test(js);
const answersApproval = /ide_respond_approval/.test(js);
check('gate:approval-state-has-an-answer-path', !readsApprovalState || answersApproval,
  readsApprovalState && !answersApproval
    ? 'the shell reads ide_snapshot approvals but never calls ide_respond_approval'
    : null);

// Same rule for the consent channel: a request is only real if it can be
// answered from the same surface.
const opensConsent = /consent_required|plan_proposed/.test(js);
const answersConsent = /consent_response/.test(js);
check('gate:consent-request-can-be-answered', !opensConsent || answersConsent,
  opensConsent && !answersConsent ? 'consent requested but never answered' : null);

// A destructive action needs its confirmation in the same file.
check('gate:review-execution-is-confirmed', /confirm_review_exec/.test(js));

/* ------------------------------------------------- 3c. workspace boundary */

// Rule (roadmap P3): a caller-supplied path that is resolved INSIDE a
// workspace must go through the central boundary (`safe_join`). A new
// command that forgets it is the classic traversal hole, and the class
// is easy to check mechanically.
//
// The discriminator is not an allowlist — those rot into "whatever
// currently fails". It is a property of the command: if the body
// resolves a workspace root, the path fields are workspace-relative and
// MUST be joined safely. If it resolves no workspace, the path is
// absolute by intent and must instead pass a named validator.

const beSrc = fs.readFileSync(bePath, 'utf8');

// Fields of every `struct X { .. }` in the backend, so an `args: XArgs`
// parameter is traced into its path fields instead of being missed.
const structFields = new Map();
for (const s of beSrc.matchAll(/struct\s+([A-Za-z0-9_]+)\s*\{([^}]*)\}/g)) {
  const fields = [];
  // A field starts after `{`, a newline or a comma — NOT after an
  // arbitrary character. Anchoring on `^\s*` alone silently drops every
  // field of a single-line struct, which under-detects. Under-detection
  // in a security gate is the worst failure mode: it looks green.
  for (const f of s[2].matchAll(/(?:^|[{,\n])\s*(?:pub\s+)?([a-z_0-9]+)\s*:/g)) {
    fields.push(f[1]);
  }
  structFields.set(s[1], fields);
}

const PATHISH = /^(path|paths|rel|rel_path|from|to|subpath|src|dst)$/i;
// Self-test: if this predicate stops matching the obvious case, the gate
// below is decorative. Assert it rather than trust it.
check('boundary:path-predicate-works', PATHISH.test('path') && PATHISH.test('subpath') && !PATHISH.test('chat_id'));
const commands = [...beSrc.matchAll(
  /#\[tauri::command\]\s*(?:\/\/[^\n]*\n\s*)*async fn ([a-z0-9_]+)\s*\(([^)]*)\)/g
)];

const workspaceNoJoin = [];
const absoluteNoValidator = [];

for (const c of commands) {
  const name = c[1];
  const params = c[2];
  const pathFields = [];
  for (const a of params.matchAll(/([a-z_0-9]+)\s*:\s*([A-Za-z0-9_]+)/g)) {
    const key = a[1];
    const type = a[2];
    if (structFields.has(type)) {
      for (const f of structFields.get(type)) if (PATHISH.test(f)) pathFields.push(f);
    } else if (PATHISH.test(key)) {
      pathFields.push(key);
    }
  }
  if (!pathFields.length) continue;

  const bodyStart = c.index + c[0].length;
  const body = beSrc.slice(bodyStart, bodyStart + 2200);

  if (/workspace_for\s*\(/.test(body)) {
    // Resolves inside a workspace: `safe_join` is mandatory.
    if (!/safe_join\s*\(/.test(body)) workspaceNoJoin.push({ command: name, fields: pathFields });
  } else if (!/(safe_join|validate_workspace|validate_[a-z_]+|PolicyStore::load|McpConfig::load)\s*[(:]/.test(body)) {
    // Absolute by intent and unvalidated.
    absoluteNoValidator.push({ command: name, fields: pathFields });
  }
}

check('boundary:workspace-paths-go-through-safe-join', workspaceNoJoin.length === 0, workspaceNoJoin);
check('boundary:absolute-paths-are-validated', absoluteNoValidator.length === 0, absoluteNoValidator);

/* --------------------------------------------------- 3d. secret hygiene */

// Rule (roadmap P5): an audit or IPC response carries what happened,
// never the secret that made it happen. MCP credentials live in
// `ServerConfig::env` as VALUES; the shell may report which KEY names
// exist, never the values.
//
// The suffix allowlist is deliberate and short: `*_len`, `*_present`,
// `*_configured` and friends are metadata ABOUT a secret, not the
// secret. Without them the rule would flag every honest status field
// and would be switched off within a week.

const SAFE_SUFFIX = /(_(len|count|id|present|configured|masked|hash|bps|label|at_unix|since|until))$/;

// Names that carry the NAME of a variable, not its value. An operator
// needs to be told "set MILO_DEEPSEEK_KEY"; that string is already in
// this repository. Allowing these by name — rather than widening the
// suffix rule to `_env` — keeps a field literally called `env` strict.
const SAFE_NAMES = new Set([
  'env_name', 'env_var', 'env_var_name', 'env_key', 'key_env', 'key_name', 'key_names',
]);

function isSecretName(name) {
  const n = String(name).toLowerCase();
  if (SAFE_SUFFIX.test(n)) return false;
  if (SAFE_NAMES.has(n)) return false;
  return /(^|_)(env|envs|secrets?|api_?keys?|tokens?|passwords?|credentials?|private_?keys?|access_?keys?)$/.test(n);
}

// Self-test the classifier, for the same reason as PATHISH above.
check('secret:predicate-works',
  isSecretName('env') && isSecretName('api_key') && isSecretName('access_token')
  && !isSecretName('min_password_len') && !isSecretName('key_present')
  && !isSecretName('env_keys') && !isSecretName('email')
  // a variable NAME is allowed, the values are not
  && !isSecretName('key_env') && !isSecretName('env_var')
  && isSecretName('server_env') && isSecretName('aws_env'));

// (1) Serialized response structs must not carry a credential field.
//
// Group order is 1=derive list, 2=struct NAME, 3=body. Reading the name
// where the body belongs silently yields zero fields and turns the whole
// rule into decoration — which is exactly what the self-test caught.
const leakyStructs = [];
for (const s of beSrc.matchAll(/#\[derive\(([^)]*Serialize[^)]*)\)\]\s*(?:pub\s+)?struct\s+([A-Za-z0-9_]+)\s*\{([^}]*)\}/g)) {
  const fields = [];
  for (const f of s[3].matchAll(/(?:^|[{,\n])\s*(?:pub\s+)?([a-z_0-9]+)\s*:/g)) fields.push(f[1]);
  const bad = fields.filter(isSecretName);
  if (bad.length) leakyStructs.push({ struct: s[2], fields: bad });
}
check('secret:no-credential-field-in-a-response-struct', leakyStructs.length === 0, leakyStructs);

// (2) Hand-built JSON payloads must not smuggle a value map through.
//     Acceptable expressions are a key list, a boolean, or metadata.
const leakyPayloads = [];
for (const m of beSrc.matchAll(/"([a-z_0-9]*)"\s*:\s*([^,\n}]+)/g)) {
  const key = m[1];
  if (!isSecretName(key)) continue;
  const expr = m[2].trim();
  const safeExpr = /\.keys\(\)/.test(expr)
    || /keys\s*[:=]/.test(expr)
    || /^(true|false|null|\d+|"[^"]*")$/.test(expr)
    || /_present|_configured|_len\b/.test(expr);
  if (!safeExpr) leakyPayloads.push({ key, expr: expr.slice(0, 80) });
}
check('secret:no-credential-value-in-a-payload', leakyPayloads.length === 0, leakyPayloads);

/* ------------------------------------------------- 3e. escaping strength */

// Findings from `duplicate-scan.js`: several core modules define an
// `escape_xml` that escapes quote characters, while two define an
// identically named helper that does NOT. Neither is wrong where it
// stands — but the NAME now means two things. Anyone who treats
// `escape_xml` as "the standard one" and uses it in an XML ATTRIBUTE
// position inherits the weaker variant and `"` survives into the
// attribute: a quote breakout.
//
// This rule does not merge the helpers — that is a human decision across
// eleven call sites and needs a compiler. It forces the NAME to carry
// the information, which is the part that can be checked:
//
//   escapes quotes  -> any name is fine
//   no quotes       -> the name must say so (`*_content`, `*_text`)
//
// So a text-node escaper can never again be picked up by someone who
// believes they are looking at an attribute escaper.

/** Everything before the test module: a helper duplicated inside a test
 *  suite is not a second implementation of anything. */
// Rust scanning primitives live in one place. `productionSection` used to
// be a local `slice(0, indexOf('#[cfg(test)]'))`, which hid 92-96% of five
// production files — see docs/verification/lib/rustsrc.js.
const { productionSection, fnBody } = require('./lib/rustsrc.js');
const { CANONICAL_BOUNDARIES, findShadowedBoundaries, findBoundaryHomes } = require('./lib/boundaries.js');

function readCoreFiles() {
  const out = [];
  const walk = (d) => {
    let entries;
    try { entries = fs.readdirSync(d, { withFileTypes: true }); } catch (_) { return; }
    for (const e of entries) {
      const p = path.join(d, e.name);
      if (e.isDirectory()) walk(p);
      else if (e.name.endsWith('.rs')) out.push(p);
    }
  };
  walk(path.join(ROOT, 'crates', 'core', 'src'));
  return out;
}

const misnamedEscapers = [];
for (const f of readCoreFiles()) {
  const src = productionSection(fs.readFileSync(f, 'utf8'));
  for (const m of src.matchAll(/fn (escape_xml[a-z_]*)\s*\([^)]*\)[^{;]*\{/g)) {
    const name = m[1];
    // Bound the body at its own closing brace. A fixed character window
    // also reads the NEXT function, so a content-only escaper sitting next
    // to an attribute escaper inherits `&quot;` from its neighbour and is
    // silently classified as strong. That is an under-detection — the
    // direction in which a gate looks green while it is not.
    const open = m.index + m[0].length - 1;
    let depth = 0;
    let end = -1;
    for (let i = open; i < src.length; i++) {
      const c = src[i];
      if (c === '{') depth++;
      else if (c === '}') {
        depth--;
        if (depth === 0) { end = i; break; }
      }
    }
    if (end < 0) continue;
    const body = src.slice(open, end + 1);
    // A one-line delegator inherits its callee's strength, so follow it.
    const deleg = body.match(/escape_xml_(content|text|attr)\s*\(/);
    let escapesQuotes = /&quot;|&apos;/.test(body);
    if (!escapesQuotes && deleg && /attr/.test(deleg[1])) escapesQuotes = true;
    if (escapesQuotes) continue;
    if (/(content|text)/.test(name)) continue;
    misnamedEscapers.push({ file: path.relative(ROOT, f).replace(/\\/g, '/'), name });
  }
}
check('escape:weak-escaper-must-say-so-in-its-name', misnamedEscapers.length === 0, misnamedEscapers);

/* ------------------------------------------- 3f. one boundary, not two */

// Rule (roadmap §2.2 / P3): a boundary helper has ONE implementation.
// A private re-implementation is not untidiness, it is a SECOND POLICY —
// and the copy is always the one that eventually drifts.
//
// The list of names, the forwarder test and the home-finding all live in
// lib/boundaries.js so the gate and boundary-probe.js cannot disagree.
// They did disagree: the probe's copy did not know about `plan`, so it
// counted a forwarder as a second implementation while the gate did not.

const coreFiles = readCoreFiles();
const readOne = (f) => fs.readFileSync(f, 'utf8');
const relOf = (f) => path.relative(ROOT, f).replace(/\\/g, '/');

const shadowedBoundaries = findShadowedBoundaries(coreFiles, readOne, relOf);
check('boundary:no-private-reimplementation', shadowedBoundaries.length === 0, shadowedBoundaries);

// How many substantial homes each canonical boundary has. Reported on
// every run so that shrinking a list (or losing a file entirely) is
// visible instead of silent.
const homeCounts = {};
for (const [name, filesIn] of findBoundaryHomes(coreFiles, readOne, relOf)) {
  homeCounts[name] = [...new Set(filesIn)];
}
check('boundary:every-canonical-rule-has-an-implementation',
  CANONICAL_BOUNDARIES.every((n) => (homeCounts[n] || []).length >= 1),
  { missing: CANONICAL_BOUNDARIES.filter((n) => !(homeCounts[n] || []).length) });

/* ------------------------------------------ 3h. atomic-write properties */

// One atomic write, four properties. Three private copies of
// `write_atomic` in tools.rs, edit.rs and worktree.rs each missed some of
// them, and the one they all missed is the dangerous one: `File::create`
// on a PREDICTABLE temp path follows a pre-planted symlink, so a write
// can be redirected outside the workspace (CWE-377 / CWE-59).
// `create_new(true)` fails instead of following.
//
// A forwarder is exempt — it inherits everything from its target. This
// check is about implementations, not about count; the count is
// `boundary:no-private-reimplementation`.
{
  const ATOMIC_NAMES = ['write_atomic', 'write_atomic_async', 'write_atomic_sync'];
  const weakTempCreate = [];
  const noSymlinkRefusal = [];
  const noDirFsync = [];

  for (const f of readCoreFiles()) {
    const rel = path.relative(ROOT, f).replace(/\\/g, '/');
    const code = productionSection(fs.readFileSync(f, 'utf8'))
      .replace(/\/\/[^\n]*/g, '')
      .replace(/\/\*[\s\S]*?\*\//g, '');

    for (const name of ATOMIC_NAMES) {
      const body = fnBody(code, name);
      if (body === null) continue;
      // A delegate carries the target's properties; do not judge it.
      if (/\b\w+::(?:write_atomic\w*)\s*\(/.test(body)) continue;

      const bare = /std::fs::File::create\s*\(|File::create\s*\(/.test(body);
      const createNew = /create_new\s*\(\s*true\s*\)/.test(body);
      if (bare && !createNew) weakTempCreate.push({ file: rel, name });
      // Accept a named helper as well as the inline form.
      // `reproducibility_v2::write_atomic_sync` refuses symlinks by calling
      // `refuse_symlink_target(path)?` and its doc already says
      // "symlink-safe"; a predicate that only recognised the inline form
      // reported a correct function as a violation. A helper whose NAME
      // carries the rule is the same discipline as `escape_xml_content`:
      // the name is allowed to be the evidence.
      const refusesSymlink = /symlink_metadata|is_symlink|refuse_symlink|symlink_refus/.test(body);
      if (!refusesSymlink) noSymlinkRefusal.push({ file: rel, name });
      if (!/fsync_dir|fsync|File::open\(&?parent/.test(body)) noDirFsync.push({ file: rel, name });
    }
  }

  check('atomic-write:temp-is-created-not-followed', weakTempCreate.length === 0, weakTempCreate);
  check('atomic-write:refuses-to-write-through-a-symlink', noSymlinkRefusal.length === 0, noSymlinkRefusal);
  check('atomic-write:fsyncs-the-parent-directory', noDirFsync.length === 0, noDirFsync);
}

/* --------------------------------- 3i. evidence before/after pairs */

// An attestation that reports "the workspace did not change" must be
// able to report the opposite. `agent_wiring_v2::build_attestation` used
// to do:
//
//   let ws_before = workspace_fingerprint(&workspace);   // taken AFTER the run
//   let ws_after  = ws_before.clone();
//
// Both fields landed in `workspace_before` / `workspace_after`, which
// `reproducibility_v2` documents as reproducibility INPUT fingerprints.
// The pair was identical by construction: the field could not detect the
// thing it appeared to detect. The desktop path in `main.rs` already did
// it correctly — pre-flight in one place, post-flight under an explicit
// `POST-FLIGHT` comment.
//
// Scoped so it does not cry wolf: `after = before.clone()` IS legitimate
// when it is a default that is later overwritten. So this flags only the
// case where `X_after` is assigned exactly once in the function and that
// assignment copies `X_before`.
{
  const clonedEvidence = [];
  for (const f of readCoreFiles()) {
    const rel = path.relative(ROOT, f).replace(/\\/g, '/');
    const code = productionSection(fs.readFileSync(f, 'utf8'))
      .replace(/\/\/[^\n]*/g, '')
      .replace(/\/\*[\s\S]*?\*\//g, '');

    for (const m of code.matchAll(/fn\s+(\w+)\s*\([^)]*\)[^{;]*\{/g)) {
      const open = m.index + m[0].length - 1;
      let depth = 0;
      let end = -1;
      for (let i = open; i < code.length; i++) {
        if (code[i] === '{') depth++;
        else if (code[i] === '}') { depth--; if (depth === 0) { end = i; break; } }
      }
      if (end < 0) continue;
      const body = code.slice(open, end + 1);

      // `<stem>_after` assigned from `<stem>_before`.
      const re = /let\s+(?:mut\s+)?(\w+)_after\s*(?::[^=]*)?=\s*\1_before\b[^;]*;/g;
      for (const a of body.matchAll(re)) {
        const stem = a[1];
        const afterVar = new RegExp('(?:let\\s+)?(?:mut\\s+)?' + stem + '_after\\b[^;]*=', 'g');
        const assignments = [...body.matchAll(afterVar)].length;
        if (assignments <= 1) {
          clonedEvidence.push({ file: rel, fn: m[1], field: `${stem}_after` });
        }
      }
    }
  }
  check('evidence:before-after-pair-can-differ', clonedEvidence.length === 0, clonedEvidence);
}

/* --------------------------------------------- 3g. cache invalidation */

// Roadmap P7: "Caching muss nach Workspace-/Branch-/File-Digest
// invalidiert werden."
//
// The flag that drives invalidation used to be
//   let t_file = call_file_path(&call).is_some();
// which answers "does this variant carry a `path` field". Seven variants
// that DO change the workspace carry no path and therefore never
// invalidated the result cache:
//
//   GitBranchCheckout  GitBranchCreate  GitReset  GitStage
//   GitCommit  RunCommand  RunTest
//
// `RunCommand` is arbitrary shell. `GitBranchCheckout` replaces the
// working tree. After either, a cached `ReadFile` was served from the
// previous state and rendered as live.
//
// It is now `touches_workspace(&call)`: fail-closed, an explicit
// read-only allowlist, so a new variant counts as mutating by default.
//
// This check pins the specific construct, not the general property — a
// general "all mutators invalidate" rule cannot be decided from the text
// alone, and a check that cannot be decided is a check that rots. What is
// decidable is that the wrong derivation has not come back.
{
  const agentSrc = productionSection(fs.readFileSync(path.join(ROOT, 'crates', 'core', 'src', 'agent.rs'), 'utf8'));
  // Strip comments so the explanation of the wrong form is not mistaken
  // for the wrong form.
  const agentCode = agentSrc.replace(/\/\/[^\n]*/g, '').replace(/\/\*[\s\S]*?\*\//g, '');
  const derivesFromPath = /t_file\s*=\s*call_file_path\s*\([^)]*\)\s*\.is_some\s*\(\s*\)/.test(agentCode)
    || /touches_file\s*:\s*call_file_path\s*\([^)]*\)\s*\.is_some\s*\(\s*\)/.test(agentCode);
  check('cache:invalidation-is-not-derived-from-a-path-field', !derivesFromPath,
    { note: 'see agent.rs::touches_workspace' });

  // And the fail-closed predicate must exist and be the thing that is used.
  check('cache:invalidation-predicate-is-fail-closed',
    /fn\s+touches_workspace\s*\([^)]*\)\s*->\s*bool\s*\{\s*!matches!\s*\(/s.test(agentCode),
    { note: 'must be `!matches!(read-only allowlist)` so a new variant counts as mutating' });
}

check('escape:weak-escaper-must-say-so-in-its-name', misnamedEscapers.length === 0, misnamedEscapers);

const stripped = css.replace(/\/\*[\s\S]*?\*\//g, '');
let depth = 0;
let min = 0;
for (const ch of stripped) {
  if (ch === '{') depth++;
  if (ch === '}') { depth--; if (depth < min) min = depth; }
}
const opens = (css.match(/\/\*/g) || []).length;
const closes = (css.match(/\*\//g) || []).length;
check('css:braces-balanced', depth === 0 && min === 0, { depth, min });
check('css:comments-balanced', opens === closes, { opens, closes });

/* ------------------------------------------------------------------ 5. CSP */

const inlineStyle = /style="/.test(html) || /style="/.test(js);
const inlineHandler = /\son[a-z]+="/.test(html);
const remoteAsset = /(src|href)=["']https?:\/\//.test(html)
  || /@import\s+url\(/.test(css)
  || /url\(\s*["']?https?:/.test(css);
const inlineEval = /eval\(|new Function\(/.test(js);
check('csp:no-inline-style-attribute', !inlineStyle);
check('csp:no-inline-event-handler', !inlineHandler);
check('csp:no-remote-asset', !remoteAsset);
check('csp:no-eval', !inlineEval);

const csp = (JSON.parse(conf).app.security.csp) || '';
check('csp:script-src-self', /script-src 'self'/.test(csp) && !/script-src[^;]*unsafe-eval/.test(csp));
check('csp:style-src-self', /style-src 'self'/.test(csp));
check('csp:updater-fail-closed', JSON.parse(conf).bundle.createUpdaterArtifacts === false);

/* ---------------------------------------------------------------- summary */

console.log(JSON.stringify({
  summary: true,
  ids: idCount,
  views: views.length,
  uiCommands: invoked.size,
  backendCommands: defined.size,
  registered: registered.size,
  failures,
}));
process.exit(failures === 0 ? 0 : 1);