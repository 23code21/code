// Which backend commands does the SHIPPED frontend actually call?
//
// The command-registry gate proves the Rust side is internally honest:
// every `#[tauri::command]` is registered, every registry entry has a
// dispatch arm, every real command has a caption. It says nothing about
// the other end.
//
// This closes that gap. A command can be defined, registered, have an
// arm, have a caption, and still have no element in the UI that calls
// it — the IPC-level version of the same shape as a button that does
// nothing. It runs against the project's own rule that a command should
// be "a button in the view it belongs to".
//
// It resolves the module graph the way a browser does: start from the
// canonical document, follow its `<script src>`, then follow static
// `import ... from './x.js'`. `app.js` is deliberately NOT loaded —
// `index.html` says so — so its 29 `invoke` calls are not coverage,
// which is exactly why grepping the whole directory would overstate the
// result.
//
// SURVEY, exit 0. "Should this command exist?" is a human decision.
//
// Run: node docs/verification/ui-command-reachability.js

const fs = require('fs');
const path = require('path');

const ROOT = process.env.MILO_REPO_ROOT
  ? path.resolve(process.env.MILO_REPO_ROOT)
  : path.join(__dirname, '..', '..');

const UI = path.join(ROOT, 'apps', 'desktop', 'ui');
const MAIN_RS = path.join(ROOT, 'apps', 'desktop', 'src-tauri', 'src', 'main.rs');

// ---- the shipped module graph -------------------------------------------
const entryHtml = fs.readFileSync(path.join(UI, 'ide.html'), 'utf8');
const entryScripts = [...entryHtml.matchAll(/<script[^>]*src="([^"]+)"/g)].map((m) => m[1]);

const loaded = new Set();
const queue = entryScripts.map((s) => path.join(UI, s));
while (queue.length) {
  const f = queue.pop();
  if (loaded.has(f) || !fs.existsSync(f)) continue;
  loaded.add(f);
  const src = fs.readFileSync(f, 'utf8');
  // Static relative imports only — a dynamic import() is dynamic by
  // definition and cannot be resolved from text.
  for (const m of src.matchAll(/\bfrom\s+['"](\.\/[^'"]+\.js)['"]/g)) {
    queue.push(path.resolve(path.dirname(f), m[1]));
  }
}

// ---- commands the loaded modules invoke ----------------------------------
const invoked = new Map();
for (const f of loaded) {
  const lines = fs.readFileSync(f, 'utf8').split('\n');
  lines.forEach((line, i) => {
    for (const m of line.matchAll(/invoke\(\s*['"`]([a-z_0-9]+)['"`]/g)) {
      if (!invoked.has(m[1])) invoked.set(m[1], { file: path.basename(f), line: i + 1 });
    }
  });
}

// A command name invoked through a variable would be invisible here.
// Measured rather than assumed: `invoke(` followed by an identifier
// appears zero times in the loaded modules, so a literal scan is sound
// today. If that stops being true this tool must be revisited, which is
// why the count is printed.
const dynamicInvoke = [...loaded].reduce((n, f) => {
  const src = fs.readFileSync(f, 'utf8');
  return n + (src.match(/invoke\(\s*[a-z_$][A-Za-z0-9_$]*\s*[,)]/g) || []).length;
}, 0);

// ---- the backend commands ------------------------------------------------
const mainRs = fs.readFileSync(MAIN_RS, 'utf8');
const commands = [...mainRs.matchAll(/#\[tauri::command[^\]]*\]\s*(?:pub\s+)?(?:async\s+)?fn\s+([a-z_0-9]+)/g)]
  .map((m) => m[1]);

// ---- an acknowledgement in the UI counts as honest -----------------------
// `lsp_diagnostics` appears in ide.js only in a comment saying it is
// deliberately not probed on file open. That is a documented decision,
// not a gap.
function acknowledged(name) {
  for (const f of loaded) {
    const lines = fs.readFileSync(f, 'utf8').split('\n');
    for (let i = 0; i < lines.length; i++) {
      if (!lines[i].includes(name)) continue;
      const window = lines.slice(Math.max(0, i - 6), i + 6).join('\n');
      if (/(NOT probed|not probed|not called|deliberately|intentionally|reserved|available but|exists and works)/i.test(window)) {
        return { file: path.basename(f), line: i + 1 };
      }
    }
  }
  return null;
}

const uncovered = [];
const acknowledgedList = [];
const deadApi = [];

// "No caller in the UI" is only half the question. A command can also be
// unreachable from the other side: not named by any other Rust command and
// not present in the slash-command registry. Those two facts together
// make it a dead API surface — nothing can reach it in either direction.
//
// WHERE THE SLASH TABLE COMES FROM
// -------------------------------
// It used to be scraped out of `STUB_COMMANDS` / `REAL_COMMANDS` in main.rs.
// Both literals were deleted when the registry moved into `milo-core`, so
// this scrape quietly matched the empty string forever after. Nothing in the
// output changed visibly: `slashRegistry` was simply `false` for every
// command, so a command reachable only through the slash registry would have
// been reported dead while the gate still printed a confident summary.
//
// That is the worst shape a gate bug can take — silent, and it produces a
// verdict rather than a crash. So two things are pinned here:
//
//   1. the table is read from the single canonical source, and
//   2. an empty parse is a FAILURE, asserted below, not an empty set.
//
// The comparison is also corrected in kind, not just in source. The old test
// was `registryBlock.includes('"' + name + '"')` — a bare IPC function name
// against a slash token. `pusherror` was being compared with `/approve`. That
// matched only by coincidence, so the field was largely vacuous even when the
// literal was still there. Slash tokens carry their leading slash, which is
// what makes `/diff` and `diff_ipc` distinguishable at all.
const registryRs = fs.readFileSync(
  path.join(ROOT, 'crates', 'core', 'src', 'command_registry.rs'), 'utf8');
const slashTokens = new Map(); // "/diff" -> "Diff"
// Anchored on the leading slash on purpose. A bare `"/([A-Za-z0-9_-]+)"`
// would also match the Section labels a few lines up
// (`Self::Session => "Session"` has no slash, but a future
// non-token string would slip in), and a token without its slash is
// exactly the thing that made the old comparison vacuous.
for (const m of registryRs.matchAll(/Self::([A-Za-z0-9]+)\s*=>\s*"(\/[A-Za-z0-9_:-]+)"/g)) {
  slashTokens.set(m[2], m[1]);
}
// `/help` is a sentinel, not a guess: it is the one token the registry has
// always carried, so if it is missing the SCRAPE is broken rather than the
// registry being empty. See the problems[] push at the bottom.
function rustSideCaller(name) {
  return new RegExp('::' + name + '\\s*\\(').test(mainRs);
}
function inSlashRegistry(name) {
  return [...slashTokens.keys()].some((t) => t.slice(1) === name);
}

for (const c of commands) {
  if (invoked.has(c)) continue;
  const ack = acknowledged(c);
  if (ack) { acknowledgedList.push({ command: c, ...ack }); continue; }
  const entry = { command: c, rustCaller: rustSideCaller(c), slashRegistry: inSlashRegistry(c) };
  if (!entry.rustCaller && !entry.slashRegistry) deadApi.push(entry);
  else uncovered.push(entry);
}

// ============================================================================
// THE REVIEWED ALLOWLIST
// ============================================================================
//
// A dead IPC is a backend capability with no caller anywhere: not the UI,
// not another command, not the slash registry. It is worse than absent,
// because anyone counting implemented surfaces overcounts what the product
// can actually do, and nobody notices until a user asks for the feature.
//
// The previous version of this script printed that set and exited 0,
// forever. A survey nobody acts on is a dead gate wearing a gate's clothes.
// This allowlist is the acted-on half: every entry is a decision a human
// made, the reason is recorded, and the gate now FAILS on any dead command
// that is not on the list.
//
// Removing an entry is the normal outcome — wire the command or delete it.
// Adding one means writing the reason, which is the thing the next reader
// needs in order to disagree.
//
// `decision` is one of:
//   * `feature`   — a complete capability with no product surface yet.
//     Wiring it is a product decision, not a bug fix.
//   * `redundant` — the same fact already reaches the UI through another
//     command; the duplicate is kept for a caller that does not exist.
//   * `internal`  — deliberately not part of the user-facing surface.
const DEAD_API_DECISIONS = {
  ide_load_policy: {
    decision: 'feature',
    since: 'registry-pass-2026-10-18',
    why: 'the Security view renders the ACTIVE policy from ide_snapshot, but ' +
         'no surface loads one from disk, so loading is unreachable',
  },
  is_running: {
    decision: 'redundant',
    since: 'registry-pass-2026-10-18',
    why: 'chat_running(chatId) is what the UI polls; is_running cannot say ' +
         'WHICH chat is running, which is the only useful answer now that a ' +
         'run belongs to a project rather than to the window',
  },
  tts_available: {
    decision: 'redundant',
    since: 'registry-pass-2026-10-18',
    why: 'voice_status already returns {output, input, input_note}, which is ' +
         'strictly more than a bare boolean and is what the chips read',
  },
  mcp_tools: {
    decision: 'redundant',
    since: 'registry-pass-2026-10-18',
    why: 'connect_status returns the tool list with totals and truncation ' +
         'flags; mcp_tools is the same data without the context the Tools ' +
         'view needs to render it honestly',
  },
  get_provider: {
    decision: 'redundant',
    since: 'registry-pass-2026-10-18',
    why: 'model_catalog is the single provider truth the Models view and the ' +
         'chip render from, and provider-changed refreshes it; a second ' +
         'provider readout could disagree with the first',
  },
  pty_list: {
    decision: 'internal',
    since: 'registry-pass-2026-10-18',
    why: 'the /agents arm reads the manager directly; the IPC registration is ' +
         'kept for a future terminal switcher, and it is the one entry whose ' +
         'every row carries chat_id',
  },
};

/**
 * Two directions, because a one-sided allowlist is just a list.
 *
 * A dead command with no entry is an unrecorded decision. An entry for a
 * command that now HAS a caller is stale: it would exempt nothing while
 * still reading as a reviewed decision, and the next person would trust it.
 */
function evaluateDeadness(deadApi) {
  const problems = [];
  for (const d of deadApi) {
    const decision = DEAD_API_DECISIONS[d.command];
    if (!decision) {
      problems.push({
        command: d.command,
        problem: 'new dead IPC with no recorded decision',
        fix: 'wire it, delete it, or add it to DEAD_API_DECISIONS with a reason',
      });
      continue;
    }
    if (!decision.why || decision.why.length < 40) {
      problems.push({
        command: d.command,
        problem: 'allowlist entry carries no real reason',
        fix: 'a reason under 40 characters just restates the command name',
      });
    }
  }
  const deadNames = new Set(deadApi.map((d) => d.command));
  for (const name of Object.keys(DEAD_API_DECISIONS)) {
    if (!deadNames.has(name)) {
      problems.push({
        command: name,
        problem: 'allowlist entry is stale: this command has a caller again',
        fix: 'remove the entry; keeping it hides the next regression',
      });
    }
  }
  return problems;
}

console.log(JSON.stringify({
  check: 'ui:every-backend-command-has-a-caller',
  note: 'GATE - a dead IPC must be wired, deleted, or carry a recorded decision',
  entryScripts,
  modulesLoaded: [...loaded].map((f) => path.basename(f)).sort(),
  backendCommands: commands.length,
  invokedByUI: invoked.size,
  acknowledgedInUI: acknowledgedList.length,
  noUiCallerButReachableFromRust: uncovered.length,
  slashTokensParsed: slashTokens.size,
  deadApiNoCallerAtAll: deadApi.length,
  deadApiDecisionsRecorded: deadApi.filter((d) => DEAD_API_DECISIONS[d.command]).length,
  dynamicInvokeCalls: dynamicInvoke,
}));

if (deadApi.length) {
  console.log('\nDEAD API - no caller from the UI, from another command, or from the slash registry:');
  for (const d of deadApi) {
    const dec = DEAD_API_DECISIONS[d.command];
    console.log(dec
      ? `  ${d.command}  [${dec.decision}]  ${dec.why}`
      : `  ${d.command}  *** NO RECORDED DECISION - gate failure ***`);
  }
}
if (uncovered.length) {
  console.log('\nno caller in the UI, but reachable from Rust:');
  for (const u of uncovered) {
    console.log(`  ${u.command}  (rust caller: ${u.rustCaller}, slash registry: ${u.slashRegistry})`);
  }
}
if (acknowledgedList.length) {
  console.log('\nno caller, but the UI documents the decision:');
  for (const a of acknowledgedList) {
    console.log(`  ${a.command}  (${a.file}:${a.line})`);
  }
}

console.log('\n  not loaded by any entry point (deliberate, per index.html): app.js, style.css');

const problems = evaluateDeadness(deadApi);

// The failure mode this line exists to prevent: the slash table is read by
// scraping, and a scrape that silently matches nothing leaves the set empty
// rather than absent. An empty set then looks exactly like "no command is
// reachable through the registry" — a confident verdict built on a table
// that was never read. That is how the deleted STUB_COMMANDS literal went
// unnoticed here. Assert the parse instead of trusting it.
if (!slashTokens.has('/help') || slashTokens.size === 0) {
  problems.push({
    command: '(registry scrape)',
    problem: 'the slash-token table did not parse out of command_registry.rs',
    fix: 'the gate would report every slash-reachable command as dead; fix the ' +
         'scrape before trusting the dead-API list',
    tokensFound: slashTokens.size,
  });
}
for (const p of problems) console.log(JSON.stringify({ check: 'ui:dead-api-decision', ok: false, ...p }));
console.log(JSON.stringify({ summary: true, deadApi: deadApi.length, problems: problems.length }));
process.exit(problems.length === 0 ? 0 : 1);
