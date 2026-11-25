// Self-test for the gates in ui-surface-check.js.
//
// A security gate that silently stops matching is worse than no gate: it
// reports green while the hole is open. This script builds a throwaway
// copy of the sources, injects synthetic violations one at a time, runs
// the REAL check over each copy, and asserts that every violation is
// actually caught — and that the untouched copy is clean.
//
// It never writes inside the repository.
//
// Run: node docs/verification/boundary-selftest.js

const fs = require('fs');
const os = require('os');
const path = require('path');
const { execFileSync } = require('child_process');

const repoRoot = path.join(__dirname, '..', '..');
const checkSrc = fs.readFileSync(path.join(__dirname, 'ui-surface-check.js'), 'utf8');
const realUi = path.join(repoRoot, 'apps', 'desktop', 'ui');
const realTauri = path.join(repoRoot, 'apps', 'desktop', 'src-tauri');
const beSource = fs.readFileSync(path.join(realTauri, 'src', 'main.rs'), 'utf8');
const realHtml = fs.readFileSync(path.join(realUi, 'ide.html'), 'utf8');
const realJs = fs.readFileSync(path.join(realUi, 'ide.js'), 'utf8');
const realCss = fs.readFileSync(path.join(realUi, 'ide.css'), 'utf8');
const realConf = fs.readFileSync(path.join(realTauri, 'tauri.conf.json'), 'utf8');

let failures = 0;
const dirs = [];

/** Materialise a full repo layout in a temp dir so the check runs
 *  unmodified, with `backend`/`html`/`core` overridable. */
function stage({ backend = beSource, html = realHtml, core = null } = {}) {
  const root = fs.mkdtempSync(path.join(os.tmpdir(), 'milo-gate-'));
  dirs.push(root);
  const ui = path.join(root, 'apps', 'desktop', 'ui');
  const tauriSrc = path.join(root, 'apps', 'desktop', 'src-tauri', 'src');
  fs.mkdirSync(ui, { recursive: true });
  fs.mkdirSync(tauriSrc, { recursive: true });
  fs.writeFileSync(path.join(ui, 'ide.html'), html);
  fs.writeFileSync(path.join(ui, 'ide.js'), realJs);
  fs.writeFileSync(path.join(ui, 'ide.css'), realCss);
  fs.writeFileSync(path.join(tauriSrc, 'main.rs'), backend);
  fs.writeFileSync(path.join(root, 'apps', 'desktop', 'src-tauri', 'tauri.conf.json'), realConf);
  // The escaping rule reads the core sources, so they need to exist in the
  // staged tree too.
  const coreSrcDir = path.join(root, 'crates', 'core', 'src');
  fs.mkdirSync(coreSrcDir, { recursive: true });
  // Always stage the complete core source tree. The `core` override used to
  // stage ONLY `memory.rs`, but ui-surface-check.js unconditionally reads
  // `agent.rs` (the cache-invalidation checks), so those cases crashed with
  // ENOENT before the assertion ran.
  //
  // The repository is live while this self-test runs: rustfmt and other
  // agents rename files. A single readdir+copy can list a file that is gone
  // by the time it is copied, so retry the copy until the snapshot is
  // complete. This retries staging, never an assertion.
  const liveDir = path.join(repoRoot, 'crates', 'core', 'src');
  let copied = false;
  for (let attempt = 0; attempt < 10 && !copied; attempt++) {
    for (const f of fs.readdirSync(coreSrcDir)) {
      fs.rmSync(path.join(coreSrcDir, f), { force: true });
    }
    let names;
    try {
      names = fs.readdirSync(liveDir).filter((f) => f.endsWith('.rs'));
    } catch (_) {
      continue;
    }
    // The gate reads agent.rs unconditionally; a snapshot without it dies
    // before any check is reported.
    if (!names.includes('agent.rs')) continue;
    let complete = true;
    for (const f of names) {
      try {
        fs.copyFileSync(path.join(liveDir, f), path.join(coreSrcDir, f));
      } catch (_) {
        complete = false;
        break;
      }
    }
    if (complete) {
      const staged = fs.readdirSync(coreSrcDir).filter((f) => f.endsWith('.rs'));
      copied =
        staged.length === names.length &&
        fs.existsSync(path.join(coreSrcDir, 'agent.rs'));
    }
  }
  if (!copied) {
    throw new Error('could not stage a complete snapshot of crates/core/src');
  }
  if (core !== null) {
    // Vary one file after the full snapshot, so the gate still has the
    // sources it reads unconditionally.
    fs.writeFileSync(path.join(coreSrcDir, 'memory.rs'), core);
  }
  // The check resolves its repo root from the env var, so it can be run
  // from anywhere — that is the whole point of the override.
  fs.writeFileSync(path.join(root, 'gate.js'), checkSrc);
  // The gate requires its Rust scanning primitives as `./lib/rustsrc.js`
  // — relative to the GATE FILE. Without this copy every staged run dies
  // at that require, and every check defined after it reports
  // `check-not-found` (the csp+escape rules were silently unverifiable).
  fs.cpSync(path.join(__dirname, 'lib'), path.join(root, 'lib'), { recursive: true });
  return root;
}

function runGate(root) {
  try {
    const out = execFileSync(process.execPath, [path.join(root, 'gate.js')], {
      encoding: 'utf8',
      env: { ...process.env, MILO_REPO_ROOT: root },
      // A self-test that can hang forever hides the failure it was meant to
      // report. A stuck child is a failed case, not a 600 s suite timeout.
      timeout: 120000,
    });
    return out;
  } catch (e) {
    return (e.stdout || '') + (e.stderr || '');
  }
}

function verdict(out, checkName) {
  const line = out.split('\n').find((l) => l.includes(`"check":"${checkName}"`));
  if (!line) return { found: false, ok: null };
  try { return { found: true, ok: JSON.parse(line).ok }; } catch (_) { return { found: false, ok: null }; }
}

function expect(name, root, checkName, shouldPass, note) {
  const v = verdict(runGate(root), checkName);
  const ok = v.found && v.ok === shouldPass;
  if (!ok) failures++;
  console.log(JSON.stringify({
    selftest: name,
    ok,
    expected: shouldPass ? 'pass' : 'fail',
    got: v.found ? (v.ok ? 'pass' : 'fail') : 'check-not-found',
    note: note || null,
  }));
}

// ---------------------------------------------------------------- cases

// 0. The untouched sources must be clean. If this fails, the gate itself
//    or the product drifted; every later result is meaningless.
expect('baseline-clean-source', stage(), 'boundary:workspace-paths-go-through-safe-join', true,
  'the real source must pass');
expect('baseline-registration-clean', stage(), 'ipc:no-unreachable-command-definitions', true,
  'the real source must pass');

// 1. Workspace-relative path joined without the boundary helper.
expect('workspace-path-without-safe-join', stage({ backend: beSource + `

#[derive(Deserialize)]
struct ProbeArgs {
    chat_id: ChatId,
    path: String,
}

#[tauri::command]
async fn probe_unsafe_join(state: State<'_, AppState>, args: ProbeArgs) -> Result<(), String> {
    let workspace = workspace_for(&state, args.chat_id).await.map_err(|e| e.to_string())?;
    let full = workspace.join(&args.path);
    let _ = tokio::fs::read_to_string(&full).await;
    Ok(())
}
` }), 'boundary:workspace-paths-go-through-safe-join', false,
  'workspace-relative path joined without safe_join must be caught');

// 2. Same violation hidden behind a SINGLE-LINE args struct. This is the
//    regression that motivated the field regex fix: a `^\s*` anchor
//    silently drops every field after the first on one line, and a gate
//    that under-detects looks identical to a gate that passes.
expect('single-line-args-struct-is-traced', stage({ backend: beSource + `

#[derive(Deserialize)]
struct ProbeFlat { chat_id: ChatId, path: String }

#[tauri::command]
async fn probe_flat(state: State<'_, AppState>, args: ProbeFlat) -> Result<(), String> {
    let workspace = workspace_for(&state, args.chat_id).await.map_err(|e| e.to_string())?;
    let _ = workspace.join(&args.path);
    Ok(())
}
` }), 'boundary:workspace-paths-go-through-safe-join', false,
  'a single-line args struct must not be skipped');

// 3. Absolute path read with no named validator.
expect('absolute-path-without-validator', stage({ backend: beSource + `

#[derive(Deserialize)]
struct ProbeAbsArgs {
    path: String,
}

#[tauri::command]
async fn probe_absolute(args: ProbeAbsArgs) -> Result<(), String> {
    let _ = tokio::fs::read_to_string(&args.path).await;
    Ok(())
}
` }), 'boundary:absolute-paths-are-validated', false,
  'an absolute path with no named validator must be caught');

// 4. A command nobody can reach.
expect('unreachable-command-definition', stage({ backend: beSource + `

#[tauri::command]
async fn probe_unregistered() -> Result<(), String> { Ok(()) }
` }), 'ipc:no-unreachable-command-definitions', false,
  'a command nobody can invoke must be caught');

// 5. Inline style attribute (the CSP class).
expect('inline-style-attribute', stage({ html: realHtml.replace('</body>', '<div style="color:red"></div></body>') }),
  'csp:no-inline-style-attribute', false,
  'style-src \'self\' forbids inline style attributes');

// 6. Duplicate id in the markup.
expect('duplicate-html-id', stage({ html: realHtml.replace('id="shell"', 'id="shell" id="shell"') }),
  'html:no-duplicate-ids', false,
  'duplicate ids make every id lookup ambiguous');

// 7. Credential VALUES smuggled into a response struct.
expect('credential-field-in-response-struct', stage({ backend: beSource + `

#[derive(Serialize)]
struct LeakyOut {
    name: String,
    api_key: String,
}
` }), 'secret:no-credential-field-in-a-response-struct', false,
  'a Serialize struct carrying a credential reaches the UI verbatim');

// 8. The MCP env map copied into a JSON payload — the realistic version:
//    `ServerConfig::env` holds values, while `connect_status`
//    deliberately exports only `.keys()`.
expect('credential-value-in-payload', stage({ backend: beSource + `

#[tauri::command]
async fn probe_leak() -> Result<String, String> {
    let leaked = serde_json::json!({
        "env": some_cfg.env.clone()
    });
    Ok(leaked.to_string())
}
` }), 'secret:no-credential-value-in-a-payload', false,
  'exporting env VALUES instead of key names leaks credentials');

// 9. NEGATIVE CONTROL: exporting only the key NAMES must stay green. A
//    rule with no green case is indistinguishable from a broken rule.
expect('credential-key-names-stay-allowed', stage({ backend: beSource + `

#[tauri::command]
async fn probe_keys_only() -> Result<String, String> {
    let ok = serde_json::json!({
        "env_keys": some_cfg.env.keys().collect::<Vec<String>>()
    });
    Ok(ok.to_string())
}
` }), 'secret:no-credential-value-in-a-payload', true,
  'naming the keys is exactly what the operator needs');

// 10. NEGATIVE CONTROL: metadata ABOUT a secret is not a secret.
expect('secret-metadata-stays-allowed', stage({ backend: beSource + `

#[derive(Serialize)]
struct SafeOut {
    exists: bool,
    min_password_len: usize,
    key_present: bool,
    key_env: Option<&'static str>,
}
` }), 'secret:no-credential-field-in-a-response-struct', true,
  'length/presence/variable-NAME metadata must not be flagged');

// 11. A content-only escaper hiding behind a generic name. This is the
//     real hazard the rule was written for: six modules define
//     `escape_xml` that DOES escape quotes, so a maintainer reading
//     "escape_xml" reasonably assumes the attribute-grade variant and
//     gets a quote breakout instead.
{
  const coreSrc = fs.readFileSync(path.join(repoRoot, 'crates', 'core', 'src', 'memory.rs'), 'utf8');
  const withWeakAlias = coreSrc.replace(
    'fn escape_xml_content(s: &str) -> String {',
    'fn escape_xml(s: &str) -> String {\n    let _ = s;\n    String::new()\n}\n\nfn escape_xml_content(s: &str) -> String {'
  );
  expect('weak-escaper-behind-a-generic-name', stage({ backend: beSource, core: withWeakAlias }),
    'escape:weak-escaper-must-say-so-in-its-name', false,
    'a content-only escaper named like the attribute-grade one is the injection trap');

  // NEGATIVE CONTROL: the same body under a name that states its
  // strength must stay green.
  expect('weak-escaper-with-an-honest-name', stage({ backend: beSource, core: coreSrc }),
    'escape:weak-escaper-must-say-so-in-its-name', true,
    'escape_xml_content says what it is');
}

// 12. A SECOND substantial `validate_rel_path` — the rule is "one
//     boundary, one implementation". This is the regression the
//     `validate_rel_path` family actually produced: `invariants.rs`,
//     `plan.rs` and `task_graph.rs` each carried one, and the probe and
//     the gate disagreed about whether a forwarder counted.
{
  const root = stage();
  const dup = path.join(root, 'crates', 'core', 'src', 'zz_duplicate_boundary.rs');
  fs.writeFileSync(dup, 'pub fn validate_rel_path(p: &str) -> Result<(), &\'static str> {\n    if p.is_empty() {\n        return Err("empty path");\n    }\n    Ok(())\n}\n');
  expect('second-substantial-validate_rel_path', root,
    'boundary:no-private-reimplementation', false,
    'two substantial copies of one rule = two policies');
}

// 13. NEGATIVE CONTROL for the same rule: a forwarder is the FIX, not the
//     violation. `plan::` is deliberately NOT in any hardcoded module list
//     — the forwarder test matches any module, because the module that
//     happens to be canonical changed three times while this rule was
//     being written.
{
  const root = stage();
  const fwd = path.join(root, 'crates', 'core', 'src', 'zz_forwarder.rs');
  fs.writeFileSync(fwd, 'fn validate_rel_path(p: &str) -> Result<(), &\'static str> {\n    crate::plan::validate_rel_path(p)\n}\n');
  expect('forwarder-is-not-a-violation', root,
    'boundary:no-private-reimplementation', true,
    'a thin forwarder must not be counted as a second implementation');
}

// 14. A canonical rule that has lost its implementation must be reported,
//     not silently absent. Guards against the list rotting upward: someone
//     renames the function and the rule quietly stops policing anything.
{
  const root = stage();
  const planSrc = path.join(root, 'crates', 'core', 'src', 'plan.rs');
  const emptied = fs.readFileSync(planSrc, 'utf8').replace(
    /pub fn validate_rel_path\([^)]*\)[^{]*\{[\s\S]*?\n\}/,
    'pub fn validate_rel_path(p: &str) -> Result<(), &\'static str> {\n    crate::task_graph::validate_rel_path(p)\n}'
  );
  fs.writeFileSync(planSrc, emptied);
  const fwd = path.join(root, 'crates', 'core', 'src', 'zz_forwarder.rs');
  fs.writeFileSync(fwd, 'fn validate_rel_path(p: &str) -> Result<(), &\'static str> {\n    crate::plan::validate_rel_path(p)\n}\n');
  // Both remaining copies forward, so NO substantial implementation is
  // left anywhere — the rule has nothing to police.
  expect('canonical-rule-with-no-implementation', root,
    'boundary:every-canonical-rule-has-an-implementation', false,
    'every canonical rule must still have exactly one real implementation');
}

// 15. The result-cache invalidation flag derived from "does this variant
//     carry a `path` field". Seven workspace-mutating variants
//     (GitBranchCheckout, GitReset, RunCommand, …) carry no path, so a
//     cached read was served from the previous state after a branch
//     checkout — roadmap P7's exact hazard.
{
  const root = stage();
  const agentPath = path.join(root, 'crates', 'core', 'src', 'agent.rs');
  const agent = fs.readFileSync(agentPath, 'utf8');
  fs.writeFileSync(agentPath, agent.replace(
    'let t_file = touches_workspace(&call);',
    'let t_file = call_file_path(&call).is_some();'
  ));
  expect('cache-invalidation-derived-from-a-path-field', root,
    'cache:invalidation-is-not-derived-from-a-path-field', false,
    'a path field is not the same question as "can this change the workspace"');
}

// 16. NEGATIVE CONTROL: a comment naming the wrong form is not the wrong
//     form. `agent.rs` explains the bug in prose, and a naive check reads
//     that explanation as the defect.
{
  const root = stage();
  const agentPath = path.join(root, 'crates', 'core', 'src', 'agent.rs');
  const agent = fs.readFileSync(agentPath, 'utf8');
  fs.writeFileSync(agentPath, agent.replace(
    '/// let t_file = call_file_path(&call).is_some();',
    '// a prose mention of call_file_path(&call).is_some() must not trip the gate'
  ));
  expect('prose-about-the-wrong-form-is-not-the-wrong-form', root,
    'cache:invalidation-is-not-derived-from-a-path-field', true,
    'the gate must ignore comments');
}

// 17. A tag named inside an HTML COMMENT must not be parsed as markup.
//     `ide.html` explains in prose that the stylesheet must be a real file
//     "rather than a <style> element the module injects". That sentence
//     was parsed as an open `<style>`, which never closed, and `html` and
//     `head` beneath it were reported unclosed as well — the gate
//     declared a correct file malformed.
{
  const withComment = realHtml.replace(
    '</head>',
    '  <!-- prefer a real file over a <style> element the module injects -->\n</head>'
  );
  expect('tag-named-inside-a-comment-is-not-markup', stage({ html: withComment }),
    'html:tags-balanced', true,
    'prose in a comment must not unbalance the document');
}

// 18. NEGATIVE CONTROL for the same rule: a genuinely unclosed element
//     outside any comment must still be caught. Without this the fix above
//     would also silence the check it was repairing.
{
  const broken = realHtml.replace('</body>', '');
  expect('genuinely-unclosed-element-is-still-caught', stage({ html: broken }),
    'html:tags-balanced', false,
    'stripping comments must not disarm the balance check');
}

// 19. An atomic write whose temp file is created with `File::create` on a
//     predictable path. That follows a pre-planted symlink, so the write
//     can be redirected outside the workspace (CWE-377 / CWE-59).
{
  const root = stage();
  const p = path.join(root, 'crates', 'core', 'src', 'zz_weak_atomic.rs');
  fs.writeFileSync(p, 'fn write_atomic(path: &Path, bytes: &[u8]) -> anyhow::Result<()> {\n    let tmp = path.with_extension("json.tmp");\n    std::fs::File::create(&tmp)?;\n    Ok(())\n}\n');
  expect('atomic-write-follows-a-symlink-at-a-predictable-temp', root,
    'atomic-write:temp-is-created-not-followed', false,
    'File::create on a predictable temp path follows a planted symlink');
}

// 20. NEGATIVE CONTROL: refusal by a NAMED HELPER counts. The predicate
//     originally only recognised the inline `symlink_metadata` form and
//     reported `reproducibility_v2::write_atomic_sync` — which refuses via
//     `refuse_symlink_target(path)?` and is documented as symlink-safe —
//     as a violation. A helper whose name carries the rule is evidence.
{
  const root = stage();
  const p = path.join(root, 'crates', 'core', 'src', 'zz_helper_atomic.rs');
  fs.writeFileSync(p, 'fn write_atomic(path: &Path, bytes: &[u8]) -> anyhow::Result<()> {\n    refuse_symlink_target(path)?;\n    let mut o = std::fs::OpenOptions::new();\n    o.create_new(true).write(true);\n    fsync_dir(path.parent().unwrap())?;\n    Ok(())\n}\n');
  expect('symlink-refusal-by-named-helper-counts', root,
    'atomic-write:refuses-to-write-through-a-symlink', true,
    'the name carries the rule, exactly like escape_xml_content');
}

// 21. NEGATIVE CONTROL: a delegate is exempt from the property checks. It
//     carries everything from its target, so judging it would demand
//     properties it has no reason to spell out.
{
  const root = stage();
  const p = path.join(root, 'crates', 'core', 'src', 'zz_delegate_atomic.rs');
  fs.writeFileSync(p, 'async fn write_atomic(path: &Path, content: &[u8]) -> anyhow::Result<()> {\n    crate::checkpoint::write_atomic(path, content).await\n}\n');
  expect('atomic-write-delegate-is-exempt', root,
    'atomic-write:refuses-to-write-through-a-symlink', true,
    'a forwarder inherits its target\'s properties');
}

// 22. An attestation whose `after` is a copy of its `before`. The field
//     looks like evidence that the workspace did not change and is
//     structurally incapable of saying otherwise.
{
  const root = stage();
  const p = path.join(root, 'crates', 'core', 'src', 'zz_evidence.rs');
  fs.writeFileSync(p, 'fn build_attestation(ws: &Path) -> String {\n    let ws_before = fingerprint(ws);\n    let ws_after = ws_before.clone();\n    format!("{ws_before}{ws_after}")\n}\n');
  expect('attestation-after-is-a-copy-of-before', root,
    'evidence:before-after-pair-can-differ', false,
    'a before/after pair that cannot differ is not evidence of change');
}

// 23. NEGATIVE CONTROL: `after = before.clone()` as a default that IS
//     later overwritten is legitimate. Flagging it would make the check
//     unusable, and an unusable check gets switched off.
{
  const root = stage();
  const p = path.join(root, 'crates', 'core', 'src', 'zz_evidence_default.rs');
  fs.writeFileSync(p, 'fn build_attestation(ws: &Path, measured: bool) -> String {\n    let ws_before = fingerprint(ws);\n    let ws_after = ws_before.clone();\n    if measured { ws_after = fingerprint(ws); }\n    format!("{ws_before}{ws_after}")\n}\n');
  expect('attestation-default-then-measured', root,
    'evidence:before-after-pair-can-differ', true,
    'a default that is later overwritten is the correct pattern');
}

// ------------------------------------------------------------- cleanup
for (const d of dirs) fs.rmSync(d, { recursive: true, force: true });

console.log(JSON.stringify({ summary: true, selftests: 26, failures }));
process.exit(failures === 0 ? 0 : 1);