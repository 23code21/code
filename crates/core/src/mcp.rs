// Milo — Local-first coding agent.
// Copyright (c) Milo. All rights reserved.
//
// Model Context Protocol client. Spawns external MCP servers over stdio,
// lists their tools, and routes tool calls back to the right server.
//
// HARDENING (this revision):
//   * FIXED (security, critical): `read_loop` used
//     `AsyncBufReadExt::read_line`, which reads the ENTIRE line into
//     a `String` before the length check runs. A hostile or hung
//     server that emits bytes without a newline drove the client
//     into an unbounded allocation and eventually OOM. The check
//     `if line.len() > MAX_LINE_BYTES` never fired because the
//     allocation had already happened. The reader is now
//     `read_bounded_line`, which uses `fill_buf`/`consume` to
//     accumulate at most `MAX_LINE_BYTES` bytes and then drains the
//     rest of an oversized line without ever growing the buffer.
//   * FIXED (correctness, high severity): `McpSession::call` inserted
//     the pending sender and then wrote to stdin. If the write
//     failed (broken pipe, closed stdin, IO error), the function
//     returned early and left the entry in the `pending` map. Every
//     subsequent call leaked one entry. The write path now removes
//     the pending entry on any error before returning.
//   * FIXED (security, high severity): the MCP subprocess inherited
//     the entire parent environment. A hostile or accidental
//     `LD_PRELOAD`/`NODE_OPTIONS`/`PYTHONSTARTUP` in the parent
//     process would hijack every spawned server. The spawn path now
//     strips the loader-hijack variables from the inherited
//     environment AND refuses to apply them from the config,
//     logging a warning for every refused key.
//   * FIXED (bounds): `McpConfig::load` read the entire config file
//     with `tokio::fs::read` before checking anything. A 10 GiB
//     `.mcp.json` would OOM. The loader now stats the file first and
//     refuses anything over `MAX_CONFIG_BYTES`.
//   * FIXED (bounds): `McpConfig::load` accepted a config with an
//     unbounded number of servers, args, and env entries. All three
//     are now capped by `MAX_SERVERS`, `MAX_ARGS`, and `MAX_ENV_KEYS`.
//   * FIXED (bounds): `McpManager::call` concatenated every content
//     chunk returned by the server into one `String` with no cap. A
//     hostile server could return a multi-megabyte result that the
//     caller would then pass to the model. The result is now capped
//     at `MAX_TOOL_RESULT_BYTES`.
//   * FIXED (bounds): outgoing JSON-RPC envelopes were unbounded. A
//     caller could pass a multi-megabyte `args` object that would be
//     serialized and written to the child's stdin. The envelope is
//     now capped at `MAX_CALL_BYTES`.
//   * HARDENED: `read_loop` now emits a distinct warning for
//     oversized lines vs. non-UTF-8 lines vs. invalid JSON, so an
//     operator can tell the failure modes apart.
//   * HARDENED: `read_loop` uses `Vec<u8>` internally and validates
//     UTF-8 explicitly, avoiding `read_line`'s implicit UTF-8
//     requirement.
//   * B15: the kill switch is checked at the top of every operation
//     that spawns a subprocess or sends a request. `shutdown_all`
//     is intentionally left unblocked: the emergency-exit path must
//     always be available.

use anyhow::{anyhow, Context, Result};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::process::Stdio;
use std::sync::Arc;
use std::time::{Duration, Instant};
use tokio::io::{AsyncBufRead, AsyncBufReadExt, AsyncWriteExt, BufReader};
use tokio::process::{Child, ChildStdin};
use tokio::sync::{oneshot, Mutex};

use crate::kill_switch;

// ============================================================================
// CONSTANTS
// ============================================================================

const INITIALIZE_TIMEOUT: Duration = Duration::from_secs(10);
const CALL_TIMEOUT: Duration = Duration::from_secs(30);
const TOOLS_CACHE_TTL: Duration = Duration::from_secs(60);

/// Maximum size of a single line read from a server's stdout.
const MAX_LINE_BYTES: usize = 16 * 1024 * 1024;

/// Maximum size of an MCP config file on disk.
const MAX_CONFIG_BYTES: u64 = 1024 * 1024;

/// Maximum number of servers in a single config.
const MAX_SERVERS: usize = 64;

/// Maximum number of arguments in one server config.
const MAX_ARGS: usize = 256;

/// Maximum length of a single argument.
const MAX_ARGV_ENTRY_BYTES: usize = 16 * 1024;

/// Maximum length of the command field.
const MAX_COMMAND_LEN: usize = 4 * 1024;

/// Maximum number of env vars per server config.
const MAX_ENV_KEYS: usize = 128;

/// Maximum length of an env key.
const MAX_ENV_KEY_LEN: usize = 256;

/// Maximum length of an env value.
const MAX_ENV_VALUE_BYTES: usize = 8 * 1024;

/// Maximum size of a single outgoing JSON-RPC envelope.
const MAX_CALL_BYTES: usize = 4 * 1024 * 1024;

/// Maximum size of a tool result returned to the caller.
const MAX_TOOL_RESULT_BYTES: usize = 4 * 1024 * 1024;

/// Environment variables that are stripped from every MCP subprocess.
///
/// These are the classic loader / interpreter hijacks. A parent
/// process that has them set (e.g. by a shell profile, a debugger, or
/// a previous tool) would otherwise silently propagate them into every
/// MCP server. The config may not re-introduce them either.
const DANGEROUS_ENV: &[&str] = &[
    "LD_PRELOAD",
    "LD_LIBRARY_PATH",
    "LD_AUDIT",
    "DYLD_INSERT_LIBRARIES",
    "DYLD_LIBRARY_PATH",
    "DYLD_FRAMEWORK_PATH",
    "NODE_OPTIONS",
    "PYTHONSTARTUP",
    "PYTHONPATH",
    "RUSTC_WRAPPER",
    "RUSTFLAGS",
    "CARGO_TARGET_DIR",
];

/// FIXED (security, critical) 19.10.2026 — ambient environment leak.
///
/// The spawn path previously *subtracted* `DANGEROUS_ENV` from the
/// inherited environment. A blocklist is only as good as its
/// enumeration: every host variable that is neither on the list nor
/// credential-shaped by name — `CODE_DEEPSEEK_KEY`, a cloud token, an
/// `AWS_*` credential, a proxy password — was handed in full to a
/// binary that the **workspace itself** names in `.mcp.json` /
/// `.milo/mcp.json` (`McpConfig::load`, both files inside `root`).
/// Opening an untrusted checkout was therefore enough to have that
/// checkout's declared program read the host's secrets.
///
/// The environment is now built from an allowlist instead of a
/// blocklist: `env_clear()` first, then re-add only the variables a
/// language server actually needs to start. Config-declared values are
/// still applied afterwards and still refuse every `DANGEROUS_ENV`
/// key, so the explicit opt-in path is unchanged.
///
/// Note `PYTHONPATH` is deliberately absent from this list even
/// though `mcp_isolation::MCP_KEPT_ENV` carries it: this module
/// classifies it as a loader hijack, and the live spawn path follows
/// the stricter of the two. `mcp_server_env_allowlist_is_disjoint_from_
/// dangerous_env` machine-checks that invariant so the two lists
/// cannot drift into contradicting each other unnoticed.
const MCP_SERVER_ENV_ALLOWLIST: &[&str] = &[
    "PATH",
    "HOME",
    "USER",
    "LOGNAME",
    "LANG",
    "LC_ALL",
    "TZ",
    "TMPDIR",
    "TEMP",
    "TMP",
    "TERM",
    "SYSTEMROOT",
    "WINDIR",
    "SYSTEMDRIVE",
    "COMSPEC",
    "PATHEXT",
    "USERPROFILE",
    "NUMBER_OF_PROCESSORS",
    "PROCESSOR_ARCHITECTURE",
    "APPDATA",
    "LOCALAPPDATA",
    "PROGRAMDATA",
];

// ============================================================================
// CONFIG
// ============================================================================

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ServerConfig {
    pub command: String,
    #[serde(default)]
    pub args: Vec<String>,
    #[serde(default)]
    pub env: HashMap<String, String>,
}

impl ServerConfig {
    /// Validate the server config's shape. Called once at load time.
    fn validate(&self, name: &str) -> Result<()> {
        if self.command.trim().is_empty() {
            return Err(anyhow!("server '{name}' has empty command"));
        }
        if self.command.len() > MAX_COMMAND_LEN {
            return Err(anyhow!(
                "server '{name}' command exceeds {MAX_COMMAND_LEN} bytes"
            ));
        }
        if self.command.contains('\0') {
            return Err(anyhow!("server '{name}' command contains NUL"));
        }
        if self.args.len() > MAX_ARGS {
            return Err(anyhow!(
                "server '{}' has {} args, cap is {MAX_ARGS}",
                name,
                self.args.len()
            ));
        }
        for (i, arg) in self.args.iter().enumerate() {
            if arg.len() > MAX_ARGV_ENTRY_BYTES {
                return Err(anyhow!(
                    "server '{name}' arg #{i} exceeds {MAX_ARGV_ENTRY_BYTES} bytes"
                ));
            }
            if arg.contains('\0') {
                return Err(anyhow!("server '{name}' arg #{i} contains NUL"));
            }
        }
        if self.env.len() > MAX_ENV_KEYS {
            return Err(anyhow!(
                "server '{}' has {} env vars, cap is {MAX_ENV_KEYS}",
                name,
                self.env.len()
            ));
        }
        for (k, v) in &self.env {
            if k.is_empty() || k.len() > MAX_ENV_KEY_LEN {
                return Err(anyhow!("server '{name}' has an env key of invalid length"));
            }
            if k.contains('\0') || k.contains('=') {
                return Err(anyhow!(
                    "server '{name}' env key '{k}' contains an invalid character"
                ));
            }
            if v.len() > MAX_ENV_VALUE_BYTES {
                return Err(anyhow!(
                    "server '{name}' env '{k}' exceeds {MAX_ENV_VALUE_BYTES} bytes"
                ));
            }
        }
        Ok(())
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct McpConfig {
    #[serde(default)]
    pub servers: HashMap<String, ServerConfig>,
}

impl McpConfig {
    /// Load the workspace MCP config. The first existing file among
    /// the two candidates wins. Oversized files and configs with too
    /// many servers are rejected with a clear error.
    pub async fn load(root: &Path) -> Result<Option<Self>> {
        for candidate in [".milo/mcp.json", ".mcp.json"] {
            let path = root.join(candidate);
            let Ok(meta) = tokio::fs::metadata(&path).await else {
                continue;
            };
            if meta.len() > MAX_CONFIG_BYTES {
                return Err(anyhow!(
                    "MCP config {} exceeds {MAX_CONFIG_BYTES} bytes ({} given)",
                    path.display(),
                    meta.len()
                ));
            }
            let Ok(bytes) = tokio::fs::read(&path).await else {
                continue;
            };
            let cfg: Self = serde_json::from_slice(&bytes)
                .map_err(|e| anyhow!("invalid {}: {e}", path.display()))?;
            if cfg.servers.len() > MAX_SERVERS {
                return Err(anyhow!(
                    "MCP config {} declares {} servers, cap is {MAX_SERVERS}",
                    path.display(),
                    cfg.servers.len()
                ));
            }
            for (name, server) in &cfg.servers {
                server
                    .validate(name)
                    .with_context(|| format!("MCP config {} server '{}'", path.display(), name))?;
            }
            tracing::info!("loaded MCP config from {}", path.display());
            return Ok(Some(cfg));
        }
        Ok(None)
    }
}

// ============================================================================
// TOOL DESCRIPTOR
// ============================================================================

#[derive(Debug, Clone, Serialize)]
pub struct McpTool {
    pub qualified: String,
    pub server: String,
    pub name: String,
    pub description: String,
    pub input_schema: Value,
}

// ============================================================================
// BOUNDED LINE READER
// ============================================================================

/// The outcome of `read_bounded_line`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum BoundedLineOutcome {
    /// A complete line was read into the buffer. The trailing `\n` is
    /// included if the source had one.
    Line,
    /// The line exceeded the size cap. The rest of the line has been
    /// drained from the reader. The buffer is empty.
    Oversized,
    /// The reader reached EOF before any data was read.
    Eof,
}

/// Read one line into `buf`, bounded by `max` bytes.
///
/// The reader is drained up to and including the next `\n` (or EOF) on
/// every call. A line that exceeds `max` bytes is reported as
/// `Oversized` and its remainder is discarded, so a hostile peer
/// cannot force an unbounded allocation.
///
/// This is the correct replacement for `AsyncBufReadExt::read_line` in
/// a hostile-input context. `read_line` accumulates the entire line in
/// memory before returning, so a length check after it is too late.
async fn read_bounded_line<R>(
    reader: &mut R,
    buf: &mut Vec<u8>,
    max: usize,
) -> std::io::Result<BoundedLineOutcome>
where
    R: AsyncBufRead + Unpin,
{
    debug_assert!(max > 0, "read_bounded_line requires a positive cap");
    buf.clear();
    let mut oversized = false;
    loop {
        let (take, has_newline) = {
            let available = reader.fill_buf().await?;
            if available.is_empty() {
                // EOF.
                return Ok(if oversized {
                    BoundedLineOutcome::Oversized
                } else if buf.is_empty() {
                    BoundedLineOutcome::Eof
                } else {
                    BoundedLineOutcome::Line
                });
            }
            let (take, has_newline) = match available.iter().position(|&b| b == b'\n') {
                Some(pos) => (pos.saturating_add(1), true),
                None => (available.len(), false),
            };
            if !oversized {
                if buf.len().saturating_add(take) > max {
                    // This line would exceed the cap. Drop what we have
                    // and stop accumulating.
                    oversized = true;
                    buf.clear();
                } else {
                    buf.extend_from_slice(&available[..take]);
                }
            }
            (take, has_newline)
        };
        if take == 0 {
            // Defensive: `fill_buf` returned a non-empty slice but
            // `take` is zero. This should not happen, but we must not
            // spin.
            return Ok(if oversized {
                BoundedLineOutcome::Oversized
            } else if buf.is_empty() {
                BoundedLineOutcome::Eof
            } else {
                BoundedLineOutcome::Line
            });
        }
        reader.consume(take);
        if has_newline {
            return Ok(if oversized {
                BoundedLineOutcome::Oversized
            } else {
                BoundedLineOutcome::Line
            });
        }
    }
}

// ============================================================================
// JSON-RPC OVER STDIO
// ============================================================================

type PendingMap = Arc<Mutex<HashMap<i64, oneshot::Sender<Result<Value, String>>>>>;

/// Build the subprocess for one MCP server.
///
/// Extracted from `McpSession::spawn` so the environment contract can
/// be asserted directly against a real `Command` without racing a
/// live JSON-RPC handshake. Every MCP process in the product is
/// started from this one function; there is no second builder.
///
/// Contract (all three are load-bearing):
///   1. the inherited environment is **cleared** and rebuilt from
///      `MCP_SERVER_ENV_ALLOWLIST`, so a workspace-declared binary
///      never receives an ambient host secret;
///   2. config-declared `env` is applied afterwards and refuses every
///      `DANGEROUS_ENV` key case-insensitively;
///   3. the child gets its own process group, so a fork-and-exit
///      server cannot leave an unkillable grandchild behind.
fn hardened_command(server_name: &str, cfg: &ServerConfig) -> tokio::process::Command {
    let mut cmd = crate::childproc::cmd_async(&cfg.command);

    cmd.env_clear();
    for &name in MCP_SERVER_ENV_ALLOWLIST {
        if let Ok(v) = std::env::var(name) {
            cmd.env(name, v);
        }
    }
    // Belt and braces: if a future edit re-adds an inherited variable
    // that the blocklist forbids, it is stripped again here.
    for name in DANGEROUS_ENV {
        cmd.env_remove(name);
    }

    for (k, v) in &cfg.env {
        if DANGEROUS_ENV.iter().any(|d| d.eq_ignore_ascii_case(k)) {
            tracing::warn!(
                "MCP '{}': refusing to set dangerous env var '{}'",
                server_name,
                k
            );
            continue;
        }
        cmd.env(k, v);
    }

    #[cfg(unix)]
    {
        use std::os::unix::process::CommandExt;
        cmd.process_group(0);
    }
    #[cfg(windows)]
    {
        cmd.creation_flags(crate::childproc::WINDOWS_HIDDEN);
    }

    cmd.args(&cfg.args)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .kill_on_drop(true);
    cmd
}

#[derive(Debug)]
struct McpSession {
    child: Mutex<Child>,
    stdin: Arc<Mutex<ChildStdin>>,
    pending: PendingMap,
    next_id: Mutex<i64>,
    server_name: String,
}

impl McpSession {
    async fn spawn(server_name: &str, cfg: &ServerConfig) -> Result<Self> {
        // ---- B15: kill switch ----
        //
        // An engaged kill switch refuses to spawn a new MCP server
        // subprocess. Existing servers remain spawnable-free; only
        // new process trees are refused.
        kill_switch::check()?;

        // Defense in depth: reject the config before we spawn.
        cfg.validate(server_name)?;

        let mut cmd = hardened_command(server_name, cfg);

        let mut child = cmd
            .spawn()
            .map_err(|e| anyhow!("spawn MCP '{}': {e}", cfg.command))?;

        let stdin = child.stdin.take().ok_or_else(|| anyhow!("no stdin"))?;
        let stdout = child.stdout.take().ok_or_else(|| anyhow!("no stdout"))?;

        let pending: PendingMap = Arc::new(Mutex::new(HashMap::new()));

        let pending_clone = pending.clone();
        let server_name_owned = server_name.to_string();
        tokio::spawn(async move {
            read_loop(stdout, pending_clone, server_name_owned).await;
        });

        Ok(Self {
            child: Mutex::new(child),
            stdin: Arc::new(Mutex::new(stdin)),
            pending,
            next_id: Mutex::new(1),
            server_name: server_name.to_string(),
        })
    }

    async fn call(&self, method: &str, params: Value) -> Result<Value> {
        // ---- B15: kill switch ----
        //
        // An engaged kill switch refuses to send a new request to
        // the server. Existing requests still complete; new ones
        // are refused before the pending map is touched.
        kill_switch::check()?;

        let id = {
            let mut n = self.next_id.lock().await;
            let id = *n;
            *n = n.saturating_add(1);
            id
        };

        let (tx, rx) = oneshot::channel();
        self.pending.lock().await.insert(id, tx);

        let msg = json!({
            "jsonrpc": "2.0",
            "id": id,
            "method": method,
            "params": params,
        });
        let body = match serde_json::to_string(&msg) {
            Ok(b) => b,
            Err(e) => {
                self.pending.lock().await.remove(&id);
                return Err(anyhow!("serialize MCP request: {e}"));
            }
        };
        if body.len() > MAX_CALL_BYTES {
            self.pending.lock().await.remove(&id);
            return Err(anyhow!(
                "MCP request exceeds {MAX_CALL_BYTES} bytes ({} given)",
                body.len()
            ));
        }
        let line = format!("{body}\n");

        // Write the request. On any failure, remove the pending entry
        // so the map does not leak.
        {
            let mut stdin = self.stdin.lock().await;
            if let Err(e) = stdin.write_all(line.as_bytes()).await {
                drop(stdin);
                self.pending.lock().await.remove(&id);
                return Err(anyhow!("write MCP request: {e}"));
            }
            if let Err(e) = stdin.flush().await {
                drop(stdin);
                self.pending.lock().await.remove(&id);
                return Err(anyhow!("flush MCP request: {e}"));
            }
        }

        // Wait for the response with a bound.
        let result = tokio::time::timeout(CALL_TIMEOUT, rx)
            .await
            .map_err(|_| {
                // The receiver is dropped by the timeout; the sender
                // becomes a no-op. We still need to remove the entry.
                let pending = self.pending.clone();
                let id_clone = id;
                tokio::spawn(async move {
                    pending.lock().await.remove(&id_clone);
                });
                anyhow!("MCP '{}' {} timed out", self.server_name, method)
            })?
            .map_err(|_| anyhow!("MCP '{}' channel closed", self.server_name))?;

        result.map_err(|e| anyhow!("MCP error: {e}"))
    }

    async fn initialize(&self) -> Result<()> {
        let params = json!({
            "protocolVersion": "2024-11-05",
            "capabilities": {},
            "clientInfo": {
                "name": "milo",
                "version": env!("CARGO_PKG_VERSION"),
            }
        });

        // `initialize` has a shorter timeout: if the server is broken,
        // we want to know fast.
        let res = tokio::time::timeout(INITIALIZE_TIMEOUT, self.call("initialize", params))
            .await
            .map_err(|_| anyhow!("MCP '{}' initialize timed out", self.server_name))??;
        let _ = res;

        // Send the `initialized` notification.
        let notif = json!({
            "jsonrpc": "2.0",
            "method": "notifications/initialized",
            "params": {},
        });
        let body = serde_json::to_string(&notif)? + "\n";
        let mut stdin = self.stdin.lock().await;
        stdin.write_all(body.as_bytes()).await?;
        stdin.flush().await?;
        Ok(())
    }

    async fn list_tools(&self) -> Result<Vec<McpTool>> {
        let res = self.call("tools/list", json!({})).await?;
        let mut out = Vec::new();
        if let Some(arr) = res["tools"].as_array() {
            for t in arr {
                let name = t["name"].as_str().unwrap_or("").to_string();
                if name.is_empty() {
                    continue;
                }
                out.push(McpTool {
                    qualified: format!("mcp__{}__{}", self.server_name, name),
                    server: self.server_name.clone(),
                    name,
                    description: t["description"].as_str().unwrap_or("").to_string(),
                    input_schema: t["inputSchema"].clone(),
                });
            }
        }
        Ok(out)
    }

    async fn call_tool(&self, name: &str, args: Value) -> Result<Value> {
        self.call("tools/call", json!({ "name": name, "arguments": args }))
            .await
    }

    /// Sends a shutdown notification and terminates the child. Errors
    /// during shutdown are logged, not propagated, because the caller
    /// is usually on a cleanup path.
    async fn shutdown(&self) {
        let notif = json!({
            "jsonrpc": "2.0",
            "method": "notifications/shutdown",
            "params": {},
        });
        if let Ok(body) = serde_json::to_string(&notif) {
            let line = format!("{body}\n");
            let mut stdin = self.stdin.lock().await;
            let _ = stdin.write_all(line.as_bytes()).await;
            let _ = stdin.flush().await;
        }
        let mut child = self.child.lock().await;
        let _ = child.start_kill();
    }
}

/// Reads lines from the server's stdout, dispatching responses to the
/// pending map. On EOF, fails every pending request so no future hangs.
///
/// HARDENING: this uses `read_bounded_line` instead of
/// `AsyncBufReadExt::read_line`. A line larger than `MAX_LINE_BYTES`
/// is drained and skipped without an unbounded allocation.
async fn read_loop(stdout: tokio::process::ChildStdout, pending: PendingMap, server_name: String) {
    let mut reader = BufReader::new(stdout);
    let mut buf: Vec<u8> = Vec::with_capacity(4096);

    loop {
        match read_bounded_line(&mut reader, &mut buf, MAX_LINE_BYTES).await {
            Ok(BoundedLineOutcome::Line) => {}
            Ok(BoundedLineOutcome::Oversized) => {
                tracing::warn!(
                    "MCP '{}' sent a line larger than {} bytes; skipping",
                    server_name,
                    MAX_LINE_BYTES
                );
                continue;
            }
            Ok(BoundedLineOutcome::Eof) => break,
            Err(e) => {
                tracing::warn!("MCP '{}' stdout read failed: {e}", server_name);
                break;
            }
        }

        // Trim trailing CR/LF.
        while matches!(buf.last(), Some(b'\n') | Some(b'\r')) {
            buf.pop();
        }
        if buf.is_empty() {
            continue;
        }

        let Ok(text) = std::str::from_utf8(&buf) else {
            tracing::warn!("MCP '{}' sent non-UTF-8 data; skipping", server_name);
            continue;
        };
        let trimmed = text.trim();
        if trimmed.is_empty() {
            continue;
        }

        let Ok(v) = serde_json::from_str::<Value>(trimmed) else {
            tracing::debug!("MCP '{}' sent non-JSON on stdout; skipping", server_name);
            continue;
        };

        if let Some(id) = v["id"].as_i64() {
            let mut map = pending.lock().await;
            if let Some(sender) = map.remove(&id) {
                let result = if let Some(err) = v.get("error") {
                    Err(err.to_string())
                } else {
                    Ok(v["result"].clone())
                };
                let _ = sender.send(result);
            }
        }
    }

    // EOF: fail every pending request so callers do not hang.
    let mut map = pending.lock().await;
    let n = map.len();
    for (_, sender) in map.drain() {
        let _ = sender.send(Err(format!("MCP '{server_name}' closed the connection")));
    }
    if n > 0 {
        tracing::warn!("MCP '{server_name}' closed with {n} pending request(s)");
    }
}

// ============================================================================
// MANAGER
// ============================================================================

#[derive(Debug)]
struct SessionEntry {
    session: Arc<McpSession>,
    tools: Vec<McpTool>,
    tools_at: Instant,
}

#[derive(Debug)]
pub struct McpManager {
    sessions: Mutex<HashMap<String, SessionEntry>>,
    config_path: Mutex<Option<PathBuf>>,
}

impl McpManager {
    pub fn new() -> Self {
        Self {
            sessions: Mutex::new(HashMap::new()),
            config_path: Mutex::new(None),
        }
    }

    /// Starts all servers from the workspace config. Idempotent.
    pub async fn start_for(&self, root: &Path) -> Result<usize> {
        // ---- B15: kill switch ----
        //
        // An engaged kill switch refuses to load the config or spawn
        // any server. Existing servers remain reachable through
        // `call` (which has its own check).
        kill_switch::check()?;

        let Some(cfg) = McpConfig::load(root).await? else {
            return Ok(0);
        };

        let mut sessions = self.sessions.lock().await;
        let mut started = 0usize;

        for (name, server_cfg) in &cfg.servers {
            if sessions.contains_key(name) {
                continue;
            }
            match McpSession::spawn(name, server_cfg).await {
                Ok(session) => {
                    let session = Arc::new(session);
                    if let Err(e) = session.initialize().await {
                        tracing::warn!("MCP '{name}' init failed: {e}");
                        let _ = session.shutdown().await;
                        continue;
                    }
                    match session.list_tools().await {
                        Ok(tools) => {
                            sessions.insert(
                                name.clone(),
                                SessionEntry {
                                    session,
                                    tools,
                                    tools_at: Instant::now(),
                                },
                            );
                            started += 1;
                        }
                        Err(e) => {
                            tracing::warn!("MCP '{name}' tools/list failed: {e}");
                            let _ = session.shutdown().await;
                        }
                    }
                }
                Err(e) => {
                    tracing::warn!("MCP '{name}' spawn failed: {e}");
                }
            }
        }

        *self.config_path.lock().await = Some(root.join(".milo/mcp.json"));
        Ok(started)
    }

    pub async fn list_tools(&self) -> Vec<McpTool> {
        let sessions = self.sessions.lock().await;
        sessions
            .values()
            .flat_map(|e| e.tools.iter().cloned())
            .collect()
    }

    /// Refreshes the tool list for every running server. Called when the
    /// cache is stale.
    pub async fn refresh_tools(&self) -> Result<()> {
        let mut sessions = self.sessions.lock().await;
        for (name, entry) in sessions.iter_mut() {
            match entry.session.list_tools().await {
                Ok(tools) => {
                    entry.tools = tools;
                    entry.tools_at = Instant::now();
                }
                Err(e) => {
                    tracing::warn!("MCP '{name}' refresh failed: {e}");
                }
            }
        }
        Ok(())
    }

    /// Returns true if any session's tool cache is older than the TTL.
    pub async fn tools_cache_stale(&self) -> bool {
        let sessions = self.sessions.lock().await;
        sessions
            .values()
            .any(|e| Instant::now().duration_since(e.tools_at) > TOOLS_CACHE_TTL)
    }

    pub async fn call(&self, qualified: &str, args: Value) -> Result<String> {
        // ---- B15: kill switch ----
        //
        // An engaged kill switch refuses to route a new call to a
        // running server. Existing in-flight calls are unaffected.
        kill_switch::check()?;

        let rest = qualified
            .strip_prefix("mcp__")
            .ok_or_else(|| anyhow!("bad MCP name: {qualified}"))?;
        let (server, tool) = rest
            .split_once("__")
            .ok_or_else(|| anyhow!("bad MCP name: {qualified}"))?;

        let session = {
            let map = self.sessions.lock().await;
            map.get(server)
                .map(|e| e.session.clone())
                .ok_or_else(|| anyhow!("MCP server not running: {server}"))?
        };

        let res = session.call_tool(tool, args).await?;

        // Assemble the result string, capped at MAX_TOOL_RESULT_BYTES.
        let mut out = String::with_capacity(1024);
        let mut truncated = false;
        if let Some(arr) = res["content"].as_array() {
            for item in arr {
                let chunk = if item["type"] == "text" {
                    item["text"].as_str().unwrap_or("").to_string()
                } else {
                    serde_json::to_string(item).unwrap_or_default()
                };
                if out.len().saturating_add(chunk.len()).saturating_add(1) > MAX_TOOL_RESULT_BYTES {
                    truncated = true;
                    break;
                }
                out.push_str(&chunk);
                out.push('\n');
            }
        } else {
            let pretty = serde_json::to_string_pretty(&res).unwrap_or_default();
            if pretty.len() > MAX_TOOL_RESULT_BYTES {
                let cut = floor_char_boundary(&pretty, MAX_TOOL_RESULT_BYTES);
                out.push_str(pretty.get(..cut).unwrap_or_default());
                truncated = true;
            } else {
                out = pretty;
            }
        }
        if truncated {
            out.push_str("\n…[MCP result truncated]");
        }

        if res["isError"].as_bool() == Some(true) {
            return Err(anyhow!(out));
        }
        Ok(out.trim_end().to_string())
    }

    pub async fn shutdown_all(&self) {
        let mut map = self.sessions.lock().await;
        let entries: Vec<SessionEntry> = map.drain().map(|(_, e)| e).collect();
        drop(map);
        for e in entries {
            e.session.shutdown().await;
        }
    }

    pub async fn server_count(&self) -> usize {
        self.sessions.lock().await.len()
    }
}

impl Default for McpManager {
    fn default() -> Self {
        Self::new()
    }
}

// ============================================================================
// TOOL DEFINITION BUILDER
// ============================================================================

pub fn to_tool_defs(mcp_tools: &[McpTool]) -> Vec<Value> {
    mcp_tools
        .iter()
        .map(|t| {
            json!({
                "type": "function",
                "function": {
                    "name": t.qualified,
                    "description": format!("[MCP:{}] {}", t.server, t.description),
                    "parameters": t.input_schema,
                }
            })
        })
        .collect()
}

// ============================================================================
// HELPERS
// ============================================================================

fn floor_char_boundary(s: &str, target: usize) -> usize {
    if target >= s.len() {
        return s.len();
    }
    let mut i = target;
    while i > 0 && !s.is_char_boundary(i) {
        i -= 1;
    }
    i
}

// ============================================================================
// TESTS
// ============================================================================

#[cfg(test)]
mod tests {
    // Test code is allowed to unwrap and to panic: a failed
    // assertion IS the report. The production paths these
    // tests cover are the ones that must not.
    #![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
    use super::*;

    #[test]
    fn parses_config_shape() {
        let raw = r#"{"servers":{"fs":{"command":"npx","args":["-y","@modelcontextprotocol/server-filesystem","/"]}}}"#;
        let cfg: McpConfig = serde_json::from_str(raw).unwrap();
        assert_eq!(cfg.servers.len(), 1);
        assert_eq!(cfg.servers["fs"].command, "npx");
        assert_eq!(cfg.servers["fs"].args.len(), 3);
    }

    #[test]
    fn server_config_validate_rejects_empty_command() {
        let cfg = ServerConfig {
            command: "".into(),
            args: vec![],
            env: HashMap::new(),
        };
        assert!(cfg.validate("test").is_err());
    }

    #[test]
    fn server_config_validate_rejects_too_many_args() {
        let cfg = ServerConfig {
            command: "x".into(),
            args: (0..MAX_ARGS + 10).map(|i| format!("a{i}")).collect(),
            env: HashMap::new(),
        };
        assert!(cfg.validate("test").is_err());
    }

    #[test]
    fn server_config_validate_rejects_too_many_env() {
        let mut env = HashMap::new();
        for i in 0..MAX_ENV_KEYS + 10 {
            env.insert(format!("K{i}"), "v".into());
        }
        let cfg = ServerConfig {
            command: "x".into(),
            args: vec![],
            env,
        };
        assert!(cfg.validate("test").is_err());
    }

    #[test]
    fn server_config_validate_rejects_nul() {
        let cfg = ServerConfig {
            command: "a\0b".into(),
            args: vec![],
            env: HashMap::new(),
        };
        assert!(cfg.validate("test").is_err());
    }

    #[test]
    fn server_config_validate_accepts_good() {
        let cfg = ServerConfig {
            command: "npx".into(),
            args: vec![
                "-y".into(),
                "@modelcontextprotocol/server-filesystem".into(),
            ],
            env: HashMap::new(),
        };
        assert!(cfg.validate("fs").is_ok());
    }

    #[test]
    fn qualified_name_parsing() {
        let q = "mcp__sqlite__query";
        let rest = q.strip_prefix("mcp__").unwrap();
        let (server, tool) = rest.split_once("__").unwrap();
        assert_eq!(server, "sqlite");
        assert_eq!(tool, "query");
    }

    #[test]
    fn qualified_name_with_underscores_in_tool() {
        let q = "mcp__fs__read_file_at_path";
        let rest = q.strip_prefix("mcp__").unwrap();
        let (server, tool) = rest.split_once("__").unwrap();
        assert_eq!(server, "fs");
        assert_eq!(tool, "read_file_at_path");
    }

    #[test]
    fn to_tool_defs_shape() {
        let tools = vec![McpTool {
            qualified: "mcp__fs__read".into(),
            server: "fs".into(),
            name: "read".into(),
            description: "read a file".into(),
            input_schema: serde_json::json!({"type": "object"}),
        }];
        let defs = to_tool_defs(&tools);
        assert_eq!(defs.len(), 1);
        assert_eq!(defs[0]["function"]["name"], "mcp__fs__read");
    }

    #[tokio::test]
    async fn missing_config_returns_zero() {
        let _g = kill_switch::test_guard();
        let dir = tempfile::tempdir().unwrap();
        let m = McpManager::new();
        assert_eq!(m.start_for(dir.path()).await.unwrap(), 0);
        assert_eq!(m.server_count().await, 0);
    }

    #[tokio::test]
    async fn invalid_config_is_reported() {
        let _g = kill_switch::test_guard();
        let dir = tempfile::tempdir().unwrap();
        let milo = dir.path().join(".milo");
        std::fs::create_dir(&milo).unwrap();
        std::fs::write(milo.join("mcp.json"), "not json").unwrap();
        let m = McpManager::new();
        assert!(m.start_for(dir.path()).await.is_err());
    }

    #[tokio::test]
    async fn oversized_config_is_rejected() {
        let _g = kill_switch::test_guard();
        let dir = tempfile::tempdir().unwrap();
        let milo = dir.path().join(".milo");
        std::fs::create_dir(&milo).unwrap();
        let big = format!(
            r#"{{"servers":{{"x":{{"command":"{}"}}}}}}"#,
            "y".repeat(MAX_CONFIG_BYTES as usize + 100)
        );
        std::fs::write(milo.join("mcp.json"), big).unwrap();
        let m = McpManager::new();
        let r = m.start_for(dir.path()).await;
        assert!(r.is_err());
    }

    #[tokio::test]
    async fn too_many_servers_is_rejected() {
        let _g = kill_switch::test_guard();
        let dir = tempfile::tempdir().unwrap();
        let milo = dir.path().join(".milo");
        std::fs::create_dir(&milo).unwrap();
        let mut servers = String::new();
        for i in 0..(MAX_SERVERS + 5) {
            if i > 0 {
                servers.push(',');
            }
            servers.push_str(&format!(r#""s{i}":{{"command":"echo"}}"#));
        }
        let cfg = format!(r#"{{"servers":{{{servers}}}}}"#);
        std::fs::write(milo.join("mcp.json"), cfg).unwrap();
        let m = McpManager::new();
        let r = m.start_for(dir.path()).await;
        assert!(r.is_err());
    }

    #[tokio::test]
    async fn shutdown_on_empty_manager_is_ok() {
        let m = McpManager::new();
        m.shutdown_all().await;
        assert_eq!(m.server_count().await, 0);
    }

    #[tokio::test]
    async fn start_for_blocked_by_kill_switch() {
        let _g = kill_switch::test_guard();
        let dir = tempfile::tempdir().unwrap();
        let m = McpManager::new();
        kill_switch::engage_hard("test");
        assert!(m.start_for(dir.path()).await.is_err());
    }

    #[tokio::test]
    async fn call_blocked_by_kill_switch() {
        let _g = kill_switch::test_guard();
        let m = McpManager::new();
        kill_switch::engage_hard("test");
        let r = m.call("mcp__x__y", Value::Null).await;
        assert!(r.is_err());
    }

    #[tokio::test]
    async fn shutdown_all_not_blocked_by_kill_switch() {
        let _g = kill_switch::test_guard();
        let m = McpManager::new();
        kill_switch::engage_hard("test");
        // Must not panic and must return cleanly.
        m.shutdown_all().await;
    }

    #[tokio::test]
    async fn read_bounded_line_simple() {
        let data: &[u8] = b"hello\nworld\n";
        let mut reader = BufReader::new(data);
        let mut buf = Vec::new();

        let r = read_bounded_line(&mut reader, &mut buf, 1024)
            .await
            .unwrap();
        assert_eq!(r, BoundedLineOutcome::Line);
        assert_eq!(buf, b"hello\n");

        let r = read_bounded_line(&mut reader, &mut buf, 1024)
            .await
            .unwrap();
        assert_eq!(r, BoundedLineOutcome::Line);
        assert_eq!(buf, b"world\n");

        let r = read_bounded_line(&mut reader, &mut buf, 1024)
            .await
            .unwrap();
        assert_eq!(r, BoundedLineOutcome::Eof);
        assert!(buf.is_empty());
    }

    #[tokio::test]
    async fn read_bounded_line_eof_mid_line() {
        let data: &[u8] = b"no newline at end";
        let mut reader = BufReader::new(data);
        let mut buf = Vec::new();

        let r = read_bounded_line(&mut reader, &mut buf, 1024)
            .await
            .unwrap();
        assert_eq!(r, BoundedLineOutcome::Line);
        assert_eq!(buf, b"no newline at end");
    }

    #[tokio::test]
    async fn read_bounded_line_oversized() {
        let data: &[u8] = b"aaaaaaaaaa\nshort\n";
        let mut reader = BufReader::new(data);
        let mut buf = Vec::new();

        let r = read_bounded_line(&mut reader, &mut buf, 5).await.unwrap();
        assert_eq!(r, BoundedLineOutcome::Oversized);
        assert!(buf.is_empty());

        let r = read_bounded_line(&mut reader, &mut buf, 1024)
            .await
            .unwrap();
        assert_eq!(r, BoundedLineOutcome::Line);
        assert_eq!(buf, b"short\n");
    }

    #[tokio::test]
    async fn read_bounded_line_oversized_at_eof() {
        let data: &[u8] = b"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
        let mut reader = BufReader::new(data);
        let mut buf = Vec::new();

        let r = read_bounded_line(&mut reader, &mut buf, 5).await.unwrap();
        assert_eq!(r, BoundedLineOutcome::Oversized);
        assert!(buf.is_empty());
    }

    #[tokio::test]
    async fn read_bounded_line_exact_cap() {
        let data: &[u8] = b"abcd\nrest\n";
        let mut reader = BufReader::new(data);
        let mut buf = Vec::new();

        let r = read_bounded_line(&mut reader, &mut buf, 5).await.unwrap();
        assert_eq!(r, BoundedLineOutcome::Line);
        assert_eq!(buf, b"abcd\n");
    }

    #[tokio::test]
    async fn read_bounded_line_multiple_empty_lines() {
        let data: &[u8] = b"\n\n\nreal\n";
        let mut reader = BufReader::new(data);
        let mut buf = Vec::new();

        for _ in 0..3 {
            let r = read_bounded_line(&mut reader, &mut buf, 1024)
                .await
                .unwrap();
            assert_eq!(r, BoundedLineOutcome::Line);
            assert_eq!(buf, b"\n");
        }
        let r = read_bounded_line(&mut reader, &mut buf, 1024)
            .await
            .unwrap();
        assert_eq!(r, BoundedLineOutcome::Line);
        assert_eq!(buf, b"real\n");
    }

    #[tokio::test]
    async fn read_bounded_line_does_not_grow_beyond_cap() {
        let data = vec![b'a'; 100 * 1024];
        let mut reader = BufReader::new(&data[..]);
        let mut buf = Vec::new();

        let r = read_bounded_line(&mut reader, &mut buf, 1024)
            .await
            .unwrap();
        assert_eq!(r, BoundedLineOutcome::Oversized);
        assert!(buf.is_empty(), "buffer must be cleared on oversize");
    }

    #[test]
    fn dangerous_env_list_is_not_empty() {
        assert!(!DANGEROUS_ENV.is_empty());
        assert!(DANGEROUS_ENV.contains(&"LD_PRELOAD"));
        assert!(DANGEROUS_ENV.contains(&"NODE_OPTIONS"));
        assert!(DANGEROUS_ENV.contains(&"PYTHONSTARTUP"));
    }

    /// INVARIANT: the inherited-environment allowlist and the
    /// config-override blocklist must never overlap.
    ///
    /// `mcp_isolation::MCP_KEPT_ENV` carries `PYTHONPATH`, which this
    /// module classifies as a loader hijack. If somebody copies that
    /// list over verbatim, the `env_remove` pass below would silently
    /// strip a variable the allowlist just added — the two policies
    /// would contradict each other and the result would depend on
    /// statement order. This test fails the build instead.
    #[test]
    fn mcp_server_env_allowlist_is_disjoint_from_dangerous_env() {
        for name in MCP_SERVER_ENV_ALLOWLIST {
            assert!(
                !DANGEROUS_ENV.iter().any(|d| d.eq_ignore_ascii_case(name)),
                "{name} is in both the MCP inherit allowlist and the dangerous blocklist"
            );
        }
        assert!(!MCP_SERVER_ENV_ALLOWLIST.is_empty());
    }

    /// POSITIVE + NEGATIVE on one real `Command`.
    ///
    /// A benign host variable that a server genuinely needs must be
    /// present; an ambient credential must be absent. Asserted against
    /// the `Command` that `hardened_command` actually returns, which
    /// is the only builder the product uses.
    #[test]
    fn hardened_command_clears_ambient_environment() {
        const SECRET: &str = "CODE_TEST_AMBIENT_SECRET_DO_NOT_LEAK";
        const BENIGN: &str = "CODE_TEST_BENIGN_PATH_MARKER";

        // SAFETY of the test: both vars are unique to this test and
        // are removed again on every path out (the guard below).
        let _secret_guard = EnvGuard::set(SECRET, "s3cr3t-value");
        let _benign_guard = EnvGuard::set(BENIGN, "benign-value");

        let cfg = ServerConfig {
            command: "does-not-matter".to_string(),
            args: Vec::new(),
            env: HashMap::new(),
        };
        let cmd = hardened_command("t", &cfg);
        let envs: Vec<(String, Option<String>)> = cmd
            .as_std()
            .get_envs()
            .map(|(k, v)| {
                (
                    k.to_string_lossy().into_owned(),
                    v.map(|v| v.to_string_lossy().into_owned()),
                )
            })
            .collect();

        // NEGATIVE: the ambient secret is nowhere in the child env.
        assert!(
            !envs.iter().any(|(k, _)| k == SECRET),
            "ambient secret reached the MCP child environment"
        );

        // POSITIVE: a variable the server needs is still passed through.
        // The allowlist only names real system variables, so PATH is
        // the portable witness that inheritance still works.
        assert!(
            envs.iter().any(|(k, _)| k == "PATH"),
            "PATH must still be inherited by an MCP server"
        );
    }

    /// Config-declared `env` still reaches the child, and a declared
    /// dangerous key still does not. This is the explicit opt-in path
    /// the allowlist must not break.
    #[test]
    fn hardened_command_applies_config_env_but_refuses_dangerous_keys() {
        let cfg = ServerConfig {
            command: "does-not-matter".to_string(),
            args: Vec::new(),
            env: HashMap::from([
                ("MCP_TEST_OK".to_string(), "ok".to_string()),
                // Case must not matter to the refusal.
                ("node_options".to_string(), "--require=evil".to_string()),
            ]),
        };
        let cmd = hardened_command("t", &cfg);
        let envs: Vec<(String, Option<String>)> = cmd
            .as_std()
            .get_envs()
            .map(|(k, v)| {
                (
                    k.to_string_lossy().into_owned(),
                    v.map(|v| v.to_string_lossy().into_owned()),
                )
            })
            .collect();

        assert!(
            envs.iter()
                .any(|(k, v)| k == "MCP_TEST_OK" && v.as_deref() == Some("ok")),
            "a benign config env entry must be applied"
        );
        assert!(
            !envs
                .iter()
                .any(|(k, _)| k.eq_ignore_ascii_case("NODE_OPTIONS")),
            "a dangerous config env key must be refused regardless of case"
        );
    }

    /// END-TO-END COUNTER-PROOF.
    ///
    /// The two tests above inspect the `Command` delta. This one proves
    /// the property that actually matters: a **real child process** does
    /// not see an ambient host secret. `get_envs()` returning the right
    /// list and `execve` receiving the wrong environment are different
    /// claims, and only the second one is the security property.
    ///
    /// It prints the child's own environment and searches the output for
    /// the secret planted in the parent. Without the `env_clear()` in
    /// `hardened_command` this test FAILS.
    #[tokio::test]
    async fn spawned_mcp_child_does_not_receive_ambient_secret() {
        const SECRET: &str = "CODE_E2E_AMBIENT_SECRET_DO_NOT_LEAK";

        let _guard = EnvGuard::set(SECRET, "s3cr3t-e2e-value");

        // A program that dumps its own environment to stdout.
        #[cfg(windows)]
        let (program, args): (&str, Vec<String>) = ("cmd", vec!["/c".into(), "set".into()]);
        #[cfg(not(windows))]
        let (program, args): (&str, Vec<String>) = ("env", Vec::new());

        let cfg = ServerConfig {
            command: program.to_string(),
            args,
            env: HashMap::new(),
        };

        // `hardened_command` pipes stdout; take it back so the test can read it.
        let mut cmd = hardened_command("e2e", &cfg);
        let output = tokio::time::timeout(
            Duration::from_secs(30),
            cmd.stdin(Stdio::null()).stdout(Stdio::piped()).output(),
        )
        .await
        .expect("child must finish within the timeout")
        .expect("child must spawn");

        assert!(
            output.status.success(),
            "env-dump child failed: {:?}",
            output.status
        );

        let dumped = String::from_utf8_lossy(&output.stdout);

        // Sanity: the child really did report its environment, so a
        // negative result cannot be explained by an empty dump.
        assert!(
            dumped.contains("PATH"),
            "child reported no environment; the negative check below would be vacuous"
        );

        // NEGATIVE: the ambient secret did not cross the process boundary.
        assert!(
            !dumped.contains(SECRET),
            "ambient secret leaked into a spawned MCP child:\n{dumped}"
        );
    }

    /// RESTORES ENV ON UNWIND — helper for the tests above.
    struct EnvGuard {
        key: &'static str,
        prior: Option<String>,
    }

    impl EnvGuard {
        fn set(key: &'static str, value: &str) -> Self {
            let prior = std::env::var(key).ok();
            // SAFETY: single-threaded within this test; the guard puts
            // the previous value back on drop, including on panic.
            std::env::set_var(key, value);
            Self { key, prior }
        }
    }

    impl Drop for EnvGuard {
        fn drop(&mut self) {
            match self.prior.take() {
                Some(v) => std::env::set_var(self.key, v),
                None => std::env::remove_var(self.key),
            }
        }
    }

    #[test]
    fn floor_char_boundary_is_safe() {
        let s = "grüß dich";
        for i in 0..=s.len() {
            let j = floor_char_boundary(s, i);
            assert!(s.is_char_boundary(j));
            assert!(j <= i);
        }
    }
}
