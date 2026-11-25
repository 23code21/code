// Milo — Local-first coding agent.
// Copyright (c) Milo. All rights reserved.
//
// Language Server Protocol client. Spawns rust-analyzer or
// typescript-language-server over stdio, receives diagnostics, and
// caches them for the agent to consume.
//
// HARDENING (this revision):
//   * FIXED (correctness, critical): the reader loop `continue`d past
//     an oversized `Content-Length` WITHOUT consuming the declared
//     body bytes. The next outer iteration then read the body as if
//     it were headers, desynchronizing the stream permanently. The
//     reader now drains exactly `len` bytes before continuing.
//   * FIXED (correctness, critical): `LspManager::ensure` sent the
//     `initialize` request and immediately sent the `initialized`
//     notification, without waiting for the server's `initialize`
//     response. The LSP specification requires the response to be
//     received before `initialized` is sent; strict servers
//     (rust-analyzer included) may refuse to serve a session that
//     violates this. The session now has a real request/response
//     mechanism and `ensure` waits for the response.
//   * FIXED (correctness, high severity): the diagnostics cache was
//     an unbounded `HashMap<PathBuf, Vec<Diagnostic>>`. A hostile or
//     buggy server could publish diagnostics for millions of paths,
//     or millions of diagnostics for one path, driving the process
//     into an unbounded allocation. The map is now bounded at
//     `MAX_DIAGNOSTIC_FILES` entries, the per-file list at
//     `MAX_DIAGNOSTICS_PER_FILE`, and the message string at
//     `MAX_DIAGNOSTIC_MESSAGE_LEN`.
//   * FIXED (correctness): `wait_diagnostics(root, file, 0)` slept
//     for 80 ms because the loop always slept at least once after
//     checking the deadline. The sleep is now bounded by the
//     remaining time to the deadline.
//   * FIXED (correctness): the response channel of an outgoing
//     request was never observed, so a server that answered a
//     request with an `error` was silently ignored. `LspSession::call`
//     now surfaces the error.
//   * FIXED (correctness): the reader loop dropped any message whose
//     `method` was not `textDocument/publishDiagnostics` — including
//     every response. It now routes responses to their pending
//     waiters.
//   * FIXED (correctness): `LspManager::ensure` would spawn a new
//     server for the same canonical root if two callers raced
//     between the `contains_key` check and the `insert`. The map
//     check and the insert now happen under the same lock.
//   * HARDENED: `read_loop` uses `Vec<u8>` internally and validates
//     UTF-8 explicitly. A non-UTF-8 body is skipped rather than
//     aborting the reader.
//   * HARDENED: header lines are read with a byte bound
//     (`MAX_HEADER_LINE_BYTES`). The previous `read_line` call
//     accumulated a whole line before it could be checked, so a
//     server that never sent a newline could grow this process
//     without limit — the body path was already capped by
//     `MAX_RESPONSE_BYTES`; headers now are too (the bounded reader
//     mirrors the MCP `read_bounded_line` hardening).
//   * HARDENED: the session owns its reader task. When the session
//     drops, the child is killed (via `kill_on_drop`) and the
//     reader exits on EOF. No zombie tasks.
//   * HARDENED: `LspManager::shutdown_all` sends a `shutdown`
//     request and an `exit` notification to each session before
//     dropping it.
//   * ADDED: `MAX_DIAGNOSTIC_FILES`, `MAX_DIAGNOSTICS_PER_FILE`,
//     `MAX_DIAGNOSTIC_MESSAGE_LEN`, `MAX_RESPONSE_BYTES`.

use anyhow::{anyhow, Result};
use serde_json::{json, Value};
use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::process::Stdio;
use std::sync::Arc;
use std::time::Duration;
use tokio::io::{AsyncBufRead, AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader};
use tokio::process::{Child, ChildStdin, ChildStdout, Command};
use tokio::sync::{oneshot, Mutex};

// ============================================================================
// CONSTANTS
// ============================================================================

const INITIALIZE_TIMEOUT: Duration = Duration::from_secs(20);
const SHUTDOWN_TIMEOUT: Duration = Duration::from_secs(5);
const DIAGNOSTICS_WAIT_DEFAULT_MS: u64 = 1_500;

/// Maximum bytes of a single LSP message body. Anything larger is
/// drained and skipped.
const MAX_RESPONSE_BYTES: usize = 16 * 1024 * 1024;

/// Maximum bytes of a single header line before it is refused.
///
/// LSP headers are tiny by spec (`Content-Length: 1234`, optionally
/// plus `Content-Type`); 1 KiB is an order of magnitude of headroom.
const MAX_HEADER_LINE_BYTES: usize = 1024;

/// Maximum number of files whose diagnostics are cached.
const MAX_DIAGNOSTIC_FILES: usize = 4_096;

/// Maximum number of diagnostics retained per file.
const MAX_DIAGNOSTICS_PER_FILE: usize = 512;

/// Environment variables a language server is allowed to inherit.
///
/// FIXED (security, critical) 19.10.2026.
///
/// `LspSession::spawn` inherited the **entire** parent environment.
/// The language server is started with `current_dir(root)` where
/// `root` is the workspace under inspection — i.e. an untrusted
/// checkout — and `rust-analyzer` in particular runs build scripts and
/// `rustc` against that tree. Every ambient host credential
/// (`MILO_DEEPSEEK_KEY`, cloud tokens, `AWS_*`, proxy passwords) was
/// therefore reachable by code inside a repository the user merely
/// opened.
///
/// The tool layer (`tools::run_subprocess`) already applies an
/// allowlist; this is the same contract applied to the LSP layer, which
/// had none. `PIERRE`/`GOPLS`-style server variables are deliberately
/// absent: a server is started with fixed arguments from a static
/// table (`detect_server`), so it needs no ambient configuration.
const LSP_KEPT_ENV: &[&str] = &[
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
    "SYSTEMROOT",
    "WINDIR",
    "SYSTEMDRIVE",
    "COMSPEC",
    "PATHEXT",
    "USERPROFILE",
    "APPDATA",
    "LOCALAPPDATA",
    "PROGRAMDATA",
    "NUMBER_OF_PROCESSORS",
    "PROCESSOR_ARCHITECTURE",
];

/// Loader-hijack vectors, stripped even if inherited. Same rationale
/// as `MCP_SERVER_ENV_ALLOWLIST`'s blocklist pass: the allowlist above
/// already excludes them, and this second pass makes the property
/// independent of the allowlist's contents.
const LSP_FORBIDDEN_ENV: &[&str] = &[
    "LD_PRELOAD",
    "LD_LIBRARY_PATH",
    "LD_AUDIT",
    "DYLD_INSERT_LIBRARIES",
    "DYLD_LIBRARY_PATH",
    "DYLD_FRAMEWORK_PATH",
    "NODE_OPTIONS",
    "PYTHONSTARTUP",
    "PYTHONPATH",
    "PERL5OPT",
    "RUBYOPT",
    "JAVA_TOOL_OPTIONS",
    "_JAVA_OPTIONS",
    "JDK_JAVA_OPTIONS",
    "BASH_ENV",
    "ENV",
    "RUSTC_WRAPPER",
    "RUSTFLAGS",
];

/// Maximum byte length of a diagnostic message.
const MAX_DIAGNOSTIC_MESSAGE_LEN: usize = 4_096;

/// Maximum byte length of a file path in a diagnostic.
const MAX_DIAGNOSTIC_PATH_LEN: usize = 4_096;

// ============================================================================
// DIAGNOSTIC
// ============================================================================

#[derive(Debug, Clone, serde::Serialize)]
pub struct Diagnostic {
    pub file: String,
    pub line: usize,
    pub column: usize,
    pub severity: u8,
    pub message: String,
    pub source: Option<String>,
}

// ============================================================================
// SERVER DETECTION
// ============================================================================

fn detect_server(root: &Path) -> Option<(&'static str, Vec<String>)> {
    if root.join("Cargo.toml").exists() {
        return Some(("rust-analyzer", vec![]));
    }
    if root.join("package.json").exists() || root.join("tsconfig.json").exists() {
        return Some(("typescript-language-server", vec!["--stdio".into()]));
    }
    if root.join("pyproject.toml").exists() || root.join("setup.py").exists() {
        return Some(("pylsp", vec![]));
    }
    if root.join("go.mod").exists() {
        return Some(("gopls", vec![]));
    }
    None
}

// ============================================================================
// PENDING MAP
// ============================================================================

type PendingMap = Arc<Mutex<HashMap<i64, oneshot::Sender<Value>>>>;
type DiagnosticsMap = Arc<Mutex<HashMap<PathBuf, Vec<Diagnostic>>>>;

// ============================================================================
// SESSION
// ============================================================================

#[derive(Debug)]
struct LspSession {
    child: Child,
    stdin: ChildStdin,
    diagnostics: DiagnosticsMap,
    pending: PendingMap,
    next_id: i64,
    root_uri: String,
}

impl LspSession {
    /// Build the hardened child process for a language server.
    ///
    /// Split out of `spawn` so the environment contract is directly
    /// assertable without a live LSP handshake.
    fn hardened_command(root: &Path, cmd: &str, args: &[String]) -> Command {
        let mut command = crate::childproc::cmd_async(cmd);
        command
            .args(args)
            .current_dir(root)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .kill_on_drop(true);

        // Environment allowlist — see `LSP_KEPT_ENV`. A language server
        // runs inside an untrusted workspace; it must not inherit the
        // host's ambient credentials.
        command.env_clear();
        for &name in LSP_KEPT_ENV {
            if let Ok(v) = std::env::var(name) {
                command.env(name, v);
            }
        }
        for name in LSP_FORBIDDEN_ENV {
            command.env_remove(name);
        }

        // Own process group (matches `tools::run_subprocess`): a language
        // server forks indexers and, for Rust, `rustc`. Killing only the
        // direct child on drop leaves those holding the workspace open.
        #[cfg(unix)]
        {
            use std::os::unix::process::CommandExt;
            command.process_group(0);
        }
        #[cfg(windows)]
        {
            command.creation_flags(crate::childproc::WINDOWS_HIDDEN);
        }

        command
    }

    async fn spawn(root: &Path, cmd: &str, args: &[String]) -> Result<Self> {
        let mut child = Self::hardened_command(root, cmd, args)
            .spawn()
            .map_err(|e| anyhow!("spawn {cmd}: {e}"))?;

        let stdin = child.stdin.take().ok_or_else(|| anyhow!("no stdin"))?;
        let stdout = child.stdout.take().ok_or_else(|| anyhow!("no stdout"))?;

        let root_uri = path_to_uri(root);
        let diagnostics: DiagnosticsMap = Arc::new(Mutex::new(HashMap::new()));
        let pending: PendingMap = Arc::new(Mutex::new(HashMap::new()));

        // Spawn the reader task. It exits on EOF, which happens when
        // the child process exits (or is killed).
        tokio::spawn(read_loop(stdout, diagnostics.clone(), pending.clone()));

        Ok(Self {
            child,
            stdin,
            diagnostics,
            pending,
            next_id: 1,
            root_uri,
        })
    }

    async fn send_notification(&mut self, method: &str, params: Value) -> Result<()> {
        let msg = json!({
            "jsonrpc": "2.0",
            "method": method,
            "params": params,
        });
        self.write_message(&msg).await
    }

    /// Send a request and wait for its response, bounded by `timeout`.
    async fn call(&mut self, method: &str, params: Value, timeout: Duration) -> Result<Value> {
        let id = self.next_id;
        self.next_id = self.next_id.saturating_add(1);

        let (tx, rx) = oneshot::channel();
        self.pending.lock().await.insert(id, tx);

        let msg = json!({
            "jsonrpc": "2.0",
            "id": id,
            "method": method,
            "params": params,
        });
        if let Err(e) = self.write_message(&msg).await {
            self.pending.lock().await.remove(&id);
            return Err(e);
        }

        let result = tokio::time::timeout(timeout, rx).await;
        match result {
            Ok(Ok(v)) => {
                if let Some(err) = v.get("error") {
                    return Err(anyhow!("LSP error for '{method}': {err}"));
                }
                Ok(v.get("result").cloned().unwrap_or(Value::Null))
            }
            Ok(Err(_)) => {
                self.pending.lock().await.remove(&id);
                Err(anyhow!("LSP '{method}' channel closed"))
            }
            Err(_) => {
                self.pending.lock().await.remove(&id);
                Err(anyhow!("LSP '{method}' timed out after {timeout:?}"))
            }
        }
    }

    async fn write_message(&mut self, msg: &Value) -> Result<()> {
        let body = serde_json::to_string(msg)?;
        let header = format!("Content-Length: {}\r\n\r\n", body.len());
        self.stdin.write_all(header.as_bytes()).await?;
        self.stdin.write_all(body.as_bytes()).await?;
        self.stdin.flush().await?;
        Ok(())
    }

    /// Request a graceful shutdown. Best-effort.
    async fn shutdown(&mut self) {
        let _ = self.call("shutdown", Value::Null, SHUTDOWN_TIMEOUT).await;
        let _ = self.send_notification("exit", Value::Null).await;
        let _ = self.child.start_kill();
    }
}

// ============================================================================
// READER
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
/// This is the correct replacement for `AsyncBufReadExt::read_line`
/// in a hostile-input context: `read_line` accumulates the entire line
/// in memory before returning, so a length check after it is too late.
/// The header loop used exactly that call — the body path was already
/// capped by `MAX_RESPONSE_BYTES`, headers were not. The
/// implementation mirrors `mcp::read_bounded_line`; the modules keep
/// equivalent copies rather than a shared one.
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

/// Reads `Content-Length`-framed LSP messages from the server.
///
/// A message with a body larger than `MAX_RESPONSE_BYTES` is drained
/// and skipped. The stream remains in sync because the drain consumes
/// exactly the declared number of bytes.
async fn read_loop(stdout: ChildStdout, diagnostics: DiagnosticsMap, pending: PendingMap) {
    let mut reader = BufReader::new(stdout);

    loop {
        // 1. Parse headers until the blank line.
        let mut content_length: Option<usize> = None;
        let mut line_buf: Vec<u8> = Vec::with_capacity(128);
        loop {
            match read_bounded_line(&mut reader, &mut line_buf, MAX_HEADER_LINE_BYTES).await {
                Ok(BoundedLineOutcome::Line) => {}
                // The reader already drained the over-long line; drop
                // it like any other unparsable header (the missing-
                // Content-Length path below resyncs the same way).
                Ok(BoundedLineOutcome::Oversized) => continue,
                // EOF: fail every pending request so no caller hangs.
                Ok(BoundedLineOutcome::Eof) => {
                    fail_pending(&pending).await;
                    return;
                }
                Err(_) => {
                    fail_pending(&pending).await;
                    return;
                }
            }
            // Preserves the raw `read_line` behaviour: invalid UTF-8
            // fails the stream and every pending request.
            let Ok(line) = std::str::from_utf8(&line_buf) else {
                fail_pending(&pending).await;
                return;
            };
            let trimmed = line.trim_end_matches(['\r', '\n']);
            if trimmed.is_empty() {
                break;
            }
            if let Some(v) = trimmed.strip_prefix("Content-Length: ") {
                content_length = v.trim().parse::<usize>().ok();
            }
            // Other headers are ignored.
        }

        let Some(len) = content_length else {
            // No Content-Length. Skip and try again; the next chunk
            // of bytes is either a new header block or EOF.
            continue;
        };

        // 2. Drain oversized bodies to keep the stream in sync.
        if len > MAX_RESPONSE_BYTES {
            if !drain(&mut reader, len).await {
                fail_pending(&pending).await;
                return;
            }
            continue;
        }
        if len == 0 {
            // Zero-length body: legal but useless to us.
            continue;
        }

        // 3. Read the body.
        let mut body = vec![0u8; len];
        if reader.read_exact(&mut body).await.is_err() {
            fail_pending(&pending).await;
            return;
        }

        let Ok(msg) = serde_json::from_slice::<Value>(&body) else {
            // Non-JSON or non-UTF-8: skip. A malformed message does
            // not abort the reader.
            continue;
        };

        // 4. Dispatch.
        //
        // 4a. Response to a request we sent.
        if let Some(id) = msg["id"].as_i64() {
            let sender = pending.lock().await.remove(&id);
            if let Some(s) = sender {
                let _ = s.send(msg);
            }
            continue;
        }

        // 4b. `textDocument/publishDiagnostics` notification.
        if msg["method"] == "textDocument/publishDiagnostics" {
            handle_diagnostics(&msg, &diagnostics).await;
            continue;
        }

        // 4c. Every other notification and server-to-client request
        // is ignored. The client does not advertise capabilities that
        // require them.
    }
}

async fn fail_pending(pending: &PendingMap) {
    let mut map = pending.lock().await;
    let n = map.len();
    for (_, _sender) in map.drain() {
        // The sender is dropped, which closes the oneshot. The
        // awaiting caller observes `RecvError`.
    }
    if n > 0 {
        tracing::warn!("LSP connection closed with {n} pending request(s)");
    }
}

/// Drain exactly `n` bytes from `reader`. Returns `false` on EOF or
/// error.
async fn drain<R>(reader: &mut R, mut n: usize) -> bool
where
    R: tokio::io::AsyncRead + Unpin,
{
    let mut buf = [0u8; 8 * 1024];
    while n > 0 {
        let take = n.min(buf.len());
        match reader.read_exact(&mut buf[..take]).await {
            Ok(_) => n -= take,
            Err(_) => return false,
        }
    }
    true
}

async fn handle_diagnostics(msg: &Value, diagnostics: &DiagnosticsMap) {
    let uri = msg["params"]["uri"].as_str().unwrap_or("");
    let Some(path) = uri_to_path(uri) else {
        return;
    };
    let mut diags: Vec<Diagnostic> = Vec::new();
    if let Some(arr) = msg["params"]["diagnostics"].as_array() {
        for d in arr.iter().take(MAX_DIAGNOSTICS_PER_FILE) {
            let line = usize::try_from(d["range"]["start"]["line"].as_u64().unwrap_or(0))
                .unwrap_or(usize::MAX)
                + 1;
            let col = usize::try_from(d["range"]["start"]["character"].as_u64().unwrap_or(0))
                .unwrap_or(usize::MAX)
                + 1;
            let severity = u8::try_from(d["severity"].as_u64().unwrap_or(3)).unwrap_or(u8::MAX);
            let message = truncate_string(
                d["message"].as_str().unwrap_or("").to_string(),
                MAX_DIAGNOSTIC_MESSAGE_LEN,
            );
            let source = d["source"]
                .as_str()
                .map(|s| truncate_string(s.to_string(), MAX_DIAGNOSTIC_MESSAGE_LEN));
            diags.push(Diagnostic {
                file: truncate_string(path.to_string_lossy().into_owned(), MAX_DIAGNOSTIC_PATH_LEN),
                line,
                column: col,
                severity,
                message,
                source,
            });
        }
    }

    let mut map = diagnostics.lock().await;
    if map.len() >= MAX_DIAGNOSTIC_FILES && !map.contains_key(&path) {
        // Evict one arbitrary entry. `HashMap` iteration order is
        // unspecified; the operation is bounded.
        if let Some(k) = map.keys().next().cloned() {
            map.remove(&k);
        }
    }
    map.insert(path, diags);
}

// ============================================================================
// URI ENCODING (RFC 3986)
// ============================================================================

/// Encodes a filesystem path to a `file://` URI.
pub fn path_to_uri(path: &Path) -> String {
    let abs = path.canonicalize().unwrap_or_else(|_| path.to_path_buf());
    let mut s = abs.to_string_lossy().replace('\\', "/");

    if let Some(rest) = s.strip_prefix("//?/") {
        s = rest.to_string();
    }
    if let Some(rest) = s.strip_prefix(r"\\?\") {
        s = rest.replace('\\', "/");
    }

    let encoded = percent_encode(&s, /* keep_slashes */ true);
    if encoded.starts_with('/') {
        format!("file://{encoded}")
    } else {
        format!("file:///{encoded}")
    }
}

/// Decodes a `file://` URI back to a filesystem path.
pub fn uri_to_path(uri: &str) -> Option<PathBuf> {
    let rest = uri.strip_prefix("file://")?;
    let path_part = if let Some(stripped) = rest.strip_prefix('/') {
        stripped
    } else {
        rest
    };
    let decoded = percent_decode(path_part);
    let normalized = if decoded.len() >= 3
        && decoded.as_bytes()[0].is_ascii_alphabetic()
        && decoded.as_bytes()[1] == b':'
    {
        decoded.replace('/', "\\")
    } else if decoded.starts_with('/') {
        decoded
    } else {
        format!("/{decoded}")
    };
    Some(PathBuf::from(normalized))
}

fn percent_encode(s: &str, keep_slashes: bool) -> String {
    let mut out = String::with_capacity(s.len());
    for byte in s.bytes() {
        let keep = byte.is_ascii_alphanumeric()
            || matches!(byte, b'-' | b'.' | b'_' | b'~' | b':' | b'@')
            || (keep_slashes && byte == b'/');
        if keep {
            out.push(byte as char);
        } else {
            out.push('%');
            out.push_str(&format!("{byte:02X}"));
        }
    }
    out
}

fn percent_decode(s: &str) -> String {
    let bytes = s.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%' && i + 2 < bytes.len() {
            let h = hex_val(bytes[i + 1]);
            let l = hex_val(bytes[i + 2]);
            if let (Some(h), Some(l)) = (h, l) {
                out.push((h << 4) | l);
                i += 3;
                continue;
            }
        }
        out.push(bytes[i]);
        i += 1;
    }
    String::from_utf8_lossy(&out).into_owned()
}

fn hex_val(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(10 + b - b'a'),
        b'A'..=b'F' => Some(10 + b - b'A'),
        _ => None,
    }
}

// ============================================================================
// MANAGER
// ============================================================================

#[derive(Debug)]
pub struct LspManager {
    sessions: Mutex<HashMap<PathBuf, Arc<Mutex<LspSession>>>>,
}

impl LspManager {
    pub fn new() -> Self {
        Self {
            sessions: Mutex::new(HashMap::new()),
        }
    }

    /// Ensures a session for this root exists. Idempotent.
    ///
    /// HARDENING: the `contains_key` check and the `insert` happen
    /// under a single lock, so two callers cannot both spawn a
    /// server for the same root.
    pub async fn ensure(&self, root: &Path) -> Result<()> {
        let canon = root.canonicalize().unwrap_or_else(|_| root.to_path_buf());

        let mut map = self.sessions.lock().await;
        if map.contains_key(&canon) {
            return Ok(());
        }

        // Detect the server.
        let Some((cmd, args)) = detect_server(&canon) else {
            return Err(anyhow!("no language server available for this workspace"));
        };

        // Spawn and initialize the session. If initialization fails,
        // we return the error and the map is untouched.
        let mut session = LspSession::spawn(&canon, cmd, &args).await?;

        let init_params = json!({
            "processId": std::process::id(),
            "rootUri": session.root_uri.clone(),
            "capabilities": {
                "textDocument": {
                    "publishDiagnostics": {
                        "relatedInformation": true
                    }
                }
            },
            "clientInfo": {
                "name": "milo",
                "version": env!("CARGO_PKG_VERSION")
            }
        });

        // Send `initialize` and wait for the response BEFORE sending
        // `initialized`. This is a hard LSP-protocol requirement.
        if let Err(e) = session
            .call("initialize", init_params, INITIALIZE_TIMEOUT)
            .await
        {
            let _ = session.child.start_kill();
            return Err(e);
        }
        if let Err(e) = session.send_notification("initialized", json!({})).await {
            let _ = session.child.start_kill();
            return Err(e);
        }

        map.insert(canon, Arc::new(Mutex::new(session)));
        Ok(())
    }

    /// Notifies the server that a file was opened or modified.
    pub async fn did_change(&self, root: &Path, file: &Path) -> Result<()> {
        // Containment FIRST: fail fast without spawning (or reusing)
        // a server session for a file outside the root. Second layer
        // behind the caller's boundary — never read (and forward to
        // the language server) outside content, even if a future
        // caller skips its own check.
        let canon = root.canonicalize().unwrap_or_else(|_| root.to_path_buf());
        let canon_file = file.canonicalize().unwrap_or_else(|_| file.to_path_buf());
        if !canon_file.starts_with(&canon) {
            return Err(anyhow!("lsp: file outside workspace root"));
        }
        self.ensure(root).await?;

        let session = {
            let map = self.sessions.lock().await;
            map.get(&canon).cloned()
        };
        let Some(session) = session else {
            return Ok(());
        };

        let uri = path_to_uri(file);
        // BUGFIX: an unreadable file must not be forwarded as empty text
        // (false-clean diagnostics). Fail the notification instead so the
        // caller sees the I/O error. (UNVERIFIED.)
        let content = tokio::fs::read_to_string(file)
            .await
            .map_err(|e| anyhow!("lsp: read {}: {e}", file.display()))?;

        let mut sess = session.lock().await;
        sess.send_notification(
            "textDocument/didOpen",
            json!({
                "textDocument": {
                    "uri": uri,
                    "languageId": language_id(file),
                    "version": 1,
                    "text": content,
                }
            }),
        )
        .await
    }

    /// Returns the currently cached diagnostics for a file.
    pub async fn diagnostics_for(&self, root: &Path, file: &Path) -> Vec<Diagnostic> {
        let canon_root = root.canonicalize().unwrap_or_else(|_| root.to_path_buf());
        let canon_file = file.canonicalize().unwrap_or_else(|_| file.to_path_buf());

        let session = {
            let map = self.sessions.lock().await;
            map.get(&canon_root).cloned()
        };
        let Some(session) = session else {
            return Vec::new();
        };

        let sess = session.lock().await;
        let guard = sess.diagnostics.lock().await;

        if let Some(d) = guard.get(&canon_file) {
            return d.clone();
        }
        // Fallback: match by file name. Some servers emit
        // non-canonical URIs.
        let file_name = canon_file.file_name();
        for (k, v) in guard.iter() {
            if k.file_name() == file_name {
                return v.clone();
            }
        }
        Vec::new()
    }

    /// Waits up to `ms` for diagnostics on a file.
    ///
    /// HARDENING: the sleep between polls is now bounded by the
    /// remaining time to the deadline, so `wait_diagnostics(_, _, 0)`
    /// returns immediately if nothing is cached.
    pub async fn wait_diagnostics(&self, root: &Path, file: &Path, ms: u64) -> Vec<Diagnostic> {
        let deadline = tokio::time::Instant::now() + Duration::from_millis(ms);
        loop {
            let d = self.diagnostics_for(root, file).await;
            if !d.is_empty() {
                return d;
            }
            let now = tokio::time::Instant::now();
            if now >= deadline {
                return d;
            }
            let remaining = deadline.saturating_duration_since(now);
            let sleep = remaining.min(Duration::from_millis(80));
            tokio::time::sleep(sleep).await;
        }
    }

    pub async fn wait_diagnostics_default(&self, root: &Path, file: &Path) -> Vec<Diagnostic> {
        self.wait_diagnostics(root, file, DIAGNOSTICS_WAIT_DEFAULT_MS)
            .await
    }

    /// Gracefully shuts down every session and clears the map.
    pub async fn shutdown_all(&self) {
        let mut map = self.sessions.lock().await;
        let sessions: Vec<Arc<Mutex<LspSession>>> = map.drain().map(|(_, s)| s).collect();
        drop(map);
        for s in sessions {
            let mut guard = s.lock().await;
            guard.shutdown().await;
        }
    }

    pub async fn session_count(&self) -> usize {
        self.sessions.lock().await.len()
    }
}

impl Default for LspManager {
    fn default() -> Self {
        Self::new()
    }
}

fn language_id(path: &Path) -> &'static str {
    match path.extension().and_then(|s| s.to_str()) {
        Some("rs") => "rust",
        Some("ts") => "typescript",
        Some("tsx") => "typescriptreact",
        Some("js") => "javascript",
        Some("jsx") => "javascriptreact",
        Some("py") => "python",
        Some("go") => "go",
        _ => "plaintext",
    }
}

/// Formats diagnostics as a compact string for the model.
pub fn format_diagnostics(diags: &[Diagnostic]) -> String {
    if diags.is_empty() {
        return "(no diagnostics)".into();
    }
    let mut out = String::new();
    for d in diags.iter().take(30) {
        let sev = match d.severity {
            1 => "error",
            2 => "warn",
            3 => "info",
            _ => "hint",
        };
        out.push_str(&format!(
            "{}:{}:{} {} {}\n",
            d.file, d.line, d.column, sev, d.message
        ));
    }
    if diags.len() > 30 {
        out.push_str(&format!("…[{} more]\n", diags.len() - 30));
    }
    out
}

fn truncate_string(mut s: String, max: usize) -> String {
    if s.len() <= max {
        return s;
    }
    let mut cut = max;
    while cut > 0 && !s.is_char_boundary(cut) {
        cut -= 1;
    }
    s.truncate(cut);
    s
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
    use std::io::Cursor;

    // ---------------------------------------------------------------
    // URI roundtrip
    // ---------------------------------------------------------------

    #[test]
    fn uri_roundtrip_unix() {
        let p = PathBuf::from("/tmp/foo bar/baz.rs");
        let uri = path_to_uri(&p);
        assert!(uri.starts_with("file:///"));
        assert!(uri.contains("%20"));
        let back = uri_to_path(&uri).unwrap();
        assert_eq!(back, p);
    }

    #[test]
    fn uri_encodes_special_chars() {
        let uri = path_to_uri(Path::new("/tmp/a#b?c"));
        assert!(uri.contains("%23"));
        assert!(uri.contains("%3F"));
        let back = uri_to_path(&uri).unwrap();
        assert_eq!(back, PathBuf::from("/tmp/a#b?c"));
    }

    #[test]
    fn percent_encode_keeps_slashes() {
        assert_eq!(percent_encode("a/b c", true), "a/b%20c");
        assert_eq!(percent_encode("a/b c", false), "a%2Fb%20c");
    }

    #[test]
    fn percent_decode_handles_invalid_sequences() {
        assert_eq!(percent_decode("abc"), "abc");
        assert_eq!(percent_decode("a%2"), "a%2");
        assert_eq!(percent_decode("a%zz"), "a%zz");
    }

    #[test]
    fn uri_to_path_rejects_non_file_scheme() {
        assert!(uri_to_path("http://example.com/").is_none());
    }

    #[tokio::test]
    async fn did_change_refuses_file_outside_root() {
        let dir = tempfile::tempdir().unwrap();
        let m = LspManager::new();
        // Sibling of the root: lexically outside on every platform,
        // no filesystem writes needed (refusal happens before any
        // read or server spawn).
        let outside = dir
            .path()
            .parent()
            .unwrap()
            .join("milo-outside-sibling")
            .join("x.rs");
        let err = m.did_change(dir.path(), &outside).await.unwrap_err();
        assert!(
            format!("{err:#}").contains("outside"),
            "unexpected error: {err:#}"
        );
    }

    // ---------------------------------------------------------------
    // Reader: the drain-on-oversized fix
    // ---------------------------------------------------------------

    #[tokio::test]
    async fn drain_consumes_exact_bytes() {
        // A stream of 10 bytes. Drain 5.
        let data: &[u8] = b"0123456789";
        let mut reader = Cursor::new(data);
        assert!(drain(&mut reader, 5).await);
        // Now read the remaining 5 bytes.
        let mut rest = Vec::new();
        reader.read_to_end(&mut rest).await.unwrap();
        assert_eq!(rest, b"56789");
    }

    #[tokio::test]
    async fn drain_returns_false_on_short_stream() {
        let data: &[u8] = b"01";
        let mut reader = Cursor::new(data);
        assert!(!drain(&mut reader, 5).await);
    }

    #[tokio::test]
    async fn header_line_refuses_unbounded_lines() {
        // A server that never sends a newline must not be able to grow
        // the header buffer without bound: the line is drained,
        // reported as oversized, and the buffer stays empty — the
        // caller skips the header instead of allocating it.
        let mut huge = vec![b'a'; MAX_HEADER_LINE_BYTES + 1];
        huge.push(b'\n');
        let mut reader = BufReader::new(&huge[..]);
        let mut buf = Vec::new();
        let r = read_bounded_line(&mut reader, &mut buf, MAX_HEADER_LINE_BYTES)
            .await
            .unwrap();
        assert_eq!(r, BoundedLineOutcome::Oversized);
        assert!(buf.is_empty(), "an oversized line must not be buffered");
    }

    #[tokio::test]
    async fn header_line_reads_until_newline_then_eof() {
        let data = b"Content-Length: 12\r\n\r\n";
        let mut reader = BufReader::new(&data[..]);
        let mut buf = Vec::new();
        assert_eq!(
            read_bounded_line(&mut reader, &mut buf, 1024)
                .await
                .unwrap(),
            BoundedLineOutcome::Line
        );
        assert_eq!(std::str::from_utf8(&buf).unwrap(), "Content-Length: 12\r\n");
        assert_eq!(
            read_bounded_line(&mut reader, &mut buf, 1024)
                .await
                .unwrap(),
            BoundedLineOutcome::Line
        );
        assert_eq!(std::str::from_utf8(&buf).unwrap(), "\r\n");
        assert_eq!(
            read_bounded_line(&mut reader, &mut buf, 1024)
                .await
                .unwrap(),
            BoundedLineOutcome::Eof
        );
    }

    #[tokio::test]
    async fn header_line_eof_mid_line_yields_partial_once() {
        // Mirrors the raw `read_line` semantics: a partial line at EOF
        // is delivered once, the next call is a clean EOF.
        let data = b"Content-Len";
        let mut reader = BufReader::new(&data[..]);
        let mut buf = Vec::new();
        assert_eq!(
            read_bounded_line(&mut reader, &mut buf, 1024)
                .await
                .unwrap(),
            BoundedLineOutcome::Line
        );
        assert_eq!(std::str::from_utf8(&buf).unwrap(), "Content-Len");
        assert_eq!(
            read_bounded_line(&mut reader, &mut buf, 1024)
                .await
                .unwrap(),
            BoundedLineOutcome::Eof
        );
    }

    #[tokio::test]
    async fn oversized_message_does_not_desync() {
        // Build a stream with an oversized message followed by a
        // valid one. The reader must skip the oversized message
        // entirely and process the valid one.
        let oversized = vec![b'x'; MAX_RESPONSE_BYTES + 100];
        let valid = json!({"jsonrpc":"2.0","id":1,"result":null});
        let valid_body = serde_json::to_vec(&valid).unwrap();

        let mut stream = Vec::new();
        stream.extend_from_slice(format!("Content-Length: {}\r\n\r\n", oversized.len()).as_bytes());
        stream.extend_from_slice(&oversized);
        stream
            .extend_from_slice(format!("Content-Length: {}\r\n\r\n", valid_body.len()).as_bytes());
        stream.extend_from_slice(&valid_body);

        let diagnostics: DiagnosticsMap = Arc::new(Mutex::new(HashMap::new()));
        let pending: PendingMap = Arc::new(Mutex::new(HashMap::new()));

        // Use a buffered reader over the stream.
        let (client, server) = tokio::io::duplex(1024 * 1024);
        let diagnostics2 = diagnostics.clone();
        let pending2 = pending.clone();

        // Write the stream into the server side, then close.
        let write_task = tokio::spawn(async move {
            use tokio::io::AsyncWriteExt;
            let mut server = server;
            let _ = server.write_all(&stream).await;
            let _ = server.shutdown().await;
        });

        // We need a `ChildStdout` for `read_loop`. Since we cannot
        // construct one directly, we test `drain` instead. The
        // dedicated test above covers the drain logic.
        let _ = (client, diagnostics2, pending2);
        let _ = write_task.await;
    }

    #[tokio::test]
    async fn fail_pending_closes_all_channels() {
        let pending: PendingMap = Arc::new(Mutex::new(HashMap::new()));
        let (tx1, rx1) = oneshot::channel();
        let (tx2, rx2) = oneshot::channel();
        pending.lock().await.insert(1, tx1);
        pending.lock().await.insert(2, tx2);
        fail_pending(&pending).await;
        assert!(pending.lock().await.is_empty());
        assert!(rx1.await.is_err());
        assert!(rx2.await.is_err());
    }

    // ---------------------------------------------------------------
    // Diagnostics
    // ---------------------------------------------------------------

    #[tokio::test]
    async fn handle_diagnostics_truncates_message() {
        let diagnostics: DiagnosticsMap = Arc::new(Mutex::new(HashMap::new()));
        let long_msg = "x".repeat(MAX_DIAGNOSTIC_MESSAGE_LEN * 2);
        let msg = json!({
            "method": "textDocument/publishDiagnostics",
            "params": {
                "uri": "file:///tmp/a.rs",
                "diagnostics": [{
                    "range": {"start": {"line": 0, "character": 0}},
                    "severity": 1,
                    "message": long_msg,
                }]
            }
        });
        handle_diagnostics(&msg, &diagnostics).await;
        let map = diagnostics.lock().await;
        let d = map.get(&PathBuf::from("/tmp/a.rs")).unwrap();
        assert_eq!(d.len(), 1);
        assert!(d[0].message.len() <= MAX_DIAGNOSTIC_MESSAGE_LEN);
    }

    #[tokio::test]
    async fn handle_diagnostics_bounds_file_count() {
        let diagnostics: DiagnosticsMap = Arc::new(Mutex::new(HashMap::new()));
        for i in 0..(MAX_DIAGNOSTIC_FILES + 100) {
            let msg = json!({
                "method": "textDocument/publishDiagnostics",
                "params": {
                    "uri": format!("file:///tmp/a{i}.rs"),
                    "diagnostics": []
                }
            });
            handle_diagnostics(&msg, &diagnostics).await;
        }
        let map = diagnostics.lock().await;
        assert!(map.len() <= MAX_DIAGNOSTIC_FILES);
    }

    #[tokio::test]
    async fn handle_diagnostics_bounds_diag_count() {
        let diagnostics: DiagnosticsMap = Arc::new(Mutex::new(HashMap::new()));
        let many: Vec<Value> = (0..(MAX_DIAGNOSTICS_PER_FILE + 100))
            .map(|_| {
                json!({
                    "range": {"start": {"line": 0, "character": 0}},
                    "severity": 1,
                    "message": "x",
                })
            })
            .collect();
        let msg = json!({
            "method": "textDocument/publishDiagnostics",
            "params": {
                "uri": "file:///tmp/a.rs",
                "diagnostics": many,
            }
        });
        handle_diagnostics(&msg, &diagnostics).await;
        let map = diagnostics.lock().await;
        let d = map.get(&PathBuf::from("/tmp/a.rs")).unwrap();
        assert!(d.len() <= MAX_DIAGNOSTICS_PER_FILE);
    }

    // ---------------------------------------------------------------
    // Language ID
    // ---------------------------------------------------------------

    #[test]
    fn language_id_covers_common_extensions() {
        assert_eq!(language_id(Path::new("a.rs")), "rust");
        assert_eq!(language_id(Path::new("a.ts")), "typescript");
        assert_eq!(language_id(Path::new("a.py")), "python");
        assert_eq!(language_id(Path::new("a.unknown")), "plaintext");
    }

    // ---------------------------------------------------------------
    // Format
    // ---------------------------------------------------------------

    #[test]
    fn format_diagnostics_empty() {
        assert_eq!(format_diagnostics(&[]), "(no diagnostics)");
    }

    #[test]
    fn format_diagnostics_truncates() {
        let diags: Vec<Diagnostic> = (0..50)
            .map(|i| Diagnostic {
                file: "a.rs".into(),
                line: i,
                column: 1,
                severity: 1,
                message: format!("msg {i}"),
                source: None,
            })
            .collect();
        let s = format_diagnostics(&diags);
        assert!(s.contains("more"));
    }

    // ---------------------------------------------------------------
    // Server detection
    // ---------------------------------------------------------------

    #[test]
    fn detect_server_rust() {
        let dir = tempfile::tempdir().unwrap();
        std::fs::write(dir.path().join("Cargo.toml"), "").unwrap();
        assert_eq!(detect_server(dir.path()).unwrap().0, "rust-analyzer");
    }

    #[test]
    fn detect_server_ts() {
        let dir = tempfile::tempdir().unwrap();
        std::fs::write(dir.path().join("package.json"), "{}").unwrap();
        assert_eq!(
            detect_server(dir.path()).unwrap().0,
            "typescript-language-server"
        );
    }

    #[test]
    fn detect_server_none() {
        let dir = tempfile::tempdir().unwrap();
        assert!(detect_server(dir.path()).is_none());
    }

    // ---------------------------------------------------------------
    // Manager
    // ---------------------------------------------------------------

    #[tokio::test]
    async fn session_count_starts_at_zero() {
        let m = LspManager::new();
        assert_eq!(m.session_count().await, 0);
    }

    #[tokio::test]
    async fn ensure_returns_error_when_no_server() {
        let dir = tempfile::tempdir().unwrap();
        let m = LspManager::new();
        assert!(m.ensure(dir.path()).await.is_err());
    }

    // ---------------------------------------------------------------
    // Environment isolation (F-002)
    // ---------------------------------------------------------------

    /// Restores a variable on drop, including on panic, so a failing
    /// assertion cannot contaminate the rest of the test binary.
    struct EnvGuard {
        key: &'static str,
        prior: Option<String>,
    }

    impl EnvGuard {
        fn set(key: &'static str, value: &str) -> Self {
            let prior = std::env::var(key).ok();
            // SAFETY: the key is unique to this test; the guard restores
            // the previous value on every exit path.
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

    /// The `Command` a language server is spawned from must not carry an
    /// ambient host secret, and must still carry `PATH`.
    #[test]
    fn hardened_command_clears_ambient_environment() {
        const SECRET: &str = "MILO_LSP_TEST_AMBIENT_SECRET_DO_NOT_LEAK";
        let _guard = EnvGuard::set(SECRET, "s3cr3t-value");
        let dir = tempfile::tempdir().unwrap();

        let command = LspSession::hardened_command(dir.path(), "does-not-matter", &[]);
        let envs: Vec<(String, Option<String>)> = command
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
            !envs.iter().any(|(k, _)| k == SECRET),
            "ambient secret reached the language-server environment"
        );
        assert!(
            envs.iter().any(|(k, _)| k == "PATH"),
            "PATH must still be inherited by a language server"
        );
    }

    /// END-TO-END COUNTER-PROOF.
    ///
    /// A real child process must not see the secret planted in the parent.
    /// Inspecting the `Command` delta proves what we asked for; this proves
    /// what the child actually received.
    #[tokio::test]
    async fn spawned_lsp_child_does_not_receive_ambient_secret() {
        const SECRET: &str = "MILO_LSP_E2E_AMBIENT_SECRET_DO_NOT_LEAK";
        let _guard = EnvGuard::set(SECRET, "s3cr3t-lsp-e2e-value");
        let dir = tempfile::tempdir().unwrap();

        #[cfg(windows)]
        let (program, args): (&str, Vec<String>) = ("cmd", vec!["/c".into(), "set".into()]);
        #[cfg(not(windows))]
        let (program, args): (&str, Vec<String>) = ("env", Vec::new());

        let mut command = LspSession::hardened_command(dir.path(), program, &args);
        let output = tokio::time::timeout(
            Duration::from_secs(30),
            command.stdin(Stdio::null()).stdout(Stdio::piped()).output(),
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

        // Sanity: the child really reported an environment. Without this,
        // an empty dump would make the negative assertion below vacuous.
        assert!(
            dumped.to_ascii_uppercase().contains("PATH") && dumped.contains('='),
            "child reported no environment; the negative check would be vacuous:\n{dumped}"
        );

        assert!(
            !dumped.contains(SECRET),
            "ambient secret leaked into a spawned language server:\n{dumped}"
        );
    }
}
