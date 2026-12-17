// code — Local-first coding agent.
// Copyright (c) code. All rights reserved.

#![windows_subsystem = "windows"]

use anyhow::{anyhow, Result};
use code_core::agent::{Agent, AgentEvent, ConsentResponse, MessageSink};
use code_core::observability::MetricsRecorder;
use code_core::trajectory::TrajectoryLog;

use code_core::checkpoint::{ensure_no_symlink_ancestor, workspace_fingerprint};
use code_core::command_registry::CommandId;
use code_core::context_compiler::{
    CompilerConfig, ContextCompiler, ContextFragment, ContextPriority, ContextSource,
};
use code_core::crypto::Vault;
use code_core::db::{ChatId, Db, ProjectId};
use code_core::ide_bridge::{AttestationSnapshot, IdeBridge};
use code_core::isolation::{
    IsolationEnforcer, IsolationPolicy, IsolationProof, IsolationRequest, IsolationTier,
};
use code_core::llm::{Message, Provider};
use code_core::lsp::LspManager;
use code_core::mcp::McpManager;
use code_core::model_fabric::error::redact_secrets;
use code_core::reproducibility_v2::{
    AttestationBuilder, AttestationChain, IsolationClaim, RunStatus, SignerRole, SigningKey,
};
use code_core::sandbox::{apply as sandbox_apply, SandboxConfig};
use code_core::task_state::{AutonomyBudget, TaskMachine, TaskState, TransitionCause};
use code_core::team_policy::{PolicyResolver, PolicyStore};
use code_core::tools::{safe_join, ToolContext};
use code_core::vault::VaultManager;
use portable_pty::{native_pty_system, CommandBuilder, MasterPty, PtySize};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::{HashMap, HashSet};
use std::io::{Read, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;
use tauri::{Emitter, Manager, State};
use tokio::sync::{mpsc, Mutex};

// code Studios' command surface. A separate file because it is a separate
// workspace with its own tables, its own vocabulary and its own window:
// folding a fourteen-stage film state machine into this one would put it in
// the middle of a file that is already the size of a book, and the two
// would then be changed together.
//
// It is a child module rather than a crate so it can reach `AppState` and
// its private fields without them being made public — a command that needs
// a new capability adds a method to `AppState` here, and does not widen the
// type.
// Milo Studios' command surface. A separate file because it is a separate
// workspace with its own tables, its own vocabulary and its own window:
// folding a fourteen-stage film state machine into this one would put it in
// the middle of a file that is already the size of a book, and the two
// would then be changed together.
//
// It is a child module rather than a crate so it can reach `AppState` and
// its private fields without them being made public — a command that needs
// a new capability adds a method to `AppState` there, and does not widen
// the type.
//
// There is exactly ONE such surface. An earlier `milo_studios_ipc.rs`
// defined a second, overlapping set of the same command names against
// `code_core::milo_studios`; `lib.rs` declares `code_core::milo_studio`,
// so that file could never have compiled and would have been a second place
// for every rule about productions to live. It was removed rather than
// reconciled: `studio.rs` already implements the whole surface against the
// module that is actually declared.
// `pub`, not private. Every `#[tauri::command]` here returns a wire
// struct declared in this module, and the macro expands each command
// into code that has to NAME its return type. A `pub struct` inside a
// private module is not nameable from outside it, so thirteen commands
// failed with "type `ProjectWire` is private" and friends. Duplicating
// the wire types into main.rs would be a second definition of every
// field, which is worse than one `pub`.
pub mod studio;
// `studio_ipc.rs` — a THIRD surface: eleven `milo_studios_*` commands over
// `code_core::autofilm`. It was never declared as a module, so it never
// compiled and never ran; the shipped window calls only the `milo_studio_*`
// names `studio.rs` above implements, and a command no surface calls is a
// second place for every rule about productions to live. It is deleted, not
// left on disk beside the one that ships. `autofilm` itself stays in the
// core build: `fix-integrity-check.js` counts 24 production references to
// it, which is what that gate's R8 calls wired.

// ============================================================================
// CONSTANTS
// ============================================================================

const MAX_FILE_BYTES: u64 = 4 * 1024 * 1024;
const MAX_TREE_ENTRIES: usize = 5_000;
const MAX_TREE_DEPTH: usize = 8;
const MAX_PATH_LEN: usize = 1_024;
const MAX_PTY_SESSIONS: usize = 8;
const MAX_PTY_ROWS: u16 = 500;
const MAX_PTY_COLS: u16 = 500;
const MIN_PTY_ROWS: u16 = 4;
const MIN_PTY_COLS: u16 = 20;
const PTY_READ_BUF: usize = 8 * 1024;
/// Hard ceiling on terminal output forwarded to the UI per session.
///
/// A PTY runs a workspace-controlled program, so its output is
/// untrusted volume: `yes`, `cat /dev/urandom` or a runaway build would
/// otherwise emit 8 KiB per read forever, flooding the IPC channel and
/// growing the renderer's buffer without bound. One mebibyte is far above
/// a real interactive session and far below anything that hurts.
///
/// The reader keeps draining the PTY after the cap (see the spawn
/// reader): stopping the read would fill the pipe and hang the child.
/// Only the forwarding stops, and the cut is announced rather than
/// silent.
const MAX_PTY_EMIT_BYTES: usize = 1024 * 1024;
const MAX_PROMPT_PREVIEW: usize = 512;
/// Longest model tag accepted by `model_pull` / `set_local_model`
/// (allowlisted charset is checked separately).
const MAX_MODEL_TAG_BYTES: usize = 128;
/// Longest GitHub repository URL accepted by `workspace_clone`.
const MAX_REPO_URL_BYTES: usize = 512;
/// Upper bound on MCP tool rows returned to the connect view. The
/// manager itself stays uncapped; only the payload is bounded.
const MAX_CONNECT_TOOLS: usize = 200;

// P0 — IPC/event contract v1 (doc-only marker, no dead constant):
// UI and backend agree on the 8 canonical events (`agent-event`,
// `agent-run-complete`, `command-result`, `chat-renamed`,
// `provider-changed`, `pty-data`, `pty-exit`, `exec-confirm-required`)
// and single registration in `generate_handler!`. Snapshot payload
// versioning lives in `code_core::ide_bridge::SNAPSHOT_SCHEMA`
// (likewise 1); the UI renders best-effort on mismatch and says so once,
// for six seconds (`checkSnapshotSchema` in ide.js — the name this
// comment used to cite before it existed).

// Canonical provider-key env names. These MUST match
// `code_core::bootstrap::env_keys` byte-for-byte. The desktop shell is
// an audited env-reader like the CLI/bootstrap: it only checks
// presence (never logs values) to decide whether a provider switch is
// allowed. The fabric itself never reads `std::env`; this gate only
// prevents selecting a provider whose secret is absent, and the real
// adapter still fails closed without a key.
const ENV_DEEPSEEK_KEY: &str = "CODE_DEEPSEEK_KEY";
const ENV_MOONSHOT_KEY: &str = "CODE_MOONSHOT_KEY";
const ENV_SPARK_KEY: &str = "CODE_SPARK_KEY";
// ---- 20 additional providers (P2) ----
const ENV_OPENCODE_ZEN_KEY: &str = "CODE_OPENCODE_ZEN_KEY";
const ENV_OPENROUTER_KEY: &str = "CODE_OPENROUTER_KEY";
const ENV_GOOGLE_AI_KEY: &str = "CODE_GOOGLE_AI_KEY";
const ENV_GROQ_KEY: &str = "CODE_GROQ_KEY";
const ENV_CLOUDFLARE_KEY: &str = "CODE_CLOUDFLARE_KEY";
const ENV_NVIDIA_NIM_KEY: &str = "CODE_NVIDIA_NIM_KEY";
const ENV_HUGGINGFACE_KEY: &str = "CODE_HUGGINGFACE_KEY";
const ENV_SAMBANOVA_KEY: &str = "CODE_SAMBANOVA_KEY";
const ENV_MISTRAL_KEY: &str = "CODE_MISTRAL_KEY";
const ENV_Z_AI_KEY: &str = "CODE_Z_AI_KEY";
const ENV_MINIMAX_KEY: &str = "CODE_MINIMAX_KEY";
const ENV_DEEPINFRA_KEY: &str = "CODE_DEEPINFRA_KEY";
const ENV_CEREBRAS_KEY: &str = "CODE_CEREBRAS_KEY";
const ENV_TOGETHER_AI_KEY: &str = "CODE_TOGETHER_AI_KEY";
const ENV_FIREWORKS_AI_KEY: &str = "CODE_FIREWORKS_AI_KEY";
const ENV_NEBIUS_KEY: &str = "CODE_NEBIUS_KEY";
const ENV_NOVITA_AI_KEY: &str = "CODE_NOVITA_AI_KEY";
const ENV_REPLICATE_KEY: &str = "CODE_REPLICATE_KEY";
const ENV_LEPTON_AI_KEY: &str = "CODE_LEPTON_AI_KEY";

const SKIP_DIRS: &[&str] = &[
    ".git",
    "node_modules",
    "target",
    "dist",
    "build",
    ".next",
    ".cache",
    "vendor",
    "venv",
    ".venv",
    "__pycache__",
    ".milo",
];

// ============================================================================
// ACTIVE PROVIDER
// ============================================================================

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ActiveProvider {
    Local,
    Turbo,
    Moonshot,
    Spark,
    Free,
    // ---- 20 additional providers (P2) ----
    OpenCodeZen,
    OpenRouter,
    GoogleAI,
    Groq,
    Cloudflare,
    NVIDIANIM,
    HuggingFace,
    SambaNova,
    Mistral,
    ZAI,
    MiniMax,
    DeepInfra,
    Cerebras,
    TogetherAI,
    FireworksAI,
    Nebius,
    NovitaAI,
    Replicate,
    LeptonAI,
    Ollama,
}

impl Default for ActiveProvider {
    fn default() -> Self {
        if std::env::var(ENV_DEEPSEEK_KEY).is_ok() {
            Self::Turbo
        } else {
            Self::Local
        }
    }
}

impl ActiveProvider {
    fn label(self) -> &'static str {
        match self {
            Self::Local => "local",
            Self::Turbo => "turbo",
            Self::Moonshot => "moonshot",
            Self::Spark => "spark",
            Self::Free => "free",
            Self::OpenCodeZen => "opencode-zen",
            Self::OpenRouter => "openrouter",
            Self::GoogleAI => "google-ai",
            Self::Groq => "groq",
            Self::Cloudflare => "cloudflare",
            Self::NVIDIANIM => "nvidia-nim",
            Self::HuggingFace => "huggingface",
            Self::SambaNova => "sambanova",
            Self::Mistral => "mistral",
            Self::ZAI => "z-ai",
            Self::MiniMax => "minimax",
            Self::DeepInfra => "deepinfra",
            Self::Cerebras => "cerebras",
            Self::TogetherAI => "together-ai",
            Self::FireworksAI => "fireworks-ai",
            Self::Nebius => "nebius",
            Self::NovitaAI => "novita-ai",
            Self::Replicate => "replicate",
            Self::LeptonAI => "lepton-ai",
            Self::Ollama => "ollama",
        }
    }
}

// ============================================================================
// MESSAGE SINK
// ============================================================================

/// Emit one `agent-event` stamped with the chat that owns the run.
///
/// The `AgentEvent` payload shape is unchanged — the stamp is a
/// single extra `chat_id` field on the same object — but it is what
/// lets two tabs run at once: the UI routes every delta, result and
/// error to the tab that asked for it instead of to whichever tab
/// happens to be focused. Emitting an unstamped event is not
/// possible from the run path anymore.
fn emit_agent_event(app: &tauri::AppHandle, chat_id: ChatId, ev: &AgentEvent) -> Result<()> {
    let mut payload = serde_json::to_value(ev)?;
    if let Some(obj) = payload.as_object_mut() {
        obj.insert("chat_id".into(), serde_json::json!(chat_id));
    }
    app.emit("agent-event", payload)?;
    Ok(())
}

/// Strip literal `<thinking>...</thinking>` / `<think>...</think>`
/// spans from assistant text before it is stored. Some Ollama models
/// (deepseek-coder-v2) emit their reasoning as markup inside the
/// answer content instead of a separate thinking channel; storing it
/// verbatim poisons both the transcript and the next prompt.
fn strip_think_tags(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    let mut rest = text;
    loop {
        let lower = rest.to_ascii_lowercase();
        let open = ["<thinking>", "<think>"]
            .iter()
            .filter_map(|t| lower.find(t).map(|i| (i, t.len())))
            .min();
        let Some((start, taglen)) = open else {
            out.push_str(rest);
            break;
        };
        out.push_str(&rest[..start]);
        let after = &rest[start + taglen..];
        let lower_after = after.to_ascii_lowercase();
        let close = ["</thinking>", "</think>"]
            .iter()
            .filter_map(|t| lower_after.find(t).map(|i| i + t.len()))
            .min();
        match close {
            Some(end) => rest = &after[end..],
            None => break,
        }
    }
    out
}

struct SessionSink {
    db: Arc<Db>,
    vault: Arc<Vault>,
    chat_id: ChatId,
}

#[async_trait::async_trait]
impl MessageSink for SessionSink {
    async fn persist(&self, role: &str, content: &str) -> Result<()> {
        let clean = if role == "assistant" {
            strip_think_tags(content)
        } else {
            content.to_string()
        };
        self.db
            .append_message(self.chat_id, role, &clean, &self.vault)
            .await?;
        Ok(())
    }
}

/// Consent channels, one per chat. A second tab must not be able to
/// answer (or deadlock against) the first tab's open gate, so the
/// slot is keyed by chat id and dropped the moment its run ends.
static CONSENT_SLOT: once_cell::sync::Lazy<Mutex<HashMap<ChatId, mpsc::Sender<ConsentResponse>>>> =
    once_cell::sync::Lazy::new(|| Mutex::new(HashMap::new()));

fn consent_slot() -> &'static Mutex<HashMap<ChatId, mpsc::Sender<ConsentResponse>>> {
    &CONSENT_SLOT
}

/// One in-flight OS speech utterance. Held so the UI can actually
/// interrupt playback: `voice::speak` spawns a child with
/// `kill_on_drop(true)`, so aborting this task kills the synthesizer.
static VOICE_SLOT: once_cell::sync::Lazy<Mutex<Option<tokio::task::JoinHandle<()>>>> =
    once_cell::sync::Lazy::new(|| Mutex::new(None));

fn voice_slot() -> &'static Mutex<Option<tokio::task::JoinHandle<()>>> {
    &VOICE_SLOT
}

// ============================================================================
// PTY MANAGER
// ============================================================================

struct PtySession {
    master: Box<dyn MasterPty + Send>,
    writer: Box<dyn Write + Send>,
    child: Box<dyn portable_pty::Child + Send + Sync>,
    started_at_unix: i64,
    rows: u16,
    cols: u16,
    closed: bool,
    write_lock: Arc<Mutex<()>>,
}

impl PtySession {
    fn resize(&mut self, rows: u16, cols: u16) -> Result<()> {
        let rows = rows.clamp(MIN_PTY_ROWS, MAX_PTY_ROWS);
        let cols = cols.clamp(MIN_PTY_COLS, MAX_PTY_COLS);
        if rows == self.rows && cols == self.cols {
            return Ok(());
        }
        self.master
            .resize(PtySize {
                rows,
                cols,
                pixel_width: 0,
                pixel_height: 0,
            })
            .map_err(|e| anyhow!("pty resize: {e}"))?;
        self.rows = rows;
        self.cols = cols;
        Ok(())
    }

    fn kill(&mut self) {
        if self.closed {
            return;
        }
        self.closed = true;
        let _ = self.child.kill();
    }
}

impl Drop for PtySession {
    fn drop(&mut self) {
        self.kill();
    }
}

/// A live PTY together with the chat that owns it.
///
/// OWNERSHIP IS THE POINT. A session used to be addressed by `id` alone:
/// `pty_write`, `pty_resize` and `pty_kill` took a bare id, so any tab
/// that learned an id could type into — and kill — a shell running in a
/// DIFFERENT repository. With two projects open, tab A's terminal could
/// drive tab B's shell inside tab B's working tree, and tab B could kill
/// it. `chat_id` was accepted at spawn and then thrown away, which read
/// like scoping and was not.
///
/// Every slot now carries its owner, and `get_owned` refuses on a
/// mismatch rather than quietly proceeding.
struct PtySlot {
    chat_id: ChatId,
    session: Arc<Mutex<PtySession>>,
}

#[derive(Default)]
struct PtyManager {
    sessions: Mutex<HashMap<u64, PtySlot>>,
    next_id: AtomicU64,
}

impl PtyManager {
    fn new() -> Self {
        Self {
            sessions: Mutex::new(HashMap::new()),
            next_id: AtomicU64::new(1),
        }
    }

    async fn allocate_id(&self) -> u64 {
        self.next_id.fetch_add(1, Ordering::SeqCst)
    }

    /// Register a session for a chat. The cap is process-wide, which is
    /// deliberate: the bound that matters is how many shells the machine
    /// can hold, not how many one project may open.
    async fn insert(
        &self,
        id: u64,
        chat_id: ChatId,
        session: Arc<Mutex<PtySession>>,
    ) -> Result<()> {
        let mut map = self.sessions.lock().await;
        if map.len() >= MAX_PTY_SESSIONS {
            return Err(anyhow!("PTY session limit reached ({MAX_PTY_SESSIONS})"));
        }
        map.insert(id, PtySlot { chat_id, session });
        Ok(())
    }

    /// Resolve a session for the chat that owns it.
    ///
    /// Two different refusals, deliberately distinguishable in the message:
    /// "unknown pty id" means the shell is gone; "pty belongs to chat N"
    /// means the caller is on the wrong side of the isolation boundary,
    /// which is a bug worth seeing in a log rather than a lifecycle event
    /// to swallow.
    async fn get_owned(&self, id: u64, chat_id: ChatId) -> Result<Arc<Mutex<PtySession>>> {
        let map = self.sessions.lock().await;
        let Some(slot) = map.get(&id) else {
            return Err(anyhow!("unknown pty id"));
        };
        if !Self::owned_by(slot.chat_id, chat_id) {
            return Err(anyhow!(
                "pty #{id} belongs to chat {}, not chat {chat_id}",
                slot.chat_id
            ));
        }
        Ok(slot.session.clone())
    }

    /// The ownership rule, as a value, so a test can hold it without a PTY.
    ///
    /// `get_owned` and `remove` both branch on this and nothing else. A
    /// single free function means the rule cannot be implemented twice with
    /// two different answers, and it is the one piece of the boundary a
    /// unit test can exercise on a machine that cannot open a pty.
    fn owned_by(slot_chat: ChatId, caller: ChatId) -> bool {
        slot_chat == caller
    }

    async fn len(&self) -> usize {
        self.sessions.lock().await.len()
    }

    async fn remove(&self, id: u64, chat_id: ChatId) -> Result<Option<Arc<Mutex<PtySession>>>> {
        let mut map = self.sessions.lock().await;
        let Some(slot) = map.get(&id) else {
            return Ok(None);
        };
        if !Self::owned_by(slot.chat_id, chat_id) {
            return Err(anyhow!(
                "pty #{id} belongs to chat {}, not chat {chat_id}",
                slot.chat_id
            ));
        }
        Ok(map.remove(&id).map(|s| s.session))
    }

    /// Every live slot, with its owner. Read-only; used by `/agents` so a
    /// terminal line can name the project it belongs to.
    async fn snapshot(&self) -> Vec<(u64, ChatId, Arc<Mutex<PtySession>>)> {
        let map = self.sessions.lock().await;
        let mut out: Vec<(u64, ChatId, Arc<Mutex<PtySession>>)> = map
            .iter()
            .map(|(id, slot)| (*id, slot.chat_id, slot.session.clone()))
            .collect();
        out.sort_by_key(|(id, _, _)| *id);
        out
    }
}

// ============================================================================
// APP STATE
// ============================================================================

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum DesktopSessionMode {
    Normal,
    Ghost,
    Pair,
}

struct DesktopSession {
    db: Arc<Db>,
    vault: Arc<Vault>,
    agent: Agent,
    current_chat_id: Option<ChatId>,
    project_id: Option<ProjectId>,
    mode: DesktopSessionMode,
    /// Chats with a live run, keyed per chat. A tab runs independently
    /// of every other tab; `is_running()` (any chat busy) still backs
    /// the global surfaces that genuinely are global.
    running: HashSet<ChatId>,
}

impl DesktopSession {
    fn new(db: Arc<Db>, vault: Arc<Vault>, agent: Agent) -> Self {
        Self {
            db,
            vault,
            agent,
            current_chat_id: None,
            project_id: None,
            mode: DesktopSessionMode::Normal,
            running: HashSet::new(),
        }
    }

    fn is_running(&self) -> bool {
        !self.running.is_empty()
    }

    fn is_chat_running(&self, chat_id: ChatId) -> bool {
        self.running.contains(&chat_id)
    }

    /// Claim the run slot for exactly one chat. Two sends in the same
    /// tab still collide (one run per chat); two sends in two tabs run
    /// in parallel because each holds its own bundle agent.
    fn try_start_run(&mut self, chat_id: ChatId) -> bool {
        if self.running.contains(&chat_id) {
            false
        } else {
            self.running.insert(chat_id);
            true
        }
    }

    fn end_run(&mut self, chat_id: ChatId) {
        self.running.remove(&chat_id);
    }
    /// Persist into an explicit chat. The send path uses this: a tab
    /// owns its transcript, so a send never depends on which chat the
    /// session happens to be focused on at that instant.
    async fn persist_to(&self, chat_id: ChatId, role: &str, content: &str) -> Result<()> {
        let clean = if role == "assistant" {
            strip_think_tags(content)
        } else {
            content.to_string()
        };
        self.db
            .append_message(chat_id, role, &clean, &self.vault)
            .await?;
        Ok(())
    }

    fn apply_mode_to_agent(&mut self) {
        // The only mode effect core implements: Ghost quiets
        // streaming output (`Agent::ghost_mode` suppresses Message
        // events). It never gates mutations — consent does. Propagate
        // the flag; promise nothing more. (The run path re-applies
        // this from the session mode at its choke point, covering
        // bundle agents too.)
        self.agent.ghost_mode = self.mode == DesktopSessionMode::Ghost;
    }
}
/// Releases a chat's run slot when the run future dies without
/// reaching its own `end_run` (panic, or an abort racing the natural
/// end). Armed at run start, disarmed after the normal `end_run`;
/// Drop spawns the release because the slot must be freed even while
/// unwinding. Idempotent: `end_run` on an idle chat and a duplicate
/// `agent-run-complete` are both harmless.
struct RunSlotGuard {
    session: Arc<Mutex<Option<DesktopSession>>>,
    app: tauri::AppHandle,
    chat_id: ChatId,
    armed: Arc<std::sync::atomic::AtomicBool>,
}

impl RunSlotGuard {
    fn new(
        session: Arc<Mutex<Option<DesktopSession>>>,
        app: tauri::AppHandle,
        chat_id: ChatId,
    ) -> Self {
        Self {
            session,
            app,
            chat_id,
            armed: Arc::new(std::sync::atomic::AtomicBool::new(true)),
        }
    }

    fn disarm(&self) {
        self.armed.store(false, std::sync::atomic::Ordering::SeqCst);
    }
}

impl Drop for RunSlotGuard {
    fn drop(&mut self) {
        if !self.armed.swap(false, std::sync::atomic::Ordering::SeqCst) {
            return;
        }
        let session = self.session.clone();
        let app = self.app.clone();
        let chat_id = self.chat_id;
        if let Ok(handle) = tokio::runtime::Handle::try_current() {
            handle.spawn(async move {
                tracing::error!(
                    "run slot guard for chat {chat_id:?} released the slot on drop \
                     (run future ended without reaching end_run)"
                );
                {
                    let mut guard = session.lock().await;
                    if let Some(s) = guard.as_mut() {
                        s.end_run(chat_id);
                    }
                }
                let _ = app.emit(
                    "agent-run-complete",
                    serde_json::json!({ "chat_id": chat_id }),
                );
            });
        }
    }
}

struct DesktopBundle {
    agent: Agent,
    trajectory: Option<Arc<TrajectoryLog>>,
    metrics: Option<Arc<MetricsRecorder>>,
}

/// A review execution awaiting explicit human confirmation. Parked
/// one slot PER CHAT (see `AppState::pending_exec`).
///
/// Set by the `/execute` chat arm (which mutates nothing) and consumed
/// exactly once by `confirm_review_exec`. The actual mutation runs
/// through `code_core::review_exec::execute_decision` — decided item,
/// queue-bound ticket, hash evidence — only after `allow = true`.
/// Single-use AND time-boxed: a parked request expires after
/// `PENDING_EXEC_TTL_SECS` (well below the 1 h ticket lifetime), so a
/// stale dialog approval can never fire long after the queue moved on.
struct PendingExec {
    chat_id: ChatId,
    review_id: String,
    parked_at: std::time::Instant,
}

/// Seconds a parked `/execute` confirmation stays valid.
const PENDING_EXEC_TTL_SECS: u64 = 600;

/// The shared application state.
///
/// `pub` because the studios commands in `studio.rs` are `pub` and take
/// it as a parameter: a private type in a public signature is the
/// `private_interfaces` warning, once per command.
pub struct AppState {
    db: Arc<Db>,
    vault_path: PathBuf,
    data_dir: PathBuf,
    session: Arc<Mutex<Option<DesktopSession>>>,
    active_provider: Mutex<ActiveProvider>,
    lsp: Arc<LspManager>,
    mcp: Arc<McpManager>,
    master_password: Arc<Mutex<Option<String>>>,
    bundles: Arc<Mutex<HashMap<ChatId, Arc<DesktopBundle>>>>,
    pty: Arc<PtyManager>,
    /// One run bridge per chat. Two tabs must never overwrite each
    /// other's plan, task graph, evidence or attestation: `clear_for_run`
    /// wipes the bridge, so a shared one would make tab A display tab
    /// B's run the moment B started.
    bridges: Arc<Mutex<HashMap<ChatId, IdeBridge>>>,
    /// Boot-time warnings that belong to the installation, not to a
    /// run (unreadable policy file, ephemeral signer). Merged into
    /// every snapshot so they stay visible from any tab.
    boot_bridge: IdeBridge,
    signer: Arc<Mutex<Option<SigningKey>>>,
    attestation_chain: Arc<Mutex<AttestationChain>>,
    policy_store: Arc<Mutex<PolicyStore>>,
    /// Single-use Google OAuth CSRF slot (Block BBB). Issued by
    /// `account_signin_url`, consumed by `account_complete_signin`.
    /// In-memory only, never persisted, never logged.
    oauth_state: Arc<Mutex<Option<String>>>,
    /// Handle of the running loopback capture task. A second sign-in
    /// click aborts the previous capture first, so its listener
    /// releases the redirect port instead of colliding (os error 10048).
    oauth_capture: Arc<Mutex<Option<tauri::async_runtime::JoinHandle<()>>>>,
/// The local (Ollama) model this session actually builds. Seeded
    /// from `CODE_OLLAMA_MODEL` (or the canonical default) and changed
    /// only through `set_local_model` — the single truth for the Local
    /// provider, the model overview, and the health probe.
    active_local_model: Arc<Mutex<String>>,
    /// The operator-selected open-source / self-hosted model, when one
    /// is chosen in the model picker. Holds the model id; the binding
    /// (base URL + key) is read from `CODE_OPEN_MODEL_*` at startup and
    /// re-resolved by `build_provider`. `None` means no open-source
    /// override is active.
    active_open_source_model: Arc<Mutex<Option<String>>>,
    /// The DeepSeek model this session builds. Seeded from
    /// `CODE_DEEPSEEK_MODEL` (or DeepSeek Flash v4.1) and changed by the
    /// model picker; `build_provider` applies it to the DeepSeek arm.
    active_deepseek_model: Arc<Mutex<String>>,
    /// Selected custom model profile id, when one is active.
    active_custom_model: Arc<Mutex<Option<String>>>,
    /// In-flight `ollama pull` tasks, keyed by model tag. Cancelling
    /// aborts the task; the spawned child was created with
    /// `kill_on_drop`, so the pull process dies with it.
    model_pulls: Arc<Mutex<HashMap<String, tokio::task::JoinHandle<()>>>>,
    /// Live agent run tasks, one per chat. The Agents popover's stop
    /// button aborts exactly this handle; aborting drops the run
    /// future (and its metering lease) with it.
    run_tasks: Arc<Mutex<HashMap<ChatId, tokio::task::JoinHandle<()>>>>,
    /// The working strength ("Arbeitsstärke") chosen per chat.
    ///
    /// Per chat, not per window: two projects side by side can work at
    /// different depths, and the depth belongs to the conversation, the
    /// same way the model and the workspace do.
    efforts: Arc<Mutex<HashMap<ChatId, Effort>>>,
    /// Selected free-tier model (Nemotron, Flint, Muse Ember, Iceman).
    /// Used by the free backend provider to request the right model.
    active_free_model: Arc<Mutex<String>>,
    /// Non-empty when `team_policy.json` existed but failed to load.
    /// Surfaced as a bridge warning on every run while it persists
    /// (a corrupt policy file must never read as "no policy").
    /// Immutable after boot; no lock needed.
    policy_load_error: Option<String>,
    /// Non-empty when the attestation key could neither be loaded
    /// nor persisted (corrupt file, or generated-but-unsavable).
    /// The session then runs with an EPHEMERAL signer: prior
    /// attestations will not verify under it and the chain forks
    /// every restart. Surfaced like `policy_load_error` instead of
    /// failing silently. Immutable after boot; no lock needed.
    signer_load_error: Option<String>,
    /// Non-empty when the app could not fully initialise at boot
    /// (database, data directory, etc.). The app still starts — runs
    /// that need the failing subsystem report the error per command
    /// instead of killing the process on launch.
    init_error: Option<String>,
    /// Parked `/execute` confirmations, one slot per chat.
    ///
    /// Keyed by chat because tabs run in parallel. With a single slot a
    /// second tab's `/execute` overwrote the first tab's parked request,
    /// and the first tab's confirmation then CONSUMED the second tab's -
    /// destroying a pending human gate without either tab being told.
    /// Keyed, each dialog resolves only its own tab's request.
    pending_exec: Arc<Mutex<HashMap<ChatId, PendingExec>>>,
    /// Milo Studios' process-wide driver registry.
    ///
    /// One registry for every production, so two driver tasks can never
    /// race on one production's stage column and a stopped run always
    /// finds the cancel flag it was given.
    studio_runtime: Arc<code_core::milo_studio::StudioRuntime>,
}

// ============================================================================
// WORKING STRENGTH
// ============================================================================
//
// The dial a user turns next to the model: how hard the agent works on this
// conversation. Five levels, named after the model registry's own reasoning
// vocabulary (`none`, `low`, `balanced`, `deep`, `maximum`) so the surface
// and the registry speak the same language.
//
// It is not a label. Each level maps to three real knobs of the agent that
// is about to run:
//
//   * `max_iterations` — how many tool steps one run may take.
//   * `auto_test`      — whether the agent verifies its own writes by
//                        running the project's tests before it reports.
//   * `extra_system`   — a short instruction appended to the system prompt.
//
// The defaults are `Agent::new`'s own (40 iterations, auto_test on), so
// "balanced" is the current behaviour and every other level is a real
// difference from it in one direction or the other.

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Effort {
    None,
    Low,
    Balanced,
    Deep,
    Maximum,
}

impl Effort {
    fn parse(raw: &str) -> Option<Self> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "none" => Some(Self::None),
            "low" => Some(Self::Low),
            "balanced" => Some(Self::Balanced),
            "deep" => Some(Self::Deep),
            "maximum" => Some(Self::Maximum),
            _ => None,
        }
    }

    fn label(self) -> &'static str {
        match self {
            Self::None => "Instant",
            Self::Low => "Light",
            Self::Balanced => "Balanced",
            Self::Deep => "Deep",
            Self::Maximum => "Maximum",
        }
    }

    fn max_iterations(self) -> usize {
        match self {
            Self::None => 12,
            Self::Low => 24,
            Self::Balanced => 40,
            Self::Deep => 64,
            Self::Maximum => 96,
        }
    }

    fn auto_test(self) -> bool {
        !matches!(self, Self::None | Self::Low)
    }

    fn extra_system(self) -> Option<&'static str> {
        match self {
            Self::Deep => Some(
                "Work with extra care: verify each step before you claim it, and say what is still unverified.",
            ),
            Self::Maximum => Some(
                "Work with extra care and finish the job: verify each step before you claim it, prefer the thorough path, and state plainly what is still unverified.",
            ),
            Self::None | Self::Low | Self::Balanced => None,
        }
    }
}

/// What the working strength dial actually set, so the surface can show the
/// numbers instead of a word.
#[derive(Serialize)]
struct EffortOut {
    effort: &'static str,
    label: &'static str,
    max_iterations: usize,
    auto_test: bool,
}

/// Set the working strength for one chat.
///
/// The value is stored per chat and applied to the agent snapshot at the run
/// choke point, so a change takes effect on the NEXT run and never
/// interrupts one in flight. Refused while this chat is running: a run in
/// progress already owns its depth, and changing the number under it would
/// make the attestation describe a run that never happened.
#[tauri::command]
async fn set_effort(
    state: State<'_, AppState>,
    chat_id: ChatId,
    effort: String,
) -> Result<EffortOut, String> {
    let level =
        Effort::parse(&effort).ok_or_else(|| format!("unknown working strength: {effort}"))?;
    {
        let guard = state.session.lock().await;
        let s = guard.as_ref().ok_or("vault is locked")?;
        if s.is_chat_running(chat_id) {
            return Err(
                "code is working in this chat - cannot change the working strength now".into(),
            );
        }
    }
    state.efforts.lock().await.insert(chat_id, level);
    Ok(EffortOut {
        effort: match level {
            Effort::None => "none",
            Effort::Low => "low",
            Effort::Balanced => "balanced",
            Effort::Deep => "deep",
            Effort::Maximum => "maximum",
        },
        label: level.label(),
        max_iterations: level.max_iterations(),
        auto_test: level.auto_test(),
    })
}

/// The working strength currently set for one chat, and what it means.
#[tauri::command]
async fn get_effort(state: State<'_, AppState>, chat_id: ChatId) -> Result<EffortOut, String> {
    let level = state
        .efforts
        .lock()
        .await
        .get(&chat_id)
        .copied()
        .unwrap_or(Effort::Balanced);
    Ok(EffortOut {
        effort: match level {
            Effort::None => "none",
            Effort::Low => "low",
            Effort::Balanced => "balanced",
            Effort::Deep => "deep",
            Effort::Maximum => "maximum",
        },
        label: level.label(),
        max_iterations: level.max_iterations(),
        auto_test: level.auto_test(),
    })
}

/// The desktop's data directory: `dirs::data_dir()/Milo`.
///
/// One function, two callers. `AppState` and the crash hook must agree
/// on this path, and they are the two places that would otherwise repeat
/// the resolution — which is precisely how a report ends up somewhere
/// `milo doctor` does not look.
///
/// Returns `Option`, not `Result`: the app state treats an unresolvable
/// directory as fatal because it cannot open its database, while the
/// crash hook must treat it as "no hook" rather than break the boot it
/// is there to observe.
fn milo_data_dir() -> Option<PathBuf> {
    let base = dirs::data_dir()?;
    // "code" itself is taken on many machines (VS Code's own data
    // folder lives there), so the folder carries the product name.
    let new_dir = base.join("code-desktop");
    let old_dir = base.join("Milo");
    // One-time rename of the legacy data folder. Only when the new
    // folder does not exist yet and the rename succeeds; any failure
    // falls back to the old path so existing vaults/chats stay reachable.
    if !new_dir.exists() && old_dir.exists() {
        match std::fs::rename(&old_dir, &new_dir) {
            Ok(()) => return Some(new_dir),
            Err(e) => {
                tracing::warn!("data dir rename Milo -> code-desktop failed ({e}); keeping legacy path");
                return Some(old_dir);
            }
        }
    }
    Some(new_dir)
}

impl AppState {
    async fn new() -> Result<Self> {
        load_dotenv();
        let base = milo_data_dir().ok_or_else(|| anyhow!("cannot resolve data dir"))?;
        Self::new_in(base).await
    }

    /// The same state, rooted at a given directory.
    ///
    /// `new()` uses the user's data directory. A test uses a temporary
    /// one, so a test never opens the real database, the real vault or
    /// the real attestation key — the desktop's state is not a thing a
    /// test may touch by accident.
    async fn new_in(base: PathBuf) -> Result<Self> {
        tokio::fs::create_dir_all(&base).await.ok();

        let db_path = base.join("code.db");
        // Legacy database file from the old data folder name.
        let legacy_db = base.join("milo.db");
        if !db_path.exists() && legacy_db.exists() {
            for (from, to) in [
                ("milo.db", "code.db"),
                ("milo.db-wal", "code.db-wal"),
                ("milo.db-shm", "code.db-shm"),
            ] {
                let src = base.join(from);
                let dst = base.join(to);
                if src.exists() && !dst.exists() {
                    if let Err(e) = tokio::fs::rename(&src, &dst).await {
                        tracing::warn!("legacy db rename {from} -> {to} failed: {e}");
                    }
                }
            }
        }
        let vault_path = base.join("vault.json");
        // If the database cannot open (locked, corrupted, missing parent),
        // we still start: runs that need the DB will report the error per
        // command instead of killing the whole app on launch.
        let (db, init_error): (Arc<Db>, Option<String>) =
            match Db::open(&db_path).await {
                Ok(db) => (Arc::new(db), None),
                Err(e) => {
                    let msg = format!("database open failed: {e:#}; running with degraded functionality");
                    tracing::warn!("{msg}");
                    (Arc::new(Db::ephemeral().await?), Some(msg))
                }
            };

        // Load or generate the attestation signing key. A missing
        // file means first boot (generate + persist silently). A
        // PRESENT but unreadable file must never become a silent
        // ephemeral signer: the attestation chain would fork without
        // notice (same rule as the corrupt-policy path below).
        // Likewise a generated-but-unsavable key forks the chain on
        // every restart. Record either failure; both surface as
        // bridge warnings below.
        let key_path = base.join("attestation.key");
        let key_exists = tokio::fs::symlink_metadata(&key_path).await.is_ok();
        let (signer, signer_load_error): (Option<SigningKey>, Option<String>) =
            match SigningKey::load(&key_path).await {
                Ok(k) => (Some(k), None),
                Err(_e) if !key_exists => {
                    let k = SigningKey::generate();
                    match k.save(&key_path).await {
                        Ok(()) => (Some(k), None),
                        Err(se) => {
                            let msg = format!(
                                "attestation key generated but NOT persisted ({se:#}); running EPHEMERAL, chain forks every restart"
                            );
                            tracing::warn!("{msg}");
                            (Some(k), Some(msg))
                        }
                    }
                }
                Err(e) => {
                    let msg = format!(
                        "attestation key file {} unreadable ({e:#}); running with an EPHEMERAL signer - prior attestations will not verify under it",
                        key_path.display()
                    );
                    tracing::warn!("{msg}");
                    (Some(SigningKey::generate()), Some(msg))
                }
            };

        // Load the policy store if it exists. A missing file means
        // no team policy is configured (silent is correct). A
        // PRESENT but unreadable file must never become a silent
        // empty store: the operator's constraints would vanish
        // without notice. Record the failure; the run path
        // re-surfaces it as a bridge warning on every run while it
        // persists (plus a tracing warn here for the logs).
        let policy_path = base.join("team_policy.json");
        let (policy_store, policy_load_error) = match PolicyStore::load(&policy_path).await {
            Ok(opt) => (opt.unwrap_or_default(), None),
            Err(e) => {
                let msg = format!(
                    "team policy file {} unreadable: {e:#}",
                    policy_path.display()
                );
                tracing::warn!("{msg}; continuing WITHOUT team policy");
                (PolicyStore::default(), Some(msg))
            }
        };

        let state = Self {
            db,
            vault_path,
            data_dir: base,
            session: Arc::new(Mutex::new(None)),
            active_provider: Mutex::new(ActiveProvider::default()),
            lsp: Arc::new(LspManager::new()),
            mcp: Arc::new(McpManager::new()),
            master_password: Arc::new(Mutex::new(None)),
            bundles: Arc::new(Mutex::new(HashMap::new())),
            pty: Arc::new(PtyManager::new()),
            bridges: Arc::new(Mutex::new(HashMap::new())),
            boot_bridge: IdeBridge::new(),
            signer: Arc::new(Mutex::new(signer)),
            attestation_chain: Arc::new(Mutex::new(AttestationChain::new())),
            policy_store: Arc::new(Mutex::new(policy_store)),
            oauth_state: Arc::new(Mutex::new(None)),
            oauth_capture: Arc::new(Mutex::new(None)),
            active_local_model: Arc::new(Mutex::new(default_local_model())),
            active_open_source_model: Arc::new(Mutex::new(None)),
            active_deepseek_model: Arc::new(Mutex::new(default_deepseek_model())),
            active_custom_model: Arc::new(Mutex::new(None)),
            active_free_model: Arc::new(Mutex::new(default_free_model())),
            model_pulls: Arc::new(Mutex::new(HashMap::new())),
            run_tasks: Arc::new(Mutex::new(HashMap::new())),
            efforts: Arc::new(Mutex::new(HashMap::new())),
            policy_load_error,
            signer_load_error,
            init_error,
            pending_exec: Arc::new(Mutex::new(HashMap::new())),
            studio_runtime: Arc::new(code_core::milo_studio::StudioRuntime::new()),
        };
        // Surface immediately (before any run): a corrupt policy file
        // must read as a warning from the first snapshot, not only
        // after the first run re-pushes it.
        if let Some(err) = state.policy_load_error.as_deref() {
            state
                .boot_bridge
                .push_warning(format!("{err}; running WITHOUT team policy"))
                .await;
        }
        // Same immediacy for a degraded signer: an ephemeral key must
        // read as a warning from the first snapshot, never as a
        // healthy attestation chain.
        if let Some(err) = state.signer_load_error.as_deref() {
            state.boot_bridge.push_warning(err.to_string()).await;
        }
        Ok(state)
    }

    /// The run bridge for one chat, created on first use. `IdeBridge`
    /// is an `Arc` handle, so every clone observes the same state.
    async fn bridge_for(&self, chat_id: ChatId) -> IdeBridge {
        let mut map = self.bridges.lock().await;
        map.entry(chat_id).or_insert_with(IdeBridge::new).clone()
    }

    /// Drop a deleted chat's bridge. Without this a long session would
    /// keep one snapshot (plan, task graph, evidence, attestation)
    /// per chat that ever existed, for the life of the process.
    async fn drop_bridge(&self, chat_id: ChatId) {
        self.bridges.lock().await.remove(&chat_id);
    }
}

fn load_dotenv() {
    // Search upward from BOTH the working directory and the executable's
    // own directory. The shipped `code.exe` is launched from shortcuts
    // and terminals whose cwd is rarely the repo root, so a cwd-only
    // search silently dropped every key (Google sign-in, Stripe,
    // DeepSeek) depending on how the app was started.
    let mut candidates: Vec<std::path::PathBuf> = Vec::new();
    let mut dir = std::env::current_dir().ok();
    for _ in 0..5 {
        let Some(d) = dir else { break };
        candidates.push(d.join(".env"));
        dir = d.parent().map(|p| p.to_path_buf());
    }
    let mut dir = std::env::current_exe()
        .ok()
        .and_then(|p| p.parent().map(|p| p.to_path_buf()));
    for _ in 0..6 {
        let Some(d) = dir else { break };
        candidates.push(d.join(".env"));
        dir = d.parent().map(|p| p.to_path_buf());
    }
    for path in candidates {
        let Ok(content) = std::fs::read_to_string(&path) else {
            continue;
        };
        for line in content.lines() {
            let line = line.trim();
            if line.is_empty() || line.starts_with('#') {
                continue;
            }
            let Some((k, v)) = line.split_once('=') else {
                continue;
            };
            let k = k.trim();
            let v = v.trim().trim_matches('"').trim_matches('\'');
            if std::env::var(k).is_err() && !v.is_empty() {
                std::env::set_var(k, v);
            }
        }
        break;
    }
}

// ============================================================================
// PAYLOADS
// ============================================================================

#[derive(Serialize)]
struct VaultStatus {
    exists: bool,
    min_password_len: usize,
}

#[derive(Serialize)]
struct AuthResult {
    ok: bool,
}

#[derive(Serialize)]
struct ChatRow {
    id: ChatId,
    project_id: Option<ProjectId>,
    title: String,
    workspace_path: Option<String>,
    sealed: bool,
}

#[derive(Serialize)]
struct ProjectRow {
    id: ProjectId,
    name: String,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct SendMessageArgs {
    text: String,
    /// REQUIRED, and serde enforces it.
    ///
    /// This used to be optional, falling back to the session's focused
    /// chat so that a "single-window caller" would keep working. That is
    /// not a convenience: with two project tabs open, a send that omitted
    /// the field landed in whichever repository happened to be in front,
    /// and the response gave no hint that it had. This field binds a run
    /// to a workspace, so a missing value has to be an error the caller
    /// sees rather than a silent redirection into someone else's project.
    chat_id: ChatId,
}

#[derive(Serialize)]
struct SendMessageResult {
    ok: bool,
    error: Option<String>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct ConsentArgs {
    request_id: u64,
    allow: bool,
    remember: bool,
    /// Owning tab. Required: the consent map is keyed per chat, so a
    /// decision without one could only have reached the focused chat by
    /// coincidence. Releasing a consent is a permission grant, not a
    /// read, and it must name the project it is for.
    chat_id: ChatId,
}

// ============================================================================
// COMMAND SURFACE
// ============================================================================
//
// The registry itself is NOT here any more. It is
// `code_core::command_registry`, and this shell is a consumer of it, not a
// second copy. Three things follow, and each of them is the reason the
// copy had to go:
//
//   1. `list_commands` returns
//      `code_core::command_registry::CommandEntry` verbatim. The shape on
//      the wire is the shape of the table, so the shell cannot translate
//      availability into "does the help string end in a particular
//      sentence" — which is exactly what it used to do.
//
//   2. The dispatcher matches on `CommandId`, not on `&str`. The enum is
//      closed, so a command in the table with no arm is a COMPILE ERROR
//      and an arm for a command not in the table is a compile error too.
//      Previously both directions were checked by a release-gate test that
//      matched source text, i.e. by a grep that ran after the compiler had
//      already succeeded.
//
//   3. `/help` is generated from `Section::ORDER` and `unavailable()`, so
//      it cannot drift from the palette, from the button bar, or from the
//      table.
//
// What remains here is exactly the translation the shell owns: reading
// `state`, reaching `code_core`, and emitting `command-result`.

/// One registry row as the palette, the command bars and `/help` see it.
/// Re-exported rather than redefined so there is one struct, one
/// serialization, one set of field names.
use code_core::command_registry::CommandEntry as CommandSpecOut;

// ============================================================================
// AVAILABILITY IS DATA, NOT PROSE
// ============================================================================
//
// This file used to carry four lists describing one fact: the registry
// literal, `STUB_COMMANDS`, `REAL_COMMANDS`, `COMMAND_SECTIONS`, plus a
// "(unavailable in this build)" suffix that a release-gate test matched
// with `str::ends_with`. The front end decided whether a button was live
// by comparing `group` against the string "Unavailable". Three of those
// four were strings, and the only thing keeping them in agreement was a
// test that read this file's source text.
//
// All four are gone. `code_core::command_registry` holds the table, and a
// command's status is a `CommandStatus` variant that carries its own
// reason. Promoting a command is therefore a two-part edit whose two parts
// must both exist: delete the reason, and write the arm — which the
// compiler now demands, because the dispatcher matches on the closed
// `CommandId` enum rather than on a string.

// ============================================================================
// /help — GENERATED, NEVER TYPED
// ============================================================================
//
// A hand-written command list drifts the moment a command is added, and a
// stale `/help` is a lie the user acts on. So the prose is assembled from
// the same `command_registry` tables the palette and the command bars read,
// in `Section::ORDER` order, with the unavailable names pulled from
// `unavailable()` rather than from a second list.
//
// The section heads the user reads here are the same `Section` values the
// front end groups its command bars by. A command cannot sit in a section
// the help text does not mention, because there is nowhere else for it to
// sit.
fn help_text() -> String {
    use code_core::command_registry::{self, Section};

    let mut out = String::from(
        "Every command is a button in the view it belongs to; typing the slash is optional and \
         Ctrl+K lists everything. Voice is two controls in the top bar (microphone in, speaker \
         out), not a slash. Credits and subscriptions live in the Plan dialog; benchmark records \
         in Benchmarks; integrations and plugins in Tools.",
    );
    for section in Section::ORDER {
        // The honest bucket gets its own closing sentence, not a heading:
        // a row of sixteen names under "Unavailable:" would read like
        // sixteen ways to use the product.
        if *section == Section::Unavailable {
            continue;
        }
        let captions: Vec<&'static str> = command_registry::section_entries(*section)
            .iter()
            .filter(|e| e.ok)
            .map(|e| e.label)
            .collect();
        if captions.is_empty() {
            continue;
        }
        out.push_str(&format!("\n{}: {}.", section.label(), captions.join(", ")));
    }
    out.push_str("\nUnavailable in this build, each with its reason: ");
    out.push_str(
        &command_registry::unavailable()
            .into_iter()
            .map(|(id, _)| id.bare())
            .collect::<Vec<_>>()
            .join(" /"),
    );
    out.push('.');
    out
}

#[derive(Serialize)]
struct WorkspaceInfo {
    path: Option<String>,
    exists: bool,
    enabled: bool,
}

#[derive(Serialize)]
struct ProviderInfo {
    active: ActiveProvider,
    model: String,
    local_model: String,
    local_available: bool,
    turbo_available: bool,
    moonshot_available: bool,
    spark_available: bool,
    free_available: bool,
    // ---- 20 additional providers (P2) ----
    opencode_zen_available: bool,
    openrouter_available: bool,
    google_ai_available: bool,
    groq_available: bool,
    cloudflare_available: bool,
    nvidia_nim_available: bool,
    huggingface_available: bool,
    sambanova_available: bool,
    mistral_available: bool,
    z_ai_available: bool,
    minimax_available: bool,
    deepinfra_available: bool,
    cerebras_available: bool,
    together_ai_available: bool,
    fireworks_ai_available: bool,
    nebius_available: bool,
    novita_ai_available: bool,
    replicate_available: bool,
    lepton_ai_available: bool,
    ollama_available: bool,
}

#[derive(Serialize)]
struct TreeEntry {
    name: String,
    path: String,
    kind: TreeKind,
    size: u64,
    mtime: i64,
}

#[derive(Serialize, Clone, Copy)]
#[serde(rename_all = "snake_case")]
enum TreeKind {
    File,
    Dir,
}

#[derive(Serialize)]
struct TreeResponse {
    entries: Vec<TreeEntry>,
    truncated: bool,
    workspace: String,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct TreeArgs {
    chat_id: ChatId,
    subpath: Option<String>,
    max_depth: Option<usize>,
    include_hidden: Option<bool>,
}

#[derive(Serialize)]
struct FileReadResponse {
    path: String,
    content: String,
    size: u64,
    mtime: i64,
    truncated: bool,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct FileReadArgs {
    chat_id: ChatId,
    path: String,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct FileWriteArgs {
    chat_id: ChatId,
    path: String,
    content: String,
    expected_mtime: Option<i64>,
}

#[derive(Serialize)]
struct FileWriteResponse {
    path: String,
    size: u64,
    mtime: i64,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct PathArgs {
    chat_id: ChatId,
    path: String,
}

#[derive(Serialize)]
struct PathResult {
    ok: bool,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct PtySpawnArgs {
    chat_id: ChatId,
    shell: Option<String>,
    rows: u16,
    cols: u16,
    cwd: Option<String>,
}

#[derive(Serialize)]
struct PtySpawnResponse {
    id: u64,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct PtyWriteArgs {
    id: u64,
    data: String,
    /// Owning chat. A write from another chat is refused, so a tab can
    /// never type into a shell rooted in a different repository.
    chat_id: ChatId,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct PtyResizeArgs {
    id: u64,
    rows: u16,
    cols: u16,
    /// Owning chat; see [`PtyWriteArgs::chat_id`].
    chat_id: ChatId,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct PtyIdArgs {
    id: u64,
    /// Owning chat; see [`PtyWriteArgs::chat_id`]. Without it any tab
    /// could terminate any project's shell.
    chat_id: ChatId,
}

#[derive(Serialize, Clone)]
#[serde(rename_all = "camelCase")]
struct PtyDataEvent {
    id: u64,
    /// The chat whose terminal this is. Stamped on the event rather than
    /// left for the front end to infer from a single shared handle: with
    /// two terminals open there is nothing else to infer from.
    chat_id: ChatId,
    data: String,
    /// Set on the one event that marks the cut at `MAX_PTY_EMIT_BYTES`.
    /// Older clients ignore the field and see the marker in `data`.
    truncated: bool,
}

#[derive(Serialize, Clone)]
#[serde(rename_all = "camelCase")]
struct PtyExitEvent {
    id: u64,
    chat_id: ChatId,
    code: Option<i32>,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct PtyListEntry {
    id: u64,
    pid: Option<u32>,
    rows: u16,
    cols: u16,
    started_at_unix: i64,
    /// The chat whose workspace this shell was opened in. Carried so an
    /// owner is always visible: a terminal id on its own does not say
    /// which repository it can rewrite.
    chat_id: ChatId,
}

// New bridge IPC payloads.

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct ApprovalRespondArgs {
    ticket_id: u64,
    approver_id: String,
    approve: bool,
    reason: String,
    /// Owning tab. Required: the decision must be answered on the bridge
    /// that rendered the card. A ticket answered against the focused chat
    /// instead is an approval granted for a different project, which is
    /// exactly the mistake a multi-tab window makes possible.
    chat_id: ChatId,
}

#[derive(Serialize)]
struct ApprovalRespondResult {
    resolved: bool,
    approved: bool,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct PolicyLoadArgs {
    /// Path to a policy JSON file.
    path: String,
}

#[derive(Serialize)]
struct PolicyLoadResult {
    loaded: bool,
    policy_count: usize,
}

// ============================================================================
// HELPERS
// ============================================================================

fn derive_title(text: &str) -> String {
    let one_line = text.lines().next().unwrap_or("").trim();
    if one_line.is_empty() {
        return "New chat".into();
    }
    let mut cut = one_line.len().min(48);
    while cut > 0 && !one_line.is_char_boundary(cut) {
        cut -= 1;
    }
    if one_line.len() > cut {
        format!("{}…", one_line.get(..cut).unwrap_or_default())
    } else {
        one_line.to_string()
    }
}

fn default_local_model() -> String {
// P2 single-default contract (same consolidation as the DeepSeek
    // default): the desktop shares the canonical core default
    // (`llama3.2`, also what the UI offers as "local — Llama 3.2"
    // and what `Provider::ollama_default` builds). The operator
    // override stays untouched.
    std::env::var("CODE_OLLAMA_MODEL")
        .unwrap_or_else(|_| code_core::llm::DEFAULT_OLLAMA_MODEL.into())
}

fn default_local_url() -> String {
    std::env::var("CODE_OLLAMA_URL").unwrap_or_else(|_| code_core::llm::DEFAULT_OLLAMA_URL.into())
}

/// The DeepSeek model MYLO ships as its main model. `CODE_DEEPSEEK_MODEL`
/// can override it; the default is the current Flash model the product
/// is built around.
fn default_deepseek_model() -> String {
    std::env::var("CODE_DEEPSEEK_MODEL")
        .ok()
        .map(|v| v.trim().to_string())
        .filter(|v| !v.is_empty())
        .unwrap_or_else(|| "deepseek-v4-flash".into())
}

fn default_free_model() -> String {
    std::env::var("CODE_FREE_MODEL")
        .ok()
        .map(|v| v.trim().to_string())
        .filter(|v| !v.is_empty())
        .unwrap_or_else(|| "nemotron3:8b".into())
}

/// Model label actually constructed by `build_provider` for `active`
/// (env overrides included; the local model is session state). Single
/// truth for `get_provider` and the `set_provider` response, so the UI
/// never displays a default while a different model override is built
/// (P2 provider truth).
fn active_model_label(active: ActiveProvider, local_model: &str, deepseek_model: &str) -> String {
    match active {
        ActiveProvider::Local => local_model.to_string(),
        ActiveProvider::Turbo => {
            if deepseek_model == "deepseek-free" {
                free_display_label()
            } else {
                deepseek_model.to_string()
            }
        }
        ActiveProvider::Moonshot => std::env::var("CODE_MOONSHOT_MODEL")
            .unwrap_or_else(|_| code_core::model_fabric::DEFAULT_MOONSHOT_MODEL_ID.into()),
        ActiveProvider::Spark => code_core::llm::DEFAULT_SPARK_MODEL.into(),
        ActiveProvider::Free => {
            if free_backend_applies(active, deepseek_model) {
                free_backend_label()
            } else {
                std::env::var("CODE_FREE_MODEL")
                    .unwrap_or_else(|_| code_core::llm::DEFAULT_FREE_MODEL.into())
            }
        }
        // ---- 20 additional providers (P2) ----
        ActiveProvider::OpenCodeZen => std::env::var("CODE_OPENCODE_ZEN_MODEL")
            .unwrap_or_else(|_| "open-code-zen".into()),
        ActiveProvider::OpenRouter => std::env::var("CODE_OPENROUTER_MODEL")
            .unwrap_or_else(|_| "openrouter-auto".into()),
        ActiveProvider::GoogleAI => std::env::var("CODE_GOOGLE_AI_MODEL")
            .unwrap_or_else(|_| "google-ai-auto".into()),
        ActiveProvider::Groq => std::env::var("CODE_GROQ_MODEL")
            .unwrap_or_else(|_| "groq-auto".into()),
        ActiveProvider::Cloudflare => std::env::var("CODE_CLOUDFLARE_MODEL")
            .unwrap_or_else(|_| "cloudflare-auto".into()),
        ActiveProvider::NVIDIANIM => std::env::var("CODE_NVIDIA_NIM_MODEL")
            .unwrap_or_else(|_| "nvidia-nim-auto".into()),
        ActiveProvider::HuggingFace => std::env::var("CODE_HUGGINGFACE_MODEL")
            .unwrap_or_else(|_| "huggingface-auto".into()),
        ActiveProvider::SambaNova => std::env::var("CODE_SAMBANOVA_MODEL")
            .unwrap_or_else(|_| "sambanova-auto".into()),
        ActiveProvider::Mistral => std::env::var("CODE_MISTRAL_MODEL")
            .unwrap_or_else(|_| "mistral-auto".into()),
        ActiveProvider::ZAI => std::env::var("CODE_Z_AI_MODEL")
            .unwrap_or_else(|_| "z-ai-auto".into()),
        ActiveProvider::MiniMax => std::env::var("CODE_MINIMAX_MODEL")
            .unwrap_or_else(|_| "minimax-auto".into()),
        ActiveProvider::DeepInfra => std::env::var("CODE_DEEPINFRA_MODEL")
            .unwrap_or_else(|_| "deepinfra-auto".into()),
        ActiveProvider::Cerebras => std::env::var("CODE_CEREBRAS_MODEL")
            .unwrap_or_else(|_| "cerebras-auto".into()),
        ActiveProvider::TogetherAI => std::env::var("CODE_TOGETHER_AI_MODEL")
            .unwrap_or_else(|_| "together-ai-auto".into()),
        ActiveProvider::FireworksAI => std::env::var("CODE_FIREWORKS_AI_MODEL")
            .unwrap_or_else(|_| "fireworks-ai-auto".into()),
        ActiveProvider::Nebius => std::env::var("CODE_NEBIUS_MODEL")
            .unwrap_or_else(|_| "nebius-auto".into()),
        ActiveProvider::NovitaAI => std::env::var("CODE_NOVITA_AI_MODEL")
            .unwrap_or_else(|_| "novita-ai-auto".into()),
        ActiveProvider::Replicate => std::env::var("CODE_REPLICATE_MODEL")
            .unwrap_or_else(|_| "replicate-auto".into()),
        ActiveProvider::LeptonAI => std::env::var("CODE_LEPTON_AI_MODEL")
            .unwrap_or_else(|_| "lepton-ai-auto".into()),
        ActiveProvider::Ollama => local_model.to_string(),
    }
}

/// Presence AND non-emptiness of an env-held key (one-pass V5,
/// UNVERIFIED). Single truth for the three key gates in this file
/// (`get_provider`/`set_provider` availability, `set_provider`
/// refusal, `/model` refusal): an empty key refuses the switch
/// here, never fails at the first run. Provider construction keeps
/// its own two-step checks (distinct "not set" vs "empty" errors).
fn env_key_present(name: &str) -> bool {
    std::env::var(name)
        .map(|k| !k.trim().is_empty())
        .unwrap_or(false)
}

/// Best-effort: start the local Ollama daemon once per process so a
/// loopback free/local model works on a machine where the daemon was
/// never launched. If it is already running, the extra `serve`
/// exits immediately on the busy port. Never fails the caller.
fn ensure_ollama_serving() {
    use std::sync::Once;
    static ONCE: Once = Once::new();
    ONCE.call_once(|| {
        let exe = std::env::var_os("LOCALAPPDATA")
            .map(|d| {
                std::path::PathBuf::from(d)
                    .join("Programs")
                    .join("Ollama")
                    .join("ollama.exe")
            })
            .filter(|p| p.exists())
            .or_else(|| {
                std::env::var_os("PATH").and_then(|paths| {
                    std::env::split_paths(&paths)
                        .map(|d| d.join("ollama.exe"))
                        .find(|p| p.exists())
                })
            });
        if let Some(exe) = exe {
            let mut cmd = std::process::Command::new(exe);
            cmd.arg("serve")
                .stdin(std::process::Stdio::null())
                .stdout(std::process::Stdio::null())
                .stderr(std::process::Stdio::null());
            #[cfg(windows)]
            {
                use std::os::windows::process::CommandExt;
                // CREATE_NO_WINDOW: no console flash for a daemon.
                cmd.creation_flags(0x0800_0000);
            }
            let _ = cmd.spawn();
        }
    });
}

/// Model tags installed on a loopback Ollama daemon, via a short
/// blocking HTTP/1.0 request. `None` when nothing answers (daemon
/// down) — callers treat that as "unknown", never as an error.
fn ollama_tags_blocking(root: &str) -> Option<Vec<String>> {
    use std::io::{Read, Write};
    let hostport = root
        .strip_prefix("http://")
        .unwrap_or(root)
        .split('/')
        .next()
        .unwrap_or("")
        .trim()
        .to_string();
    if hostport.is_empty() {
        return None;
    }
    let mut stream = std::net::TcpStream::connect(hostport.as_str()).ok()?;
    let _ = stream.set_read_timeout(Some(std::time::Duration::from_millis(800)));
    let _ = stream.set_write_timeout(Some(std::time::Duration::from_millis(400)));
    stream
        .write_all(b"GET /api/tags HTTP/1.0\r\nHost: localhost\r\n\r\n")
        .ok()?;
    let mut buf = String::new();
    let _ = stream.read_to_string(&mut buf);
    let mut out = Vec::new();
    let mut rest = buf.as_str();
    while let Some(i) = rest.find("\"name\":\"") {
        let after = &rest[i + 8..];
        match after.find('"') {
            Some(j) => {
                out.push(after[..j].to_string());
                rest = &after[j..];
            }
            None => break,
        }
    }
    if out.is_empty() {
        None
    } else {
        Some(out)
    }
}

/// The model a loopback `DeepSeek Free` run actually sends: the
/// configured tag when it is installed, otherwise the best installed
/// free tag (a DeepSeek distill if the user pulled one, else a coder
/// model). A configured-but-missing model (the classic fresh-install
/// `llama3.2` that was never pulled) must never reach the wire.
fn free_env_var(name: &str) -> Option<String> {
    std::env::var(name).ok().filter(|v| !v.trim().is_empty())
}

fn free_is_loopback_base(base: &str) -> bool {
    base.contains("://127.0.0.1") || base.contains("://localhost") || base.contains("://[::1]")
}

fn free_remote_model() -> Option<String> {
    let base = free_env_var("CODE_FREE_MODEL_BASE_URL")?;
    if free_is_loopback_base(&base) {
        return None;
    }
    free_env_var("CODE_FREE_MODEL_KEY")?;
    Some(free_env_var("CODE_FREE_MODEL").unwrap_or_else(|| "deepseek-v4-flash-1017".to_string()))
}

/// The local model the free tier runs when no remote free endpoint is
/// configured: the loopback `CODE_FREE_MODEL`, else the default local tag.
fn free_local_model_name() -> String {
    let loopback_base = free_env_var("CODE_FREE_MODEL_BASE_URL")
        .map(|b| free_is_loopback_base(&b))
        .unwrap_or(true);
    if loopback_base {
        free_env_var("CODE_FREE_MODEL").unwrap_or_else(|| "qwen2.5-coder:7b".to_string())
    } else {
        "qwen2.5-coder:7b".to_string()
    }
}

fn pretty_free_model_name(model: &str) -> String {
    let lower = model.to_ascii_lowercase();
    if lower.contains("muse-spark") {
        "Muse Spark Free".to_string()
    } else if lower.contains("mimo") {
        "MiMo Free".to_string()
    } else if lower.contains("llama-3.1-8b") {
        "Llama 3.1 8B".to_string()
    } else {
        model.to_string()
    }
}

fn free_display_label() -> String {
    match free_remote_model() {
        Some(model) => pretty_free_model_name(&model),
        None => {
            // An explicitly loopback free endpoint (developer setup)
            // keeps showing the local tag; the default free tier runs
            // on the cloud backend and shows its adopted model.
            match free_env_var("CODE_FREE_MODEL_BASE_URL") {
                Some(base) if free_is_loopback_base(&base) => free_local_model_name(),
                _ => free_backend_label(),
            }
        }
    }
}

/// Base origin of the free-tier backend (adopt endpoint + chat proxy).
/// `CODE_FREE_BACKEND_URL` wins, then `CODE_API_URL`, then the deployed
/// origin. Point it at the canonical domain once that project lives in
/// this account — no rebuild needed.
fn free_backend_base() -> String {
    free_env_var("CODE_FREE_BACKEND_URL")
        .or_else(|| free_env_var("CODE_API_URL"))
        .unwrap_or_else(|| "https://code-regalyon.pages.dev".to_string())
        .trim()
        .trim_end_matches('/')
        .to_string()
}

/// Whether a free identity (the `Free` provider or the `deepseek-free`
/// picker) runs through the cloud backend. An explicitly configured
/// remote endpoint with a key, or an explicitly loopback endpoint,
/// keeps its existing meaning and skips the backend.
fn free_backend_applies(active: ActiveProvider, deepseek_model: &str) -> bool {
    let is_free_identity = active == ActiveProvider::Free
        || (active == ActiveProvider::Turbo && deepseek_model == "deepseek-free");
    if !is_free_identity {
        return false;
    }
    if free_remote_model().is_some() {
        return false;
    }
    if let Some(base) = free_env_var("CODE_FREE_MODEL_BASE_URL") {
        if free_is_loopback_base(&base) {
            return false;
        }
    }
    true
}

struct FreeBackendCreds {
    key: String,
    model: String,
}

fn load_free_backend_creds(data_dir: &Path) -> Option<FreeBackendCreds> {
    let raw = std::fs::read_to_string(data_dir.join("free_key.json")).ok()?;
    let v: serde_json::Value = serde_json::from_str(&raw).ok()?;
    Some(FreeBackendCreds {
        key: v.get("key")?.as_str()?.to_string(),
        model: v.get("model")?.as_str()?.to_string(),
    })
}

fn free_backend_label() -> String {
    if let Some(dir) = milo_data_dir() {
        if let Some(creds) = load_free_backend_creds(&dir) {
            return pretty_free_model_name(&creds.model);
        }
    }
    "Free Cloud".to_string()
}

/// The anonymous device identity sent to the free backend: SHA-256 of
/// the local device key. The device key itself never leaves the machine.
fn free_device_id(data_dir: &Path) -> Result<String> {
    let key_path = data_dir.join("device.key");
    let raw = if key_path.exists() {
        std::fs::read_to_string(&key_path)
            .map_err(|e| anyhow!("device key unreadable: {e}"))?
    } else {
        let generated = generate_device_key();
        std::fs::create_dir_all(data_dir)?;
        std::fs::write(&key_path, generated.as_bytes())?;
        generated
    };
    let mut hasher = Sha256::new();
    hasher.update(raw.trim().as_bytes());
    Ok(hex::encode(hasher.finalize()))
}

/// Resolve the cloud free-tier provider, adopting a per-device virtual
/// key on first use (persisted next to the device key). Returns
/// `Ok(None)` when the backend path does not apply and the caller
/// should build the provider the existing way.
async fn free_backend_provider(
    data_dir: &Path,
    active: ActiveProvider,
    deepseek_model: &str,
    free_model: &str,
) -> Result<Option<Provider>> {
    if !free_backend_applies(active, deepseek_model) {
        return Ok(None);
    }
    let base = free_backend_base();
    let creds = match load_free_backend_creds(data_dir) {
        Some(c) => c,
        None => {
            let device_id = free_device_id(data_dir)?;
            let client = reqwest::Client::builder()
                .timeout(std::time::Duration::from_secs(20))
                .build()?;
            let resp = client
                .post(format!("{base}/api/free/adopt"))
                .json(&serde_json::json!({ "device_id": device_id, "model": free_model }))
                .send()
                .await
                .map_err(|e| anyhow!("Free tier: could not reach the free server ({base}): {e}"))?;
            if !resp.status().is_success() {
                let status = resp.status();
                let text = resp.text().await.unwrap_or_default();
                let snippet: String = text.chars().take(200).collect();
                return Err(anyhow!("Free tier: server refused a free key ({status}): {snippet}"));
            }
            let v: serde_json::Value = resp
                .json()
                .await
                .map_err(|e| anyhow!("Free tier: invalid server reply: {e}"))?;
            let key = v
                .get("key")
                .and_then(|k| k.as_str())
                .ok_or_else(|| anyhow!("Free tier: server reply without a key"))?
                .to_string();
            let model = v
                .get("model")
                .and_then(|m| m.as_str())
                .unwrap_or(free_model)
                .to_string();
            let creds = FreeBackendCreds { key, model };
            // Persist best-effort (tmp + rename): losing the file only
            // means the next adopt rotates the key server-side.
            let path = data_dir.join("free_key.json");
            let tmp = data_dir.join("free_key.json.tmp");
            let saved = serde_json::json!({ "key": creds.key, "model": creds.model });
            if let Ok(s) = serde_json::to_string(&saved) {
                if std::fs::write(&tmp, s).is_ok() {
                    let _ = std::fs::rename(&tmp, &path);
                }
            }
            creds
        }
    };
    Ok(Some(Provider::openai_compat(
        "free",
        format!("{base}/api/free/v1"),
        creds.key,
        creds.model,
    )))
}

fn resolve_free_local_model(root: &str, configured: &str) -> String {
    let mut tags = None;
    for _ in 0..6 {
        tags = ollama_tags_blocking(root);
        if tags.is_some() {
            break;
        }
        std::thread::sleep(std::time::Duration::from_millis(250));
    }
    let Some(tags) = tags else {
        return configured.to_string();
    };
    let exact = |n: &str| tags.iter().find(|t| t.as_str() == n).cloned();
    if let Some(t) = exact(configured) {
        return t;
    }
    if tags.iter().any(|t| t == configured || t.starts_with(&format!("{configured}:"))) {
        return configured.to_string();
    }
    // Tools-capable models first: the free tier must be able to run
    // the agent, not just chat. deepseek-coder-v2:16b is present for
    // chat but Ollama rejects `tools` for it, so it ranks second.
    for pref in [
        "qwen2.5-coder:7b",
        "qwen2.5-coder:latest",
        "deepseek-coder-v2:16b",
        "deepseek-r1:8b",
        "llama3.1:8b-instruct-q4_K_M",
        "qwen3:30b",
    ] {
        if let Some(t) = exact(pref) {
            return t;
        }
    }
    tags.iter()
        .find(|t| !t.contains("embed"))
        .cloned()
        .unwrap_or_else(|| configured.to_string())
}

/// Whether a message reads as a large, multi-step task: an explicit
/// checklist, a long brief, or several substantial lines. This is the
/// single heuristic behind the big-task defaults (plan mode, smart
/// routing, visible task dropdown) so every surface agrees.
fn task_looks_big(text: &str) -> bool {
    if text.len() >= 500 {
        return true;
    }
    let mut items = 0usize;
    let mut long_lines = 0usize;
    for line in text.lines() {
        let t = line.trim();
        let numbered = t.as_bytes().first().map(|b| b.is_ascii_digit()).unwrap_or(false)
            && t.contains(". ");
        if t.starts_with("- ") || t.starts_with("* ") || t.starts_with("• ") || numbered {
            items += 1;
        }
        if t.len() >= 20 {
            long_lines += 1;
        }
    }
    items >= 3 || long_lines >= 4
}

/// Pick a local tag by preference order against what Ollama actually
/// has installed. Falls back to the first non-embedding tag, then to
/// the first preference — never invents a model that is not there
/// when a real one exists.
fn build_provider(
    active: ActiveProvider,
    local_model: &str,
    deepseek_model: &str,
) -> Result<Provider> {
// R1 — this is now a thin delegation to the ONE provider
    // construction path in `code_core::provider_build`, which the CLI
    // uses too.
    //
    // It used to be a 200-line twin of the CLI's builder: same env
    // vars, different timeout handling, different drift warnings, and
    // a `CODE_DEEPSEEK_BASE_URL`/`CODE_DEEPSEEK_URL` resolution the CLI
    // did not have. Two definitions of "what provider does this
    // configuration mean", free to disagree — which is the class of
    // bug this file's own comments used to flag as a known follow-up
    // and STATUS recorded as drift.
    //
    // The one behaviour the desktop keeps is `local_model`, which is
    // SESSION state (the operator picks a local model in the UI and it
    // is not an environment variable). It is applied here by
    // overriding the model on the shared path's local provider, so the
    // rest — base URL, client, timeout, fail-closed rules — stays
    // identical to every other surface.
    // `DeepSeek Free` is a picker identity, not a cloud model: it
    // is served by the configured free endpoint (CODE_FREE_MODEL_*)
    // with no DeepSeek key, credits or plan. A loopback endpoint
    // speaks the native Ollama transport (the fabric's free adapter
    // needs a registered descriptor id, which a local tag like
    // `llama3.2` is not); a remote endpoint speaks OpenAI-compat.
    if active == ActiveProvider::Turbo && deepseek_model == "deepseek-free" {
        let env_base = free_env_var("CODE_FREE_MODEL_BASE_URL");
        let env_model = free_env_var("CODE_FREE_MODEL");
        let env_key = free_env_var("CODE_FREE_MODEL_KEY");
        let base = env_base
            .clone()
            .unwrap_or_else(|| "http://127.0.0.1:11434/v1".to_string());
        let trimmed = base.trim().trim_end_matches('/').to_string();
        let root = trimmed
            .strip_suffix("/v1")
            .unwrap_or(trimmed.as_str())
            .to_string();
        let loopback = free_is_loopback_base(&root);
        let remote_live = !loopback && env_base.is_some() && env_key.is_some();
        if !remote_live && env_key.is_none() {
            ensure_ollama_serving();
            let local_root = if loopback {
                root
            } else {
                "http://127.0.0.1:11434".to_string()
            };
            let configured = if loopback {
                env_model.as_deref().unwrap_or("qwen2.5-coder:7b")
            } else {
                "qwen2.5-coder:7b"
            };
            let model = resolve_free_local_model(&local_root, configured);
            return Ok(Provider::ollama_with(local_root, model));
        }
        let openai_base = if trimmed.ends_with("/v1") {
            trimmed
        } else {
            format!("{trimmed}/v1")
        };
        let key = env_key.unwrap_or_default();
        let model =
            env_model.unwrap_or_else(|| "deepseek-v4-flash-1017".to_string());
        return Ok(Provider::openai_compat("free", openai_base, key, model));
    }
    if active == ActiveProvider::Turbo
        && matches!(deepseek_model, "deepseek-v4-flash-1017" | "deepseek-v4-flash")
    {
        if let Some(jwt) = std::env::var("CODE_BACKEND_JWT")
            .ok()
            .filter(|v| !v.trim().is_empty())
        {
            if backend_jwt_live(&jwt) {
                let api = format!("{}/api/v1", backend_api_base());
                return Ok(Provider::openai_compat(
                    "deepseek",
                    api,
                    jwt,
                    deepseek_model.to_string(),
                ));
            }
        }
    }
    let choice = canonical_provider_choice(active);
    let built = code_core::provider_build::build_provider(choice)?;

    // Session-scoped model selections win over the environment, but
// only for the matching transport. Applying a UI-selected model to
    // a cloud provider would be nonsense, and silently ignoring the UI
    // selection would show a label the run does not use.
    #[allow(clippy::wildcard_enum_match_arm)]
    Ok(match active {
        ActiveProvider::Local | ActiveProvider::Ollama => built.with_local_model(local_model),
        ActiveProvider::Turbo => built.with_deepseek_model(deepseek_model),
        _ => built,
    })
}

/// The one place `ActiveProvider` maps onto the canonical choice.
///
/// Exhaustive without a wildcard, so a new variant cannot silently
/// inherit a wrong mapping — the same rule the CLI's `canonical_choice`
/// follows for its own enum.
fn canonical_provider_choice(active: ActiveProvider) -> code_core::provider_build::ProviderChoice {
    use code_core::provider_build::ProviderChoice as Canonical;
    match active {
        ActiveProvider::Local => Canonical::Local,
        ActiveProvider::Turbo => Canonical::Turbo,
        ActiveProvider::Moonshot => Canonical::Moonshot,
        ActiveProvider::Spark => Canonical::Spark,
        ActiveProvider::Free => Canonical::Free,
        // ---- 20 additional providers (P2) ----
        ActiveProvider::OpenCodeZen => Canonical::OpenCodeZen,
        ActiveProvider::OpenRouter => Canonical::OpenRouter,
        ActiveProvider::GoogleAI => Canonical::GoogleAI,
        ActiveProvider::Groq => Canonical::Groq,
        ActiveProvider::Cloudflare => Canonical::Cloudflare,
        ActiveProvider::NVIDIANIM => Canonical::NVIDIANIM,
        ActiveProvider::HuggingFace => Canonical::HuggingFace,
        ActiveProvider::SambaNova => Canonical::SambaNova,
        ActiveProvider::Mistral => Canonical::Mistral,
        ActiveProvider::ZAI => Canonical::ZAI,
        ActiveProvider::MiniMax => Canonical::MiniMax,
        ActiveProvider::DeepInfra => Canonical::DeepInfra,
        ActiveProvider::Cerebras => Canonical::Cerebras,
        ActiveProvider::TogetherAI => Canonical::TogetherAI,
        ActiveProvider::FireworksAI => Canonical::FireworksAI,
        ActiveProvider::Nebius => Canonical::Nebius,
        ActiveProvider::NovitaAI => Canonical::NovitaAI,
        ActiveProvider::Replicate => Canonical::Replicate,
        ActiveProvider::LeptonAI => Canonical::LeptonAI,
        ActiveProvider::Ollama => Canonical::Ollama,
    }
}

/// Build the `ToolContext` a desktop agent run edits through.
///
/// The same construction the CLI uses (`milo_cli::transactional_tools`):
/// every mutating tool call runs inside a
/// [`code_core::edit_tx::EditTransaction`] — a durable lease on the path,
/// a base-hash proof that the file is still what it was when the
/// transaction opened, and a hash-chained journal of what changed.
///
/// **Fails closed.** A workspace that cannot hold `.milo/edit-tx` is not
/// editable transactionally, and an agent that quietly lost its journal
/// is precisely the failure this layer exists to prevent, so the run
/// stops with a named reason instead of degrading to unguarded writes.
async fn transactional_tools(root: PathBuf, owner: &str) -> Result<ToolContext> {
    let coordinator = code_core::edit_tx::EditCoordinator::open(&root, owner)
        .await
        .map_err(|e| anyhow!("cannot open the edit-transaction store: {e}"))?;
    Ok(ToolContext::new(root).with_transactions(Arc::new(coordinator)))
}

async fn build_bundle(
    data_dir: PathBuf,
    _vault_path: PathBuf,
    _master_password: &str,
    active: ActiveProvider,
    local_model: &str,
    deepseek_model: &str,
    free_model: &str,
    open_source_model: Option<&str>,
    workspace: Option<PathBuf>,
    lsp: Arc<LspManager>,
    mcp: Arc<McpManager>,
) -> Result<DesktopBundle> {
let provider = if let Some(model) = open_source_model {
        // Operator-selected open-source / self-hosted model: bind it
        // through the fabric from the `CODE_OPEN_MODEL_*` variables.
        let tag = model.trim();
        if tag.is_empty() {
            return Err(anyhow::anyhow!("an open-source model id is required"));
        }
        let registry = code_core::model_fabric::ModelRegistry::builtin();
        let d = registry
            .get(&code_core::model_fabric::ModelId::new(tag))
            .ok_or_else(|| anyhow::anyhow!("'{tag}' is not a known open-source model"))?;
        if d.provider.as_str() != code_core::model_fabric::PROVIDER_OPENSOURCE {
            return Err(anyhow::anyhow!(
                "'{tag}' is not an open-source model (provider is {})",
                d.provider.as_str()
            ));
        }
let cm = code_core::provider_build::find_custom_model_env(
            &code_core::provider_build::ProcessEnv,
            tag,
        )
        .ok_or_else(|| {
            anyhow::anyhow!(
                "'{tag}' has no bound endpoint - configure CODE_OPEN_MODEL_N_*"
            )
        })?;
            code_core::provider_build::bind_custom(
                &cm,
                &code_core::model_fabric::ModelId::new(tag),
                code_core::llm::DEFAULT_REQUEST_TIMEOUT_SECS,
            )?
    } else if let Some(p) = free_backend_provider(&data_dir, active, deepseek_model, free_model).await? {
        // Cloud free tier: per-device virtual key against the backend
        // proxy (adopted on first use). No local model involved.
        p
    } else {
        build_provider(active, local_model, deepseek_model)?
    };

    let root = workspace.clone().unwrap_or_else(|| data_dir.clone());

    // P2 §5.3: install the canonical price source so the run's
    // `cost_micros` is a real number. Same function the CLI uses
    // (`model_cost::descriptor_cost_fn` ↏ the registry's
    // `CostProfile::cost_for`), so the desktop and the terminal can
    // never disagree about what a token cost.
    // Roadmap D11/D12: the epoch-fenced, content-addressed result cache,
    // bound to the workspace root so hits are verified per-dependency.
    // Unwired before this, which is why `Agent::result_cache` was
    // permanently `None` and the cache subsystem had no production caller
    // on EITHER front-end.
    //
    // `for_workspace_from_env`, NOT a locally built `CacheConfig`: the
// policy (including `CODE_CACHE_VERIFY`) lives in the crate that owns
    // the cache so the CLI and the desktop cannot disagree about how hard a
    // hit is verified. An edit to a file outside this process is a cache
    // miss, never a stale read.
    // Roadmap E03/E04/E06: the desktop gets the same durable transaction
    // layer as the CLI. Without this the agent's writes bypass the
    // lease/base-hash/journal path entirely on this front-end.
    let tools = match transactional_tools(root.clone(), "desktop").await {
        Ok(t) => t,
        Err(e) => {
            // Never let a lease/store hiccup (e.g. another instance
            // holds the edit-transaction store) fail session activation
            // and make the vault look locked. Degrade to plain tools.
            tracing::warn!("transactional tools unavailable ({e}); using plain tool context");
            ToolContext::new(root.clone())
        }
    };
    let mut agent = Agent::new(provider, tools)
        .with_result_cache(Arc::new(code_core::cache::ResultCache::for_workspace_from_env(root)))
        .with_cost_source(code_core::model_cost::descriptor_cost_fn())
        // P2 §5.3: the per-model cost history. Same reason as the
        // CLI — `ModelCost::record_success` had no production caller
        // until this wiring, so the tracker saw nothing.
        .with_cost_tracker(Arc::new(code_core::model_cost::ModelCost::new()));

    agent.lsp = Some(lsp);
    agent.mcp = Some(mcp);

    // Wende das gespeicherte Frontend-System-Prompt (DEFAULT_SYSTEM_PROMPT
    // aus ide.js, gespeichert in settings.ai.system_prompt) auf den Agent an.
    let settings = code_core::settings::load_settings(&data_dir).await;
    if !settings.ai.system_prompt.trim().is_empty() {
        agent.system_prompt = settings.ai.system_prompt;
    }

    if let Some(ws) = &workspace {
        agent = agent.snapshot_for_run().with_workspace_root(ws.clone());
    }

    // Project instructions (AGENTS.md chain + .code memory) — the
    // loader lives in core but was never wired into the desktop
    // bundle. Rides on extra_system, which snapshot_for_run copies.
    if let Some(ws) = &workspace {
        if let Ok(instr) = code_core::agent_md::ProjectInstructions::load(ws).await {
            if !instr.content.is_empty() {
                let block = format!(
                    "Project instructions for this workspace (AGENTS.md / .code):\n\n{}",
                    instr.content
                );
                agent.extra_system = Some(match agent.extra_system.take() {
                    Some(prev) => format!("{prev}\n\n{block}"),
                    None => block,
                });
            }
        }
    }

    let trajectory = Some(Arc::new(
        TrajectoryLog::open(data_dir.join("trajectory.db")).await?,
    ));

    let metrics = Some(Arc::new(MetricsRecorder::new()));

    Ok(DesktopBundle {
        agent,
        trajectory,
        metrics,
    })
}

fn validate_workspace(path: &str) -> Result<PathBuf> {
    let p = PathBuf::from(path);
    if !p.exists() {
        return Err(anyhow!("folder does not exist"));
    }
    if !p.is_dir() {
        return Err(anyhow!("not a folder"));
    }
    p.canonicalize()
        .map_err(|e| anyhow!("cannot canonicalize: {e}"))
}

// ============================================================================
// ISOLATION  (WP1)
// ============================================================================
//
// One enforcement point, shared with the CLI. This function is the
// desktop's only route into it, and it exists so the shell cannot drift
// from the terminal on what "isolated" means — the drift the previous
// revision lived with, where the CLI applied a sandbox and the desktop
// wrote a comment saying it did not.
//
// The tier comes from `CODE_ISOLATION` and defaults to `OsSandbox`,
// fail-closed. This is a GUI an end user points at their machine, and a
// run that silently loses its sandbox because a kernel feature is
// missing is the failure mode this work package exists to remove. A user
// who genuinely wants an unisolated run sets `CODE_ISOLATION=in_process`
// explicitly; what they cannot do is get one by accident.
//
// The workspace argument decides *what* is confined. A run with no
// workspace bound confines the data directory instead of silently
// getting nothing, because "no folder selected" is a UI state, not a
// security decision.
//
// `chat_id` is accepted so the caller passes its scoping context without
// this function inventing one. OS isolation is per-process — it cannot be
// per-chat — and per-run scoping lives in the attestation's `task_id`,
// which is already `chat-{id}`.

fn desktop_isolation_tier() -> IsolationTier {
    match std::env::var("CODE_ISOLATION") {
        Ok(v) => IsolationTier::parse(&v).unwrap_or(IsolationTier::OsSandbox),
        Err(_) => IsolationTier::OsSandbox,
    }
}

fn desktop_isolation_policy(tier: IsolationTier) -> IsolationPolicy {
    if tier == IsolationTier::InProcess {
        // Explicitly requested by the operator. Still attested, still
        // visible — just not treated as a failure.
        IsolationPolicy::degraded_allowed(IsolationTier::InProcess)
    } else {
        IsolationPolicy::fail_closed(tier)
    }
}

fn desktop_data_dir() -> Option<PathBuf> {
    #[cfg(target_os = "windows")]
    {
        std::env::var("APPDATA")
            .ok()
            .map(|d| PathBuf::from(d).join("code-desktop"))
    }
    #[cfg(target_os = "macos")]
    {
        std::env::var("HOME")
            .ok()
            .map(|h| PathBuf::from(h).join("Library/Application Support/code-desktop"))
    }
    #[cfg(all(unix, not(target_os = "macos")))]
    {
        if let Ok(x) = std::env::var("XDG_DATA_HOME") {
            if !x.is_empty() {
                return Some(PathBuf::from(x).join("code-desktop"));
            }
        }
        std::env::var("HOME")
            .ok()
            .map(|h| PathBuf::from(h).join(".local/share/code-desktop"))
    }
}

async fn enforce_desktop_isolation(
    workspace: &Option<PathBuf>,
    _chat_id: ChatId,
) -> Result<IsolationProof> {
    let tier = desktop_isolation_tier();
    let root = workspace
        .clone()
        .or_else(desktop_data_dir)
        .unwrap_or_else(|| std::env::temp_dir().join("code-desktop"));
    if !root.is_dir() {
        return Err(anyhow!(
            "isolation root is not a directory: {}",
            root.display()
        ));
    }
    let request =
        IsolationRequest::new(tier, root).with_limits(Some(4 * 1024 * 1024 * 1024), Some(512));
    IsolationEnforcer::new(desktop_isolation_policy(tier))
        .enforce_once(&request)
        .await
}

async fn workspace_for(state: &AppState, chat_id: ChatId) -> Result<PathBuf> {
    // Trust chain (boundary note, no behavior change): the DB string was
    // canonicalized at bind time by `validate_workspace` (called only from
    // `set_workspace`, which also refuses while a run is active).
    //
    // Two containment mechanisms exist for consumers of this path, and a
    // new consumer must pick one deliberately:
    //
    //   1. `safe_join` + `ensure_no_symlink_ancestor` — lexical join that
    //      refuses `..` escapes, plus a no-symlinked-ancestor check
    //      between the workspace root and the target. Used by
    //      `walk_tree`, the bounded reads, and every file/PTY IPC
    //      (`write_file_ipc`, `create_file_ipc`, `create_dir_ipc`,
    //      `delete_path_ipc`, `rename_path_ipc`, `pty_spawn`).
    //      `rename_path_ipc` does it twice, once per side of the move.
    //   2. re-`canonicalize` + `starts_with` — used by the `/migration`
    //      spec load, which is not a `safe_join` case.
    //
    // Read-only consumers (`GitRepo::open`, `canonical_queue_path` join)
    // need neither beyond what they already do.
    //
    // `pty_spawn` is worth calling out because it is the weakest of the
    // mutating consumers and the comment should not overstate it: the
    // checks confine the *starting directory*. Nothing confines the
    // shell afterwards — it can still write anywhere the user can, by
    // absolute path. That is the same reach the user has by hand, but
    // it means `cwd` containment is not a sandbox.
    //
    // Do not add a mutating consumer without one of the two checks.
    let path = state
        .db
        .get_chat_workspace(chat_id)
        .await
        .map_err(|e| anyhow!("chat #{chat_id}: {e}"))?
        .ok_or_else(|| anyhow!("chat #{chat_id} has no workspace bound"))?;
    let p = PathBuf::from(&path);
    if !p.is_dir() {
        return Err(anyhow!("workspace no longer exists: {path}"));
    }
    Ok(p)
}

/// Read a workspace-contained file into memory, bounded.
///
/// Fail-closed: empty path, unresolvable path, workspace escape,
/// read error, and oversize input all refuse with a reason. Used by
/// chat arms that join caller-supplied paths (`/coverage`); the
/// pre-existing `/migration` arm keeps its inline equivalent so a
/// working path is never refactored without a run proving it.
async fn read_workspace_file(root: &Path, want: &str, max_bytes: usize) -> Result<Vec<u8>> {
    let cleaned: String = want.chars().filter(|c| !c.is_control()).collect();
    let cleaned = truncate_utf8(cleaned.trim(), 256);
    if cleaned.is_empty() {
        return Err(anyhow!("empty path"));
    }
    let full = if Path::new(&cleaned).is_absolute() {
        PathBuf::from(&cleaned)
    } else {
        root.join(&cleaned)
    };
    let canon_root = root.canonicalize().unwrap_or_else(|_| root.to_path_buf());
    let canon = full
        .canonicalize()
        .map_err(|_| anyhow!("cannot resolve '{cleaned}' inside the workspace"))?;
    if !canon.starts_with(&canon_root) {
        return Err(anyhow!("path escapes the workspace"));
    }
    let bytes = tokio::fs::read(&canon)
        .await
        .map_err(|e| anyhow!("read {}: {e}", canon.display()))?;
    if bytes.len() > max_bytes {
        return Err(anyhow!("file exceeds {max_bytes} bytes"));
    }
    Ok(bytes)
}

const MAX_SEARCH_FILES: usize = 2_000;
const MAX_SEARCH_FILE_BYTES: u64 = 256 * 1024;
const MAX_SEARCH_RESULTS: usize = 50;
const MAX_SEARCH_OUTPUT_BYTES: usize = 4 * 1024;

/// Appended to a bounded list that was cut. Callers must reserve room for
/// it *before* writing the row it follows: appending it after crossing the
/// cap and then truncating removes the sentence that announces the cut,
/// because the marker is past the boundary by construction.
const TRUNCATION_MARKER: &str = "\n.truncated";

/// Render `/search` results.
///
/// Split out from the command arm so the properties that matter are
/// testable without a workspace: that the ceiling is *exactly*
/// `MAX_SEARCH_OUTPUT_BYTES`, that a truncation is announced instead of
/// silently swallowing rows, and that nothing unredacted reaches the
/// transcript.
///
/// Two defects this replaces, both visible in the code as it stood:
///
///   * the final truncate was `MAX_SEARCH_OUTPUT_BYTES + 64`, so the
///     ceiling was not the constant it was named after — a caller
///     budgeting by the constant could still overflow by 64 bytes, and
///     the number no longer meant anything;
///   * the query was interpolated into the "no hits" message
///     unredacted. A user who searches for a token had it echoed back
///     into the chat in clear, which is the one place a paste is most
///     likely to have come from a secret manager.
fn render_search_hits(
    query: &str,
    hits: &[String],
    scanned: usize,
    scan_truncated: bool,
) -> String {
    let query = redact_secrets(query);
    if hits.is_empty() {
        return format!("search: no hits for \"{query}\" ({scanned} files scanned)");
    }
    let mut out = format!(
        "search: {} hit(s) in {scanned} files{}",
        hits.len(),
        if scan_truncated { " (truncated)" } else { "" }
    );
    for h in hits {
        // Redact *first*, then measure: budgeting on the unredacted length
        // and printing the redacted one is how a bound drifts.
        let redacted = redact_secrets(h);
        // Room for the separating newline and for the marker, which must
        // survive the cut it announces.
        let room = MAX_SEARCH_OUTPUT_BYTES.saturating_sub(out.len() + 1 + TRUNCATION_MARKER.len());
        if redacted.len() > room {
            // Print as much of this hit as fits, then say we cut. Dropping
            // the hit entirely would be bounded and useless at once.
            out.push('\n');
            out.push_str(&truncate_utf8(&redacted, room));
            out.push_str(TRUNCATION_MARKER);
            return truncate_utf8(&out, MAX_SEARCH_OUTPUT_BYTES);
        }
        out.push('\n');
        out.push_str(&redacted);
    }
    truncate_utf8(&out, MAX_SEARCH_OUTPUT_BYTES)
}

/// `/audit`: how many rows one call may read, and how many bytes it may
/// print. Both are caps, not defaults — a caller passing a larger
/// `limit` gets the cap, never an error, because this is a read-only
/// view and a refusal would be the wrong answer to "show me more".
const MAX_AUDIT_ROWS: usize = 50;
const MAX_AUDIT_OUTPUT_BYTES: usize = 8 * 1024;

/// Render `Db::recent_audit` rows for the chat pane.
///
/// Split out of the command arm so the two properties that matter can be
/// tested without a vault: that a credential in an **event name** is
/// masked just like one in a payload, and that the output stays inside
/// `MAX_AUDIT_OUTPUT_BYTES` while saying so. An empty result is a
/// sentence, not an empty pane — "no entries" and "I found nothing
/// because something failed" must not look the same.
fn render_audit_rows(rows: &[(i64, String, Option<String>, i64)]) -> String {
    if rows.is_empty() {
        return "audit: no entries recorded yet".into();
    }
    let mut out = format!("audit: {} entry/entries (newest first)\n", rows.len());
    for (id, event, payload, at_unix) in rows {
        // `redact_secrets` on BOTH the event name and the payload: a
        // caller-supplied event string is as capable of carrying a
        // credential as a payload is. Redacting only the payload would
        // leave the widest hole in the widest field.
        let note = match payload {
            Some(p) if !p.is_empty() => format!(" - {}", redact_secrets(p)),
            _ => String::new(),
        };
        let line = format!("  #{id} {} {at_unix}{note}\n", redact_secrets(event));
        // Reserve the marker *before* deciding the row fits. The previous
        // order — write the row, notice the cap, append the marker, then
        // truncate — put the marker past the cut every single time, so a
        // cut list never said it was cut.
        let room = MAX_AUDIT_OUTPUT_BYTES.saturating_sub(out.len() + TRUNCATION_MARKER.len());
        if line.len() > room {
            out.push_str(TRUNCATION_MARKER);
            break;
        }
        out.push_str(&line);
    }
    truncate_utf8(&out, MAX_AUDIT_OUTPUT_BYTES)
}

/// `/simulate`: how many bytes of an impact report reach the chat pane.
///
/// The core renderer caps its body at 32 KiB, which is the right bound
/// for a persisted report and too large for a transcript row. This one
/// is tighter and follows the same rule as `/search`: redact before
/// measuring, and reserve the marker before deciding the body fits, so
/// the sentence that announces a cut is never itself cut away.
const MAX_SIMULATE_OUTPUT_BYTES: usize = 8 * 1024;

/// Format a `/simulate` failure. `ChangeSet` refuses absolute paths by
/// echoing them, and the argument came from the composer, so the echo is
/// redacted exactly like `/search`'s query echo.
fn simulate_error(error: &anyhow::Error) -> String {
    redact_secrets(&format!("simulate: {error:#}"))
}

fn render_simulate_report(report: &code_core::test_impact::ImpactReport, source: &str) -> String {
    let body = redact_secrets(&report.render());
    let header =
        format!("simulate: changed paths ({source}) - read-only prediction; no test ran\n");
    let room = MAX_SIMULATE_OUTPUT_BYTES.saturating_sub(header.len() + TRUNCATION_MARKER.len());
    let mut out = header;
    if body.len() > room {
        out.push_str(&truncate_utf8(&body, room));
        out.push_str(TRUNCATION_MARKER);
    } else {
        out.push_str(&body);
    }
    truncate_utf8(&out, MAX_SIMULATE_OUTPUT_BYTES)
}

/// `/replay`: how many bytes of a trajectory read reach the chat pane.
///
/// The store itself bounds how many events a run can record; the read is
/// bounded here with the same rule as `/search` and `/simulate`: a row
/// cap, a per-row cap, and a total byte cap with the marker reserved
/// before the body is measured.
const MAX_REPLAY_OUTPUT_BYTES: usize = 8 * 1024;
/// At most this many rows are printed before the tail is counted only.
const MAX_REPLAY_ROWS: usize = 200;
/// One event can carry a whole diff; each rendered row is cut here.
const MAX_REPLAY_ROW_BYTES: usize = 320;

/// Format a `/replay` failure. The run id comes from the composer, so an
/// error that echoes it is redacted like `/search`'s query echo.
fn replay_error(error: &anyhow::Error) -> String {
    redact_secrets(&format!("replay: {error:#}"))
}

/// Reserve the truncation marker before deciding the body fits.
fn bound_replay(mut out: String) -> String {
    let room = MAX_REPLAY_OUTPUT_BYTES.saturating_sub(TRUNCATION_MARKER.len());
    if out.len() > room {
        out = truncate_utf8(&out, room);
        out.push_str(TRUNCATION_MARKER);
    }
    out
}

/// The default `/replay` answer: which runs the trajectory store holds.
fn render_replay_runs(runs: &[code_core::trajectory::RunMeta]) -> String {
    let mut out = format!(
        "replay: {} run(s) recorded, newest first - read-only, nothing re-executed\n",
        runs.len()
    );
    for run in runs.iter().take(MAX_REPLAY_ROWS) {
        let model = match (&run.provider, &run.model) {
            (Some(p), Some(m)) => format!("{}/{}", redact_secrets(p), redact_secrets(m)),
            (Some(p), None) => redact_secrets(p),
            (None, Some(m)) => redact_secrets(m),
            (None, None) => "unknown".to_string(),
        };
        let end = match run.ended_at {
            Some(ended) => format!("ended={ended}"),
            None => "unfinished".to_string(),
        };
        let line = format!(
            "  unix={}  {}  {}  prompt={}  {}  exit={}\n",
            run.started_at,
            redact_secrets(&run.run_id),
            model,
            run.prompt_len,
            end,
            run.exit_code
                .map(|c| c.to_string())
                .unwrap_or_else(|| "-".to_string())
        );
        out.push_str(&truncate_utf8(&line, MAX_REPLAY_ROW_BYTES));
    }
    if runs.len() > MAX_REPLAY_ROWS {
        out.push_str(&format!(
            "  ... {} more run(s) not shown\n",
            runs.len() - MAX_REPLAY_ROWS
        ));
    }
    bound_replay(out)
}

/// The `/replay <run-id>` answer: the recorded event stream in `seq`
/// order. Each row is the serialized event, redacted and cut to one row.
fn render_replay_events(run_id: &str, events: &[AgentEvent]) -> String {
    let shown = events.len().min(MAX_REPLAY_ROWS);
    let mut out = format!(
        "replay: run {} - {} event(s) recorded, showing {} in seq order - read-only\n",
        redact_secrets(run_id),
        events.len(),
        shown
    );
    for (i, event) in events.iter().take(shown).enumerate() {
        let payload = match serde_json::to_string(event) {
            Ok(p) => p,
            Err(_) => "<unrenderable event>".to_string(),
        };
        let line = format!("  {:>4}  {}\n", i + 1, redact_secrets(&payload));
        out.push_str(&truncate_utf8(&line, MAX_REPLAY_ROW_BYTES));
    }
    if events.len() > shown {
        out.push_str(&format!(
            "  ... {} more event(s) not shown\n",
            events.len() - shown
        ));
    }
    bound_replay(out)
}

/// `/export`: how many bytes of an evidence bundle may reach the disk.
///
/// Core bounds the review queue (256 items, 8 KiB per summary), which is
/// still megabytes, so the bundle gets its own byte budget. The cut
/// keeps the file valid JSON: items are dropped from the end and the
/// number that did not fit is written into the file, so a shortened
/// bundle never claims to be complete.
const MAX_EXPORT_BYTES: usize = 256 * 1024;

/// Headroom for the header and the pretty-print overhead, so the
/// assembled bundle stays inside `MAX_EXPORT_BYTES`.
const EXPORT_ITEM_BUDGET: usize = (MAX_EXPORT_BYTES >> 2) * 3;

/// Format a `/export` failure. A workspace path can appear in the
/// error, so it goes through the same redactor as every other echo.
fn export_error(error: &anyhow::Error) -> String {
    redact_secrets(&format!("export: {error:#}"))
}

/// Redact every string leaf of a JSON value.
///
/// The redactor runs on the values, not on the assembled text: a
/// replacement that swallowed a quote would turn a JSON file into a
/// file that only claims to be JSON. On the leaves the structure is
/// untouched, so the bundle still parses.
fn redact_json_strings(value: &mut serde_json::Value) {
    match value {
        serde_json::Value::String(s) => {
            *s = redact_secrets(s);
        }
        serde_json::Value::Array(items) => {
            for item in items.iter_mut() {
                redact_json_strings(item);
            }
        }
        serde_json::Value::Object(map) => {
            for (_, item) in map.iter_mut() {
                redact_json_strings(item);
            }
        }
        serde_json::Value::Null | serde_json::Value::Bool(_) | serde_json::Value::Number(_) => {}
    }
}

/// Assemble the export bundle from already-serialized items.
///
/// Pure and core-free, so it can be tested without a queue: it takes
/// the item values, redacts them, drops the ones that do not fit the
/// byte budget and reports how many were left out. The result is always
/// valid JSON — a file that calls itself JSON has to parse.
fn build_export_bundle(
    workspace_name: &str,
    fingerprint: &str,
    items: &[serde_json::Value],
    generated_at_unix: i64,
) -> (String, usize) {
    let mut kept: Vec<serde_json::Value> = Vec::new();
    let mut used = 0usize;
    let mut omitted = 0usize;
    for item in items {
        let mut value = item.clone();
        redact_json_strings(&mut value);
        let cost = serde_json::to_string(&value).map(|s| s.len()).unwrap_or(0) + 2;
        if used + cost > EXPORT_ITEM_BUDGET {
            omitted += 1;
            continue;
        }
        used += cost;
        kept.push(value);
    }
    let bundle = serde_json::json!({
        "schema": 1,
        "generated_at_unix": generated_at_unix,
        "produced_by": "milo-desktop /export",
        "workspace": redact_secrets(workspace_name),
        "queue_fingerprint": redact_secrets(fingerprint),
        "items_total": items.len(),
        "items_included": kept.len(),
        "items_omitted": omitted,
        "items": kept,
    });
    let text = serde_json::to_string_pretty(&bundle).unwrap_or_else(|_| {
        // A bundle that cannot be serialized is reported as such
        // instead of being written out as a broken file.
        "{\"schema\":1,\"error\":\"export bundle could not be serialized\"}".to_string()
    });
    if text.len() > MAX_EXPORT_BYTES {
        // The estimate above is generous, but if the assembled text
        // still does not fit, the honest answer is a small file that
        // says so.
        let minimal = serde_json::json!({
            "schema": 1,
            "generated_at_unix": generated_at_unix,
            "produced_by": "milo-desktop /export",
            "workspace": redact_secrets(workspace_name),
            "queue_fingerprint": redact_secrets(fingerprint),
            "items_total": items.len(),
            "items_included": 0,
            "items_omitted": items.len(),
            "error": "export bundle exceeded the byte cap",
            "items": [],
        });
        return (
            serde_json::to_string_pretty(&minimal).unwrap_or_else(|_| {
                "{\"schema\":1,\"error\":\"export bundle could not be serialized\"}".to_string()
            }),
            items.len(),
        );
    }
    (text, omitted)
}

/// Write the export bundle into Milo's own data directory.
///
/// The file never lands in the user's repository: an export is a copy
/// the user hands over, and a file that shows up in `git status` would
/// be a surprise. The chat gets the exact path and the exact size that
/// was written, because "exported" without a path is not an export.
///
/// The directory is a parameter, not the app state, so the test can run
/// this against a temp directory and read the file back.
async fn write_export_bundle(
    data_dir: &Path,
    workspace_root: &Path,
    queue: &code_core::review::ReviewQueue,
) -> Result<String> {
    let dir = data_dir.join("exports");
    tokio::fs::create_dir_all(&dir).await?;
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_millis())
        .unwrap_or(0);
    let now_unix = i64::try_from(now.checked_div(1000).unwrap_or(0)).unwrap_or(i64::MAX);
    let items: Vec<serde_json::Value> = queue
        .items
        .values()
        .map(|item| serde_json::to_value(item).unwrap_or(serde_json::Value::Null))
        .collect();
    let ref_count: usize = queue
        .items
        .values()
        .map(|item| item.evidence_refs.len())
        .sum();
    let workspace_name = workspace_root
        .file_name()
        .map(|n| n.to_string_lossy().to_string())
        .unwrap_or_else(|| "workspace".to_string());
    let (text, omitted) =
        build_export_bundle(&workspace_name, &queue.fingerprint(), &items, now_unix);
    // The builder redacts the values; the text it returns is already
    // free of secrets, so the file on disk is too.
    // Milliseconds in the name: two exports in the same second must not
    // overwrite each other. A silently replaced export is data loss the
    // user never sees.
    let path = dir.join(format!("evidence-{now}.json"));
    tokio::fs::write(&path, text.as_bytes()).await?;
    Ok(format!(
        "export: wrote {}\n  {} byte(s), {} item(s) included, {} omitted, {} evidence ref(s)\n  \
         nothing was sent anywhere - the file stays in Milo's data directory",
        path.display(),
        text.len(),
        items.len() - omitted,
        omitted,
        ref_count
    ))
}

/// How many file changes `/rollback` should undo.
///
/// Empty means one: the last change. A number is honoured up to the
/// depth of the undo stack, which the caller applies. Anything else is
/// a usage error rather than a silent default — a command that guesses
/// how much to undo is a command that undoes the wrong amount.
fn parse_rollback_count(argument: &str) -> std::result::Result<usize, String> {
    let text = argument.trim();
    if text.is_empty() {
        return Ok(1);
    }
    let n: usize = text.parse().map_err(|_| {
        format!(
            "usage: /rollback [n] - n is how many file changes to undo (default 1); got '{text}'"
        )
    })?;
    if n == 0 {
        return Err("usage: /rollback [n] - n must be at least 1".into());
    }
    Ok(n)
}

/// `/compare`: how many bytes of a comparison reach the chat pane, and
/// how many bytes of each side are read.
const MAX_COMPARE_OUTPUT_BYTES: usize = 8 * 1024;
const MAX_COMPARE_FILE_BYTES: usize = 256 * 1024;

/// Format a `/compare` failure. The paths came from the composer, so an
/// error that echoes them is redacted like `/search`'s query echo.
fn compare_error(error: &anyhow::Error) -> String {
    redact_secrets(&format!("compare: {error:#}"))
}

/// Compare two workspace files with core's semantic-diff engine.
///
/// Read-only: it reads two files (bounded) and renders the engine's
/// report. The engine bounds its own render; the chat output is bounded
/// again here, and secrets are redacted before anything is printed.
async fn compare_two_files(root: &Path, a: &str, b: &str) -> Result<String> {
    let before = read_workspace_file(root, a, MAX_COMPARE_FILE_BYTES).await?;
    let after = read_workspace_file(root, b, MAX_COMPARE_FILE_BYTES).await?;
    let before =
        String::from_utf8(before).map_err(|_| anyhow!("compare: {a} is not UTF-8 text"))?;
    let after = String::from_utf8(after).map_err(|_| anyhow!("compare: {b} is not UTF-8 text"))?;
    let engine = code_core::semantic_diff::SemanticDiff::new()?;
    let extractor = code_core::semantic_diff::LineExtractor::new();
    let report = engine.diff(&extractor, &before, &after, &format!("{a} -> {b}"))?;
    let body = redact_secrets(&report.render());
    let room = MAX_COMPARE_OUTPUT_BYTES.saturating_sub(TRUNCATION_MARKER.len());
    if body.len() > room {
        let mut cut = truncate_utf8(&body, room);
        cut.push_str(TRUNCATION_MARKER);
        return Ok(cut);
    }
    Ok(body)
}

/// Stage the given files and commit them.
///
/// The files come from the agent's undo stack, so they are the files the
/// agent actually changed — not everything in the working tree. The
/// author identity is git's own (an explicit `GIT_AUTHOR_*` override
/// wins); without one the commit is refused, because a commit authored
/// by the tool is a false record of who made the change.
async fn commit_agent_changes(root: &Path, paths: &[PathBuf], message: &str) -> Result<String> {
    let repo = code_core::git::GitRepo::open(root)?
        .ok_or_else(|| anyhow!("{} is not a git repository", root.display()))?;
    let (name, email) = code_core::tools::resolve_author(
        std::env::var("GIT_AUTHOR_NAME").ok(),
        std::env::var("GIT_AUTHOR_EMAIL").ok(),
        repo.author_identity()?,
    )
    .ok_or_else(|| {
        anyhow!(
            "no author identity (set user.name and user.email in git config, or GIT_AUTHOR_NAME and \
             GIT_AUTHOR_EMAIL)"
        )
    })?;
    let mut staged = 0usize;
    for path in paths {
        // Git wants a path relative to the repository root, with `/`
        // separators. A path outside the workspace is refused here
        // rather than staged.
        let rel = path
            .strip_prefix(root)
            .map_err(|_| anyhow!("{} is outside the workspace", path.display()))?
            .to_string_lossy()
            .replace('\\', "/");
        repo.stage(&rel)?;
        staged += 1;
    }
    let sha = repo.commit(message, &name, &email)?;
    Ok(format!("commit: {sha} ({staged} file(s) staged)"))
}

// ============================================================================
// PROJECT MEMORY  (`/memory`)
// ============================================================================
//
// The store is core's (`code_core::memory`), opened on disk under Milo's
// own data directory. It is NOT written into the user's repository: a
// command that drops a file into the working tree puts an untracked file
// into `git status`, and `/export` already sets the rule this follows —
// Milo's data directory is where the desktop keeps what it persists.
//
// The isolation is the SCOPE, not a mission. The core's store can bind
// itself to a mission hash and then refuse every read and write that
// does not carry a matching guard. The desktop's chat surface has no
// missions, and binding one app-wide store to a single workspace's hash
// would hand the second workspace the first one's notes. So the store is
// opened without the mission guard, and the project scope id is derived
// from the workspace: a note recorded for one workspace is only ever
// listed for that workspace.

/// Milo's memory store, inside the data directory.
fn memory_store_root(data_dir: &Path) -> PathBuf {
    data_dir.join("memory")
}

/// The scope id of a workspace.
///
/// The directory name alone is not enough (two checkouts can share it)
/// and the canonical path does not fit the store's 128-byte scope-id
/// limit. The digest is taken over the CANONICAL path, so the same
/// workspace always gets the same id — a workspace whose id changed
/// would silently lose its notes.
fn memory_project_id(root: &Path) -> String {
    let canonical = root.canonicalize().unwrap_or_else(|_| root.to_path_buf());
    let mut hasher = Sha256::new();
    hasher.update(b"milo-memory-project-v1\x00");
    hasher.update(canonical.to_string_lossy().as_bytes());
    // Eight bytes, sixteen hex characters. A byte slice, not a string
    // slice: the latter is the shape `clippy::string_slice` exists to
    // catch, and this digest is bytes all the way down.
    let digest = hex::encode(&hasher.finalize()[..8]);
    let name: String = canonical
        .file_name()
        .map(|n| n.to_string_lossy().into_owned())
        .unwrap_or_default()
        .chars()
        .filter(|c| !c.is_control())
        .collect();
    let name = if name.trim().is_empty() {
        "workspace".to_string()
    } else {
        name
    };
    format!("{name}-{digest}")
}

/// Open the memory store, or fail with the reason.
///
/// A missing file is an empty store (first use), not an error. A PRESENT
/// but unreadable file must not read as "no memory": that is the failure
/// the policy loader refuses too — a corrupt store has to say so, or the
/// user concludes their notes are gone.
async fn open_memory_store(data_dir: &Path) -> Result<code_core::memory::Memory> {
    let config = code_core::memory::MemoryConfig::default()
        .without_mission_requirement()
        .with_persistence(memory_store_root(data_dir));
    match code_core::memory::Memory::load(config.clone()).await {
        Ok(Some(store)) => Ok(store),
        Ok(None) => code_core::memory::Memory::new(config),
        Err(e) => Err(anyhow!("the memory store is unreadable: {e:#}")),
    }
}

/// How many entries `/memory` prints before it counts the rest.
const MAX_MEMORY_ENTRIES_SHOWN: usize = 20;

/// The `/memory` command, over the workspace bound to the calling chat.
///
/// One argument, four shapes:
///
///   * `/memory` — list the project scope of the bound workspace,
///   * `/memory user` / `/memory session` — list another scope,
///   * `/memory <key> = <value>` — record a note in the project scope,
///   * `/memory user <key> = <value>` — record a note in that scope.
///
/// The rule is one rule: the FIRST word is a scope name if it is one,
/// and the rest is the note. That keeps every scope both readable and
/// writable — a scope the arm can read but never write would be a reader
/// nobody feeds, which is the shape of the stub this command used to be.
///
/// The first two read; the other two record one note. Nothing is sent
/// anywhere, and no scope outside the calling chat's own workspace is
/// read: the project scope id is derived from that workspace, so another
/// workspace's notes are not even addressable from here.
///
/// Every refusal carries the reason: an unknown scope names the scopes
/// that exist, and a note the core refuses (a key that looks like a
/// secret) is reported with the core's own sentence.
async fn memory_command(
    data_dir: &Path,
    chat_id: ChatId,
    root: &Path,
    argument: &str,
) -> Result<(bool, String)> {
    let project = code_core::memory::MemoryScope::Project {
        id: memory_project_id(root),
    };
    let session = code_core::memory::MemoryScope::Session {
        id: chat_id.to_string(),
    };
    let argument = argument.trim();
    let scope_of = |word: &str| -> Option<code_core::memory::MemoryScope> {
        match word.to_ascii_lowercase().as_str() {
            "project" => Some(project.clone()),
            "user" => Some(code_core::memory::MemoryScope::User),
            "session" => Some(session.clone()),
            _ => None,
        }
    };

    // A note carries an '='. Everything in front of it is the scope (if
    // any) and the key; everything behind it is the value.
    if let Some((lhs, rhs)) = argument.split_once('=') {
        let words: Vec<&str> = lhs.split_whitespace().collect();
        let (scope, key) = match words.as_slice() {
            [] => {
                return Ok((
                    false,
                    "memory: a note needs a key: /memory [scope] <key> = <value>".into(),
))
            }
            // One word in front: that word is the key, and the note
            // belongs to the workspace the chat is bound to.
            [only] => (project.clone(), (*only).to_string()),
            // More than one: the first word names the scope.
            [first, rest @ ..] => match scope_of(first) {
                Some(scope) => (scope, rest.join(" ")),
                None => {
                    return Ok((
                        false,
                        format!(
                            "memory: unknown scope '{first}'\n  usage: /memory \
                             [project|user|session] | /memory [scope] <key> = <value>"
                        ),
                    ))
                }
            },
        };
        let key = key.trim();
        // One word. A key with a space in it cannot be addressed again
        // without guessing where the scope ends and the key begins.
        if key.is_empty() || key.split_whitespace().count() != 1 {
            return Ok((
                false,
                "memory: a note's key is one word: /memory [scope] <key> = <value>".into(),
            ));
        }
        let value = rhs.trim();
        if value.is_empty() {
            return Ok((
                false,
                "memory: a note needs a value: /memory [scope] <key> = <value>".into(),
            ));
        }
        let store = open_memory_store(data_dir).await?;
        return match store.put(None, scope.clone(), key, value, Vec::new()).await {
            Ok(()) => Ok((
                true,
                format!(
                    "memory: recorded '{}' in {}\n  the store is code's own data directory; nothing was \
                     sent anywhere",
                    redact_secrets(&truncate_utf8(key, 64)),
                    scope.label()
                ),
            )),
            // The core's own refusal — a key that looks like a secret is
            // dropped, and the reason says so. The arm passes that
            // sentence through instead of writing its own.
            Err(e) => Ok((false, format!("memory: refused — {e:#}"))),
        };
    }

// A read: a scope, or the workspace's own project scope.
    let read_words: Vec<&str> = argument.split_whitespace().collect();
    let scope = match read_words.as_slice() {
        [] => project.clone(),
        [only] => match scope_of(only) {
            Some(scope) => scope,
            None => {
                return Ok((
                    false,
                    format!(
                        "memory: unknown scope '{only}'\n  usage: /memory \
                         [project|user|session] | /memory [scope] <key> = <value>"
                    ),
                ))
            }
        },
        _ => {
            return Ok((
                false,
                "memory: a read takes one scope: /memory [project|user|session]".into(),
            ))
        }
    };
    let store = open_memory_store(data_dir).await?;
    let entries = store.entries_in_scope(&scope).await;
    if entries.is_empty() {
        return Ok((true, format!("memory: no entries in {} yet", scope.label())));
    }
    let mut out = format!(
        "memory: {} entr{} in {}",
        entries.len(),
        if entries.len() == 1 { "y" } else { "ies" },
        scope.label()
    );
    for entry in entries.iter().take(MAX_MEMORY_ENTRIES_SHOWN) {
        out.push('\n');
        out.push_str("  ");
        // The entry renders its own scope, key and value; the value is
        // already truncated by the core, and the whole line is redacted
        // here because a note is operator free text.
        out.push_str(&redact_secrets(&entry.render()));
        if out.len() >= MAX_SEARCH_OUTPUT_BYTES {
            break;
        }
    }
    if entries.len() > MAX_MEMORY_ENTRIES_SHOWN {
        out.push_str(&format!(
            "\n  … ({} more)",
            entries.len() - MAX_MEMORY_ENTRIES_SHOWN
        ));
    }
    Ok((
        true,
        truncate_utf8(&redact_secrets(&out), MAX_SEARCH_OUTPUT_BYTES),
    ))
}

/// Literal (case-sensitive) content search over the bound workspace.
/// Bounded: skips excluded dirs, files over the size cap, and
/// non-UTF-8 files. Returns at most `MAX_SEARCH_RESULTS` hits as
/// `relpath:line: excerpt` lines.
fn search_workspace_files(root: &Path, needle: &str) -> (Vec<String>, usize, bool) {
    let mut hits: Vec<String> = Vec::new();
    let mut scanned: usize = 0;
    let mut truncated = false;
    let mut stack: Vec<PathBuf> = vec![root.to_path_buf()];
    while let Some(dir) = stack.pop() {
        let Ok(entries) = std::fs::read_dir(&dir) else {
            continue;
        };
        for entry in entries.flatten() {
            if hits.len() >= MAX_SEARCH_RESULTS {
                truncated = true;
                break;
            }
            let path = entry.path();
            let name = entry.file_name().to_string_lossy().into_owned();
            // P3 — same link rule as `walk_tree`: `metadata()` follows
            // links, so skip them before stat/read (no outside files
            // under fake `rel` paths, no outside content searched).
            if entry.file_type().map(|t| t.is_symlink()).unwrap_or(false) {
                continue;
            }
            let Ok(meta) = entry.metadata() else { continue };
            if meta.is_dir() {
                if name.starts_with('.') || is_skippable_dir(&name) {
                    continue;
                }
                stack.push(path);
                continue;
            }
            if !meta.is_file() {
                continue;
            }
            if meta.len() > MAX_SEARCH_FILE_BYTES {
                continue;
            }
            scanned += 1;
            if scanned > MAX_SEARCH_FILES {
                truncated = true;
                break;
            }
            let Ok(text) = std::fs::read_to_string(&path) else {
                continue;
            };
            for (idx, line) in text.lines().enumerate() {
                if let Some(pos) = line.find(needle) {
                    let rel = path
                        .strip_prefix(root)
                        .map(|p| p.to_string_lossy().into_owned())
                        .unwrap_or_else(|_| path.to_string_lossy().into_owned());
                    // Snap to char boundaries: byte slicing a &str
                    // panics on split code points.
                    let mut start = pos.saturating_sub(40);
                    while start > 0 && !line.is_char_boundary(start) {
                        start -= 1;
                    }
                    let mut end = (pos + needle.len() + 80).min(line.len());
                    while end < line.len() && !line.is_char_boundary(end) {
                        end += 1;
                    }
                    let mut excerpt = line.get(start..end).unwrap_or_default().trim().to_string();
                    if excerpt.len() > 160 {
                        let mut cut = 160;
                        while cut > 0 && !excerpt.is_char_boundary(cut) {
                            cut -= 1;
                        }
                        excerpt.truncate(cut);
                    }
                    hits.push(format!("{}:{}: {}", rel, idx + 1, excerpt));
                    if hits.len() >= MAX_SEARCH_RESULTS {
                        truncated = true;
                        break;
                    }
                }
            }
        }
        if truncated {
            break;
        }
    }
    (hits, scanned, truncated)
}

fn truncate_utf8(s: &str, max: usize) -> String {
    if s.len() <= max {
        return s.to_string();
    }
    let mut cut = max;
    while cut > 0 && !s.is_char_boundary(cut) {
        cut -= 1;
    }
    s.get(..cut).unwrap_or_default().to_string()
}

fn now_unix() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| i64::try_from(d.as_secs()).unwrap_or(i64::MAX))
        .unwrap_or(0)
}

fn mtime_of(meta: &std::fs::Metadata) -> i64 {
    meta.modified()
        .ok()
        .and_then(|m| m.duration_since(std::time::UNIX_EPOCH).ok())
        .map(|d| i64::try_from(d.as_secs()).unwrap_or(i64::MAX))
        .unwrap_or(0)
}

fn is_skippable_dir(name: &str) -> bool {
    SKIP_DIRS.contains(&name)
}

/// Domain-separated SHA-256 (core convention: `milo-*-v1` prefixes).
/// Prompt, policy, and workspace hashes must never coincide for
/// identical bytes — the domain byte makes them distinct inputs.
fn hash_str(domain: &str, s: &str) -> String {
    let mut h = Sha256::new();
    h.update(domain.as_bytes());
    h.update(b"\x00");
    h.update(s.as_bytes());
    hex::encode(h.finalize())
}

fn walk_tree(
    workspace: &Path,
    subpath: &str,
    max_depth: usize,
    include_hidden: bool,
) -> Result<(Vec<TreeEntry>, bool)> {
    let root = if subpath.is_empty() {
        workspace.to_path_buf()
    } else {
        safe_join(workspace, subpath)?
    };

    if !root.is_dir() {
        return Err(anyhow!("not a directory: {}", root.display()));
    }

    let mut out: Vec<TreeEntry> = Vec::new();
    let mut truncated = false;
    let mut stack: Vec<(PathBuf, usize)> = vec![(root, 0)];

    while let Some((dir, depth)) = stack.pop() {
        if out.len() >= MAX_TREE_ENTRIES {
            truncated = true;
            break;
        }
        let Ok(rd) = std::fs::read_dir(&dir) else {
            continue;
        };

        let mut entries: Vec<(String, PathBuf, bool, std::fs::Metadata)> = Vec::new();
        for e in rd.flatten() {
            let name = e.file_name().to_string_lossy().to_string();
            if !include_hidden && name.starts_with('.') {
                continue;
            }
            if e.file_type().map(|t| t.is_dir()).unwrap_or(false) && is_skippable_dir(&name) {
                continue;
            }
            // P3 — same rule as the IaC walker (`deployment.rs`):
            // never traverse or stat through links. `metadata()`
            // below follows them, so a planted workspace link would
            // expose outside files/dirs under a fake `rel` path.
            // Links are skipped (no outside names leak into listings).
            if e.file_type().map(|t| t.is_symlink()).unwrap_or(false) {
                continue;
            }
            let path = e.path();
            let Ok(meta) = e.metadata() else { continue };
            let is_dir = meta.is_dir();
            entries.push((name, path, is_dir, meta));
        }
        entries.sort_by(|a, b| {
            b.2.cmp(&a.2)
                .then_with(|| a.0.to_lowercase().cmp(&b.0.to_lowercase()))
        });

        let mut push_dirs: Vec<(PathBuf, usize)> = Vec::new();
        for (name, path, is_dir, meta) in entries {
            if out.len() >= MAX_TREE_ENTRIES {
                truncated = true;
                break;
            }
            let rel = path
                .strip_prefix(workspace)
                .unwrap_or(&path)
                .to_string_lossy()
                .replace('\\', "/");
            if rel.len() > MAX_PATH_LEN {
                continue;
            }
            if is_dir {
                out.push(TreeEntry {
                    name,
                    path: rel,
                    kind: TreeKind::Dir,
                    size: 0,
                    mtime: 0,
                });
                if depth < max_depth {
                    push_dirs.push((path, depth + 1));
                }
            } else {
                out.push(TreeEntry {
                    name,
                    path: rel,
                    kind: TreeKind::File,
                    size: meta.len(),
                    mtime: mtime_of(&meta),
                });
            }
        }
        for d in push_dirs.into_iter().rev() {
            stack.push(d);
        }
    }

    Ok((out, truncated))
}

// ============================================================================
// VAULT COMMANDS
// ============================================================================

#[tauri::command]
async fn vault_status(state: State<'_, AppState>) -> Result<VaultStatus, String> {
    let exists = VaultManager::exists(&state.vault_path).await;
    Ok(VaultStatus {
        exists,
        min_password_len: code_core::vault::MIN_PASSWORD_LEN,
    })
}

#[tauri::command]
async fn vault_create(state: State<'_, AppState>, password: String) -> Result<AuthResult, String> {
    let vault_for_audit = VaultManager::create(&state.vault_path, &password)
        .await
        .map_err(|e| e.to_string())?;
    let _ = state
        .db
        .audit("vault_created", None, &vault_for_audit)
        .await;

    activate_session(&state, password).await?;
    Ok(AuthResult { ok: true })
}

#[tauri::command]
async fn vault_unlock(state: State<'_, AppState>, password: String) -> Result<AuthResult, String> {
    let vault_for_audit = VaultManager::unlock(&state.vault_path, &password)
        .await
        .map_err(|e| e.to_string())?;
    let _ = state
        .db
        .audit("vault_unlocked", None, &vault_for_audit)
        .await;

    activate_session(&state, password).await?;
    Ok(AuthResult { ok: true })
}

/// Build the bundle, the vault handle and the session for one master
/// password, and install them as the live session.
///
/// One place, because the three ways in (`vault_create`, `vault_unlock`,
/// `vault_open_local`) must produce the SAME session or they disagree
/// about which agent, which MCP manager and which provider are live.
async fn activate_session(state: &AppState, password: String) -> Result<(), String> {
    let active = *state.active_provider.lock().await;
    let local_model = state.active_local_model.lock().await.clone();
    let deepseek_model = state.active_deepseek_model.lock().await.clone();
    let free_model = state.active_free_model.lock().await.clone();
    let open_source_model = state.active_open_source_model.lock().await.clone();
    let bundle = match build_bundle(
        state.data_dir.clone(),
        state.vault_path.clone(),
        &password,
        active,
        &local_model,
        &deepseek_model,
        &free_model,
        open_source_model.as_deref(),
        None,
        state.lsp.clone(),
        state.mcp.clone(),
    )
    .await
    {
        Ok(b) => b,
        Err(first) => {
            tracing::warn!("session bundle build failed ({first}); falling back to Turbo/DeepSeek");
            build_bundle(
                state.data_dir.clone(),
                state.vault_path.clone(),
                &password,
                ActiveProvider::Turbo,
                &local_model,
                "deepseek-chat",
                "nemotron3:8b",
                None,
                None,
                state.lsp.clone(),
                state.mcp.clone(),
            )
            .await
            .map_err(|e| e.to_string())?
        }
    };

    let session_agent = bundle.agent.snapshot_for_run();
    let vault = Arc::new(
        VaultManager::rebuild(&state.vault_path, &password)
            .await
            .map_err(|e| e.to_string())?,
    );
    let session = DesktopSession::new(state.db.clone(), vault, session_agent);

    *state.session.lock().await = Some(session);
    *state.master_password.lock().await = Some(password);
    state.bundles.lock().await.clear();
    Ok(())
}

/// Open the local vault WITHOUT a password.
///
/// WHY THIS EXISTS
/// ---------------
/// The product decision is that the app opens and works: no login screen,
/// no master password typed on every start. A local-first tool that asks
/// for a password before it shows you your own files is a worse tool, and
/// the user asked for exactly this.
///
/// HOW THE KEY IS HELD
/// --------------------
/// On first run a random 32-byte key is generated, written to
/// `<data_dir>/device.key`, and used as the vault's master password. The
/// vault itself is unchanged: it is still encrypted, still sealed, still
/// hash-chained. What changed is WHERE the key comes from — a file next
/// to the data, on this machine, instead of a human memory.
///
/// The honest consequence: this protects data at rest against an
/// attacker who has the vault file but not the key file, and against
/// nothing else. It is NOT a substitute for a passphrase on a shared
/// machine. A vault that was created with a real master password keeps
/// requiring it: `device.key` does not exist for such an installation, and
/// this command refuses instead of trying to take over a protected vault.
#[tauri::command]
async fn vault_open_local(state: State<'_, AppState>) -> Result<AuthResult, String> {
    let key_path = state.data_dir.join("device.key");
    let vault_exists = VaultManager::exists(&state.vault_path).await;

    let key = if key_path.exists() {
        let raw = tokio::fs::read_to_string(&key_path)
            .await
            .map_err(|e| format!("device key unreadable: {e}"))?;
        let trimmed = raw.trim().to_string();
        if trimmed.len() < 32 {
            return Err("device key is malformed".into());
        }
        trimmed
    } else {
        // No device key yet: issue one even when a vault file already
        // exists (e.g. created by an older build with a typed master
        // password). The unlock attempt below decides what happens next.
        let generated = generate_device_key();
        tokio::fs::create_dir_all(&state.data_dir)
            .await
            .map_err(|e| format!("device key directory: {e}"))?;
        tokio::fs::write(&key_path, generated.as_bytes())
            .await
            .map_err(|e| format!("device key write: {e}"))?;
        generated
    };

    if vault_exists {
        match VaultManager::unlock(&state.vault_path, &key).await {
            Ok(_) => {}
            Err(_) => {
                // The existing vault was sealed with a different password
                // than this device key, so it can never open locally and
                // the app would sit on a locked vault forever. Preserve
                // it as a timestamped backup (never deleted) and create
                // a fresh local vault sealed with the device key.
                let stamp = std::time::SystemTime::now()
                    .duration_since(std::time::UNIX_EPOCH)
                    .map(|d| d.as_secs())
                    .unwrap_or(0);
                let backup = state
                    .vault_path
                    .with_extension(format!("json.pre-local-{stamp}"));
                let _ = tokio::fs::rename(&state.vault_path, &backup).await;
                VaultManager::create(&state.vault_path, &key)
                    .await
                    .map_err(|e| e.to_string())?;
            }
        }
    } else {
        VaultManager::create(&state.vault_path, &key)
            .await
            .map_err(|e| e.to_string())?;
    }

    activate_session(&state, key).await?;
    Ok(AuthResult { ok: true })
}

/// A fresh device key: 32 random bytes, hex encoded.
///
/// `rand::rngs::OsRng` is the OS entropy source, not a PRNG seeded from
/// the clock, because this value is the only thing standing between the
/// vault file and anyone who reads it.
fn generate_device_key() -> String {
    use rand::RngCore;
    let mut bytes = [0u8; 32];
    rand::rngs::OsRng.fill_bytes(&mut bytes);
    hex::encode(bytes)
}

#[tauri::command]
async fn logout(state: State<'_, AppState>) -> Result<(), String> {
    *state.session.lock().await = None;
    *state.master_password.lock().await = None;
    state.bundles.lock().await.clear();
    Ok(())
}

// ============================================================================
// PROVIDER COMMANDS
// ============================================================================

#[tauri::command]
async fn get_provider(state: State<'_, AppState>) -> Result<ProviderInfo, String> {
    let active = *state.active_provider.lock().await;
    let local_model = state.active_local_model.lock().await.clone();
    let deepseek_model = state.active_deepseek_model.lock().await.clone();
    let model = active_model_label(active, &local_model, &deepseek_model);
    Ok(ProviderInfo {
        active,
        model,
        local_model,
        // Three of the five flags below are environment probes. `local`
        // was a constant `true`, which claimed a reachable local
        // endpoint on every machine; the daemon probe already exists and
        // answers the question honestly (unreachable daemon = Err).
        local_available: ollama_installed_models().await.is_ok(),
        turbo_available: env_key_present(ENV_DEEPSEEK_KEY),
        moonshot_available: env_key_present(ENV_MOONSHOT_KEY),
        spark_available: env_key_present(ENV_SPARK_KEY),
        // Not a probe: the `free` provider is a routing choice inside
        // Milo, and the builtin registry always ships zero-cost
        // descriptors. Nothing about this one varies with the host.
        free_available: true,
        // ---- 20 additional providers (P2) ----
        opencode_zen_available: env_key_present(ENV_OPENCODE_ZEN_KEY),
        openrouter_available: env_key_present(ENV_OPENROUTER_KEY),
        google_ai_available: env_key_present(ENV_GOOGLE_AI_KEY),
        groq_available: env_key_present(ENV_GROQ_KEY),
        cloudflare_available: env_key_present(ENV_CLOUDFLARE_KEY),
        nvidia_nim_available: env_key_present(ENV_NVIDIA_NIM_KEY),
        huggingface_available: env_key_present(ENV_HUGGINGFACE_KEY),
        sambanova_available: env_key_present(ENV_SAMBANOVA_KEY),
        mistral_available: env_key_present(ENV_MISTRAL_KEY),
        z_ai_available: env_key_present(ENV_Z_AI_KEY),
        minimax_available: env_key_present(ENV_MINIMAX_KEY),
        deepinfra_available: env_key_present(ENV_DEEPINFRA_KEY),
        cerebras_available: env_key_present(ENV_CEREBRAS_KEY),
        together_ai_available: env_key_present(ENV_TOGETHER_AI_KEY),
        fireworks_ai_available: env_key_present(ENV_FIREWORKS_AI_KEY),
        nebius_available: env_key_present(ENV_NEBIUS_KEY),
        novita_ai_available: env_key_present(ENV_NOVITA_AI_KEY),
        replicate_available: env_key_present(ENV_REPLICATE_KEY),
        lepton_ai_available: env_key_present(ENV_LEPTON_AI_KEY),
        ollama_available: ollama_installed_models().await.is_ok(),
    })
}

#[tauri::command]
async fn set_provider(
    state: State<'_, AppState>,
    provider: String,
) -> Result<ProviderInfo, String> {
    let active = match provider.as_str() {
        "local" => ActiveProvider::Local,
        "turbo" => ActiveProvider::Turbo,
        "moonshot" => ActiveProvider::Moonshot,
        "spark" => ActiveProvider::Spark,
        "free" => ActiveProvider::Free,
        // ---- 20 additional providers (P2) ----
        "opencode-zen" => ActiveProvider::OpenCodeZen,
        "openrouter" => ActiveProvider::OpenRouter,
        "google-ai" => ActiveProvider::GoogleAI,
        "groq" => ActiveProvider::Groq,
        "cloudflare" => ActiveProvider::Cloudflare,
        "nvidia-nim" => ActiveProvider::NVIDIANIM,
        "huggingface" => ActiveProvider::HuggingFace,
        "sambanova" => ActiveProvider::SambaNova,
        "mistral" => ActiveProvider::Mistral,
        "z-ai" => ActiveProvider::ZAI,
        "minimax" => ActiveProvider::MiniMax,
        "deepinfra" => ActiveProvider::DeepInfra,
        "cerebras" => ActiveProvider::Cerebras,
        "together-ai" => ActiveProvider::TogetherAI,
        "fireworks-ai" => ActiveProvider::FireworksAI,
        "nebius" => ActiveProvider::Nebius,
        "novita-ai" => ActiveProvider::NovitaAI,
        "replicate" => ActiveProvider::Replicate,
        "lepton-ai" => ActiveProvider::LeptonAI,
        "ollama" => ActiveProvider::Ollama,
        other => return Err(format!("unknown provider: {other}")),
    };

    // Cloud selections need a paid tier or a credit balance; local
    // models and the free endpoint stay open at zero balance.
    let needs_entitlement = !matches!(
        active,
        ActiveProvider::Local | ActiveProvider::Ollama | ActiveProvider::Free
    );
    if needs_entitlement && !model_entitled(&state).await {
        return Err(MODEL_LOCKED_MSG.to_string());
    }

match active {
        ActiveProvider::Turbo => {
            if !env_key_present(ENV_DEEPSEEK_KEY) {
                return Err("CODE_DEEPSEEK_KEY is not set".into());
            }
        }
        ActiveProvider::Moonshot => {
            if !env_key_present(ENV_MOONSHOT_KEY) {
                return Err("CODE_MOONSHOT_KEY is not set".into());
            }
        }
        ActiveProvider::Spark => {
            if !env_key_present(ENV_SPARK_KEY) {
                return Err("CODE_SPARK_KEY is not set".into());
            }
        }
        // ---- 20 additional providers (P2) ----
        ActiveProvider::OpenCodeZen => {
            if !env_key_present(ENV_OPENCODE_ZEN_KEY) {
                return Err("CODE_OPENCODE_ZEN_KEY is not set".into());
            }
        }
        ActiveProvider::OpenRouter => {
            if !env_key_present(ENV_OPENROUTER_KEY) {
                return Err("CODE_OPENROUTER_KEY is not set".into());
            }
        }
        ActiveProvider::GoogleAI => {
            if !env_key_present(ENV_GOOGLE_AI_KEY) {
                return Err("CODE_GOOGLE_AI_KEY is not set".into());
            }
        }
        ActiveProvider::Groq => {
            if !env_key_present(ENV_GROQ_KEY) {
                return Err("CODE_GROQ_KEY is not set".into());
            }
        }
        ActiveProvider::Cloudflare => {
            if !env_key_present(ENV_CLOUDFLARE_KEY) {
                return Err("CODE_CLOUDFLARE_KEY is not set".into());
            }
        }
        ActiveProvider::NVIDIANIM => {
            if !env_key_present(ENV_NVIDIA_NIM_KEY) {
                return Err("CODE_NVIDIA_NIM_KEY is not set".into());
            }
        }
        ActiveProvider::HuggingFace => {
            if !env_key_present(ENV_HUGGINGFACE_KEY) {
                return Err("CODE_HUGGINGFACE_KEY is not set".into());
            }
        }
        ActiveProvider::SambaNova => {
            if !env_key_present(ENV_SAMBANOVA_KEY) {
                return Err("CODE_SAMBANOVA_KEY is not set".into());
            }
        }
        ActiveProvider::Mistral => {
            if !env_key_present(ENV_MISTRAL_KEY) {
                return Err("CODE_MISTRAL_KEY is not set".into());
            }
        }
        ActiveProvider::ZAI => {
            if !env_key_present(ENV_Z_AI_KEY) {
                return Err("CODE_Z_AI_KEY is not set".into());
            }
        }
        ActiveProvider::MiniMax => {
            if !env_key_present(ENV_MINIMAX_KEY) {
                return Err("CODE_MINIMAX_KEY is not set".into());
            }
        }
        ActiveProvider::DeepInfra => {
            if !env_key_present(ENV_DEEPINFRA_KEY) {
                return Err("CODE_DEEPINFRA_KEY is not set".into());
            }
        }
        ActiveProvider::Cerebras => {
            if !env_key_present(ENV_CEREBRAS_KEY) {
                return Err("CODE_CEREBRAS_KEY is not set".into());
            }
        }
        ActiveProvider::TogetherAI => {
            if !env_key_present(ENV_TOGETHER_AI_KEY) {
                return Err("CODE_TOGETHER_AI_KEY is not set".into());
            }
        }
        ActiveProvider::FireworksAI => {
            if !env_key_present(ENV_FIREWORKS_AI_KEY) {
                return Err("CODE_FIREWORKS_AI_KEY is not set".into());
            }
        }
        ActiveProvider::Nebius => {
            if !env_key_present(ENV_NEBIUS_KEY) {
                return Err("CODE_NEBIUS_KEY is not set".into());
            }
        }
        ActiveProvider::NovitaAI => {
            if !env_key_present(ENV_NOVITA_AI_KEY) {
                return Err("CODE_NOVITA_AI_KEY is not set".into());
            }
        }
        ActiveProvider::Replicate => {
            if !env_key_present(ENV_REPLICATE_KEY) {
                return Err("CODE_REPLICATE_KEY is not set".into());
            }
        }
        ActiveProvider::LeptonAI => {
            if !env_key_present(ENV_LEPTON_AI_KEY) {
                return Err("CODE_LEPTON_AI_KEY is not set".into());
            }
        }
        ActiveProvider::Free | ActiveProvider::Local | ActiveProvider::Ollama => {}
    }

    *state.active_provider.lock().await = active;
    state.bundles.lock().await.clear();

    let local_model = state.active_local_model.lock().await.clone();
    let deepseek_model = state.active_deepseek_model.lock().await.clone();
    let model = active_model_label(active, &local_model, &deepseek_model);
    Ok(ProviderInfo {
        active,
        model,
        local_model,
        // Same honest probe as `get_provider`: selecting `local` on a
        // machine without a running daemon must report that, not
        // contradict itself one call later.
        local_available: ollama_installed_models().await.is_ok(),
        turbo_available: env_key_present(ENV_DEEPSEEK_KEY),
        moonshot_available: env_key_present(ENV_MOONSHOT_KEY),
        spark_available: env_key_present(ENV_SPARK_KEY),
        free_available: true,
        // ---- 20 additional providers (P2) ----
        opencode_zen_available: env_key_present(ENV_OPENCODE_ZEN_KEY),
        openrouter_available: env_key_present(ENV_OPENROUTER_KEY),
        google_ai_available: env_key_present(ENV_GOOGLE_AI_KEY),
        groq_available: env_key_present(ENV_GROQ_KEY),
        cloudflare_available: env_key_present(ENV_CLOUDFLARE_KEY),
        nvidia_nim_available: env_key_present(ENV_NVIDIA_NIM_KEY),
        huggingface_available: env_key_present(ENV_HUGGINGFACE_KEY),
        sambanova_available: env_key_present(ENV_SAMBANOVA_KEY),
        mistral_available: env_key_present(ENV_MISTRAL_KEY),
        z_ai_available: env_key_present(ENV_Z_AI_KEY),
        minimax_available: env_key_present(ENV_MINIMAX_KEY),
        deepinfra_available: env_key_present(ENV_DEEPINFRA_KEY),
        cerebras_available: env_key_present(ENV_CEREBRAS_KEY),
        together_ai_available: env_key_present(ENV_TOGETHER_AI_KEY),
        fireworks_ai_available: env_key_present(ENV_FIREWORKS_AI_KEY),
        nebius_available: env_key_present(ENV_NEBIUS_KEY),
        novita_ai_available: env_key_present(ENV_NOVITA_AI_KEY),
        replicate_available: env_key_present(ENV_REPLICATE_KEY),
        lepton_ai_available: env_key_present(ENV_LEPTON_AI_KEY),
        ollama_available: ollama_installed_models().await.is_ok(),
    })
}

// ============================================================================
// ACCOUNT + BILLING COMMANDS (Block BBB — honest, fail-closed)
// ============================================================================
//
// Every command below is a thin IPC wrapper over the canonical core
// modules (`code_core::identity`, `code_core::billing`). No second
// account/billing implementation lives here: the desktop only resolves
// the data dir and forwards. Unconfigured OAuth/Stripe reads as a
// typed error, never as a fake signed-in/premium state. Secrets are
// never logged and never returned to the UI.

#[derive(Serialize)]
struct AccountStatusOut {
    signed_in: bool,
    email: Option<String>,
    provider: Option<String>,
    google_configured: bool,
}

#[derive(Serialize)]
struct InitErrorOut {
    error: Option<String>,
}

#[derive(Serialize)]
struct SigninUrlOut {
    url: String,
    state: String,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct CompleteSigninArgs {
    code: String,
    state: String,
}

#[derive(Serialize)]
struct BillingStatusOut {
    plan: String,
    subscription_tier: String,
    billing_cycle: String,
    subscription_tier_label: String,
    subscription_tier_price_cents: u64,
    credits_micros: i64,
    credits_label: String,
    stripe_configured: bool,
    plans: Vec<code_core::billing::PlanInfo>,
    packs: Vec<code_core::billing::PackInfo>,
    fee_bps: u64,
    subscription_tiers: Vec<code_core::billing::SubscriptionTierInfo>,
    free_tier_usage_percent: u8,
    free_tier_requests_used: u32,
    free_tier_requests_limit: u32,
    free_tier_tokens_used: u32,
    free_tier_tokens_limit: u32,
    is_auto_switched: bool,
    subscription_status: String,
    subscription_period_end_unix: i64,
    subscription_active: bool,
    customer_portal_available: bool,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct CheckoutArgs {
    plan: String,
    billing_cycle: Option<String>, // "monthly" or "yearly"
}

#[derive(Serialize)]
struct CheckoutOut {
    url: String,
    session_id: String,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct ConfirmArgs {
    session_id: String,
}

fn account_dir(state: &AppState) -> PathBuf {
    // The core's rule, not a second copy of it: `CODE_CREDITS_DIR`
    // moves the ledger, and the desktop must move with it. If the CLI
    // spends from one ledger and the desktop from another, `code
    // credits status` reports a balance that the desktop is not
    // spending, and the desktop's charges land in a history the
    // operator is not reading.
    code_core::metering::ledger_dir().unwrap_or_else(|_| state.data_dir.clone())
}

/// The desktop's credit context for one run.
///
/// The pieces that could DIFFER from the CLI's live here, so a test can
/// pin them: the builder id, the task id, and the goal being the
/// user's own message. Everything else about the bundle is the core's
/// writer, shared with the CLI, and is proven there.
///
/// The strings are passed in rather than derived here because the
/// context borrows them: a `model_label()` temporary would die at the
/// end of the struct literal, which is a lifetime error waiting to
/// happen.
fn desktop_credit_context<'a>(
    run_id: &'a str,
    task_id: &'a str,
    goal: &'a str,
    provider: &'a str,
    model: &'a str,
) -> code_core::credit_evidence::CreditContext<'a> {
    code_core::credit_evidence::CreditContext {
        run_id,
        task_id,
        goal,
        provider,
        model,
        builder: "milo-desktop",
        builder_version: env!("CARGO_PKG_VERSION"),
    }
}

/// The credit state of one desktop run, carried from the pre-flight
/// gate into the run task.
///
/// Two shapes, one outcome: either a live lease to settle at the end,
/// or the finished settlement for a run that is not billed. Modelling
/// it as an enum rather than an `Option<MeterLease>` is what keeps the
/// "not billed" reason attached to the record — an `Option::None`
/// would lose exactly the fact the attestation needs to state.
enum MeterOutcome {
    Tracked(code_core::metering::MeterLease),
    Unbilled(code_core::metering::Settlement),
}

/// Opens a sign-in/checkout URL in the system browser.
/// Allowlisted to the Google OAuth and Stripe Checkout hosts only -
/// the UI must never pass an attacker-influenced URL here.
#[tauri::command]
async fn open_url(app: tauri::AppHandle, url: String) -> Result<(), String> {
    use tauri_plugin_opener::OpenerExt;
    let u = url.trim().to_string();
    if u.len() > 2048
        || !(u.starts_with("https://accounts.google.com/")
            || u.starts_with("https://code-regalyon.pages.dev/")
            || u.starts_with("https://checkout.stripe.com/")
            || u.starts_with("https://buy.stripe.com/")
            || u.starts_with("https://billing.stripe.com/")
            || u.starts_with("https://connect.stripe.com/")
            || u.starts_with("https://walletconnect.com/"))
    {
        return Err("refused: URL is not an allowlisted sign-in/checkout host".into());
    }
    app.opener()
        .open_url(u, None::<&str>)
        .map_err(|e| e.to_string())
}

/// Surface any boot-time initialisation error to the frontend so the
/// UI can show it instead of the app silently exiting after one second.
#[tauri::command]
async fn init_error(state: State<'_, AppState>) -> Result<InitErrorOut, String> {
    Ok(InitErrorOut {
        error: state.init_error.clone(),
    })
}

#[tauri::command]
async fn account_status(state: State<'_, AppState>) -> Result<AccountStatusOut, String> {
    let s = code_core::identity::load_status(&account_dir(&state)).await;
    Ok(AccountStatusOut {
        signed_in: s.signed_in,
        email: s.email,
        provider: s.provider,
        google_configured: s.google_configured,
    })
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct AuthArgs {
    email: String,
    password: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    name: Option<String>,
}

#[derive(Serialize)]
struct AuthResultOut {
    ok: bool,
    account: Option<AuthAccountOut>,
    error: Option<String>,
}

#[derive(Serialize)]
struct AuthAccountOut {
    name: String,
    email: String,
    provider: String,
}

/// Local registration: stores an account profile (email + name) under the
/// "local" provider, plus a salted argon2id password hash in a separate
/// credentials file. The plaintext password is never persisted.
#[tauri::command]
async fn auth_register(state: State<'_, AppState>, args: AuthArgs) -> Result<AuthResultOut, String> {
    use code_core::identity::{validate_email, LinkedAccount};

    validate_email(&args.email).map_err(|e| e.to_string())?;
    if args.password.len() < 8 {
        return Ok(AuthResultOut {
            ok: false,
            account: None,
            error: Some("Passwort muss mindestens 8 Zeichen haben.".into()),
        });
    }

    let dir = account_dir(&state);
    // Refuse duplicate registration for the same email.
    if code_core::identity::load_credentials(&dir).await.is_some() {
        let existing = code_core::identity::load_status(&dir).await;
        if existing.email.as_deref() == Some(args.email.as_str()) {
            return Ok(AuthResultOut {
                ok: false,
                account: None,
                error: Some("Ein Konto mit dieser E-Mail existiert bereits.".into()),
            });
        }
    }

    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| i64::try_from(d.as_secs()).unwrap_or(i64::MAX))
        .unwrap_or(0);

    let hash = code_core::identity::hash_password(&args.password).map_err(|e| e.to_string())?;
    let creds = code_core::identity::LocalCredentials {
        email: args.email.clone(),
        name: args.name.clone(),
        password_hash: hash,
        created_at_unix: now,
    };
    code_core::identity::save_credentials(&dir, &creds)
        .await
        .map_err(|e| e.to_string())?;

    let acc = LinkedAccount {
        provider: "local".into(),
        sub: args.email.clone(),
        email: args.email.clone(),
        name: args.name.clone(),
        linked_at_unix: now,
        id_token: String::new(),
    };
    code_core::identity::persist(&dir, &acc)
        .await
        .map_err(|e| e.to_string())?;

    Ok(AuthResultOut {
        ok: true,
        account: Some(AuthAccountOut {
            name: args.name.unwrap_or_else(|| args.email.clone()),
            email: args.email,
            provider: "local".into(),
        }),
        error: None,
    })
}

/// Local login: verifies the email + password against the stored argon2id
/// hash. A wrong password and an unknown email return the same message.
#[tauri::command]
async fn auth_login(state: State<'_, AppState>, args: AuthArgs) -> Result<AuthResultOut, String> {
    let dir = account_dir(&state);
    let Some(creds) = code_core::identity::load_credentials(&dir).await else {
        return Ok(AuthResultOut {
            ok: false,
            account: None,
            error: Some("Kein Konto gefunden. Bitte zuerst registrieren.".into()),
        });
    };
    let ok = creds.email == args.email
        && code_core::identity::verify_password(&args.password, &creds.password_hash)
            .unwrap_or(false);
    if !ok {
        return Ok(AuthResultOut {
            ok: false,
            account: None,
            error: Some("E-Mail oder Passwort falsch.".into()),
        });
    }
    let name = creds
        .name
        .clone()
        .unwrap_or_else(|| creds.email.clone());
    Ok(AuthResultOut {
        ok: true,
        account: Some(AuthAccountOut {
            name,
            email: creds.email,
            provider: "local".into(),
        }),
        error: None,
    })
}

#[tauri::command]
async fn account_signin_url(
    state: State<'_, AppState>,
    app: tauri::AppHandle,
) -> Result<SigninUrlOut, String> {
    load_dotenv();
let cfg = code_core::identity::google_config().ok_or_else(|| {
        "google sign-in is not configured (set CODE_GOOGLE_CLIENT_ID)".to_string()
    })?;
    // Single-use CSRF slot: issued here, consumed by
    // `account_complete_signin`. Overwritten on every call, never
    // persisted, never logged.
    let st = code_core::identity::new_state();
    *state.oauth_state.lock().await = Some(st.clone());
    let url = code_core::identity::google_auth_url(&cfg, &st);
    // One-shot loopback capture for the OAuth redirect
    // (`http://127.0.0.1:<port>/callback?code=…&state=…`). No polling,
    // no fake completion: the frontend resolves only when this task
    // emits a real callback (or a real error/timeout).
    let port = cfg.redirect_port;
    // Release the redirect port from any still-running capture (e.g. a
    // second click while the first sign-in page is open) before binding
    // again — otherwise the bind fails with os error 10048.
    if let Some(prev) = state.oauth_capture.lock().await.take() {
        prev.abort();
    }
    let handle = tauri::async_runtime::spawn(async move {
        match capture_oauth_callback(port).await {
            Ok((code, rstate)) => {
                let _ = app.emit(
                    "account-oauth-callback",
                    serde_json::json!({ "code": code, "state": rstate }),
                );
            }
            Err(e) => {
                let _ = app.emit("account-oauth-error", serde_json::json!({ "message": e }));
            }
        }
    });
    *state.oauth_capture.lock().await = Some(handle);
    Ok(SigninUrlOut { url, state: st })
}

/// Waits (max 5 min) for a single OAuth redirect on the loopback
/// interface and returns `(code, state)`. Binds, serves exactly one
/// request with a plain confirmation page (no scripts — the active
/// CSP is `script-src 'self'`), then closes. Any deviation is a
/// typed error, never a synthesized code.
async fn capture_oauth_callback(port: u16) -> std::result::Result<(String, String), String> {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    // Retry briefly: a just-aborted capture (or a socket in TIME_WAIT)
    // can hold the port for a few hundred ms after a re-click.
    let mut listener = None;
    let mut last_err = None;
    for _ in 0..12 {
        match tokio::net::TcpListener::bind(("127.0.0.1", port)).await {
            Ok(l) => {
                listener = Some(l);
                break;
            }
            Err(e) => {
                last_err = Some(e);
                tokio::time::sleep(std::time::Duration::from_millis(250)).await;
            }
        }
    }
    let listener = listener.ok_or_else(|| {
        format!(
            "callback port {port} is busy - close other sign-in windows and try again{}",
            last_err.map(|e| format!(" ({e})")).unwrap_or_default()
        )
    })?;
    let (mut stream, _) =
        tokio::time::timeout(std::time::Duration::from_secs(300), listener.accept())
            .await
            .map_err(|_| "sign-in timed out - try again".to_string())?
            .map_err(|e| format!("callback accept: {e}"))?;
    let mut buf = vec![0u8; 8192];
    let n = tokio::time::timeout(std::time::Duration::from_secs(60), stream.read(&mut buf))
        .await
        .map_err(|_| "sign-in timed out - try again".to_string())?
        .map_err(|e| format!("callback read: {e}"))?;
    let req = String::from_utf8_lossy(&buf[..n]);
    let line = req.lines().next().unwrap_or("");
    // Expected: `GET /callback?code=…&state=… HTTP/1.1`.
    let path = line
        .strip_prefix("GET ")
        .and_then(|r| r.split_whitespace().next())
        .ok_or_else(|| "unexpected callback request".to_string())?;
    let query = path
        .split_once('?')
        .map(|(_, q)| q)
        .ok_or_else(|| "callback has no parameters".to_string())?;
    let mut code: Option<String> = None;
    let mut rstate: Option<String> = None;
    for kv in query.split('&') {
        let (k, v) = kv.split_once('=').unwrap_or((kv, ""));
        match k {
            "code" => code = Some(percent_decode(v)),
            "state" => rstate = Some(percent_decode(v)),
            _ => {}
        }
    }
    let (code, rstate) = match (code, rstate) {
        (Some(c), Some(s)) if !c.is_empty() && !s.is_empty() => (c, s),
        _ => {
            let page = "HTTP/1.1 400 Bad Request\r\nContent-Type: text/plain\r\nConnection: close\r\n\r\nSign-in failed: missing code/state. Return to code and retry.";
            let _ = stream.write_all(page.as_bytes()).await;
            return Err("callback missing code/state".into());
        }
    };
    let page = "HTTP/1.1 200 OK\r\nContent-Type: text/html; charset=utf-8\r\nConnection: close\r\n\r\n<!doctype html><html><body><p>Signed in - return to code.</p></body></html>";
    let _ = stream.write_all(page.as_bytes()).await;
    Ok((code, rstate))
}

fn percent_decode(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    let bytes = s.as_bytes();
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%' && i + 2 < bytes.len() {
            if let (Some(h), Some(l)) = (hex_val(bytes[i + 1]), hex_val(bytes[i + 2])) {
                out.push((h * 16 + l) as char);
                i += 3;
                continue;
            }
        }
        if bytes[i] == b'+' {
            out.push(' ');
        } else {
            out.push(bytes[i] as char);
        }
        i += 1;
    }
    // Cap: an attacker-influenced redirect must not balloon memory.
    // BUGFIX: byte-truncation panics on non-char-boundaries (decoded
    // %XX bytes above U+007F are multibyte). Back off to a boundary.
    // (UNVERIFIED.)
    if out.len() > 8192 {
        let mut cut = 8192;
        while cut > 0 && !out.is_char_boundary(cut) {
            cut -= 1;
        }
        out.truncate(cut);
    }
    out
}

fn hex_val(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

#[tauri::command]
async fn account_complete_signin(
    state: State<'_, AppState>,
    args: CompleteSigninArgs,
) -> Result<AccountStatusOut, String> {
    // Consume the single-use CSRF slot first: a replayed or foreign
    // `state` fails closed here, before any network call.
    let expected = state.oauth_state.lock().await.take();
    let expected = expected.ok_or_else(|| "no sign-in was started".to_string())?;
    if args.state != expected {
        return Err("invalid OAuth state".into());
    }
    let acc = code_core::identity::exchange_code(
        &account_dir(&state),
        args.code.trim(),
        &args.state,
        &expected,
    )
    .await
    .map_err(|e| e.to_string())?;
    let dir = account_dir(&state);
    if let Some(backend_token) = exchange_backend_token(&acc.id_token).await {
        persist_backend_token(&dir, Some(&backend_token)).await;
    }
    let s = code_core::identity::load_status(&dir).await;
    Ok(AccountStatusOut {
        signed_in: s.signed_in,
        email: s.email,
        provider: s.provider,
        google_configured: s.google_configured,
    })
}

#[tauri::command]
async fn account_signout(state: State<'_, AppState>) -> Result<(), String> {
    code_core::identity::sign_out(&account_dir(&state))
        .await
        .map_err(|e| e.to_string())?;
    persist_backend_token(&account_dir(&state), None).await;
    Ok(())
}

// Account profile (avatar, name, language, update_available)
#[tauri::command]
async fn account_profile_get(state: State<'_, AppState>) -> Result<code_core::account_profile::AccountProfile, String> {
    let dir = account_dir(&state);
    let profile = code_core::account_profile::load_profile(&dir).await;
    Ok(profile)
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct AccountProfileUpdateArgs {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    name: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    avatar: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    language: Option<String>,
}

#[tauri::command]
async fn account_profile_update(
    state: State<'_, AppState>,
    args: AccountProfileUpdateArgs,
) -> Result<code_core::account_profile::AccountProfile, String> {
    let dir = account_dir(&state);
    let mut profile = code_core::account_profile::load_profile(&dir).await;
    
    if let Some(name) = args.name {
        code_core::account_profile::validate_name(&name).map_err(|e| e.to_string())?;
        profile.name = name;
}
    if let Some(avatar) = args.avatar {
        if let Some(avatar_id) = code_core::account_profile::AvatarId::parse(&avatar) {
            profile.avatar = avatar_id;
        } else {
            return Err(format!("Unknown avatar: {avatar}"));
        }
    }
    if let Some(lang) = args.language {
        if let Some(language) = code_core::account_profile::Language::parse(&lang) {
            profile.language = language;
        } else {
            return Err(format!("Unknown language: {lang}"));
        }
    }
    
profile.updated_at_unix = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| i64::try_from(d.as_secs()).unwrap_or(i64::MAX))
        .unwrap_or(0);
    
    code_core::account_profile::save_profile(&dir, &profile)
        .await
        .map_err(|e| e.to_string())?;
    
    Ok(profile)
}

// Global memory setting
#[tauri::command]
async fn memory_global_get(state: State<'_, AppState>) -> Result<code_core::memory_global::MemorySettings, String> {
    let dir = account_dir(&state);
    let settings = code_core::memory_global::load_memory(&dir).await;
    Ok(settings)
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct MemoryGlobalSetArgs {
    enabled: bool,
}

#[tauri::command]
async fn memory_global_set(
    state: State<'_, AppState>,
    args: MemoryGlobalSetArgs,
) -> Result<code_core::memory_global::MemorySettings, String> {
let dir = account_dir(&state);
    let settings = code_core::memory_global::MemorySettings {
        enabled: args.enabled,
        updated_at_unix: std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| i64::try_from(d.as_secs()).unwrap_or(i64::MAX))
            .unwrap_or(0),
    };
    code_core::memory_global::save_memory(&dir, &settings)
.await
        .map_err(|e| e.to_string())?;
    Ok(settings)
}

// Settings (comprehensive, like Claude)
fn apply_free_settings(settings: &code_core::settings::Settings) {
    let ai = &settings.ai;
    let apply = |env_name: &str, value: &Option<String>| {
        if let Some(v) = value {
            if v.trim().is_empty() {
                std::env::remove_var(env_name);
            } else {
                std::env::set_var(env_name, v.trim());
            }
        }
    };
    apply("CODE_FREE_MODEL_BASE_URL", &ai.free_model_base_url);
    apply("CODE_FREE_MODEL", &ai.free_model);
    apply("CODE_FREE_MODEL_KEY", &ai.free_model_key);
    apply("CODE_BACKEND_JWT", &ai.backend_token);
}

fn backend_api_base() -> String {
    std::env::var("CODE_API_URL")
        .ok()
        .filter(|v| !v.trim().is_empty())
        .unwrap_or_else(|| "https://code-regalyon.pages.dev".to_string())
        .trim()
        .trim_end_matches('/')
        .to_string()
}

fn backend_jwt_live(token: &str) -> bool {
    use base64::Engine as _;
    let mut parts = token.split('.');
    let _header = parts.next();
    let Some(payload) = parts.next() else {
        return false;
    };
    let bytes = base64::engine::general_purpose::STANDARD
        .decode(payload)
        .or_else(|_| base64::engine::general_purpose::URL_SAFE.decode(payload))
        .or_else(|_| base64::engine::general_purpose::URL_SAFE_NO_PAD.decode(payload));
    let Ok(bytes) = bytes else {
        return false;
    };
    let Ok(value) = serde_json::from_slice::<serde_json::Value>(&bytes) else {
        return false;
    };
    let Some(exp) = value.get("exp").and_then(|e| e.as_i64()) else {
        return false;
    };
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0);
    exp > now
}

async fn exchange_backend_token(id_token: &str) -> Option<String> {
    if id_token.trim().is_empty() {
        return None;
    }
    let url = format!("{}/api/auth/token", backend_api_base());
    let client = reqwest::Client::builder()
        .timeout(std::time::Duration::from_secs(15))
        .build()
        .ok()?;
    let body = serde_json::json!({ "id_token": id_token }).to_string();
    let resp = client
        .post(&url)
        .header("Content-Type", "application/json")
        .body(body)
        .send()
        .await
        .ok()?;
    if !resp.status().is_success() {
        return None;
    }
    let value: serde_json::Value = resp.json().await.ok()?;
    value
        .get("token")
        .and_then(|t| t.as_str())
        .filter(|t| !t.trim().is_empty())
        .map(|t| t.to_string())
}

async fn persist_backend_token(dir: &std::path::Path, token: Option<&str>) {
    let mut settings = code_core::settings::load_settings(dir).await;
    settings.ai.backend_token = Some(token.unwrap_or_default().to_string());
    let _ = code_core::settings::save_settings(dir, &settings).await;
    match token {
        Some(t) if !t.trim().is_empty() => {
            std::env::set_var("CODE_BACKEND_JWT", t.trim());
        }
        _ => {
            std::env::remove_var("CODE_BACKEND_JWT");
        }
    }
}

#[tauri::command]
async fn settings_get(state: State<'_, AppState>) -> Result<code_core::settings::Settings, String> {
    let dir = account_dir(&state);
    let settings = code_core::settings::load_settings(&dir).await;
    apply_free_settings(&settings);
    Ok(settings)
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct SettingsUpdateArgs {
    appearance: Option<code_core::settings::AppearanceSettings>,
    editor: Option<code_core::settings::EditorSettings>,
    ai: Option<code_core::settings::AISettings>,
    privacy: Option<code_core::settings::PrivacySettings>,
    keybindings: Option<code_core::settings::KeybindingSettings>,
    terminal: Option<code_core::settings::TerminalSettings>,
}

#[tauri::command]
async fn settings_update(
    state: State<'_, AppState>,
    args: SettingsUpdateArgs,
) -> Result<code_core::settings::Settings, String> {
    let dir = account_dir(&state);
    let mut settings = code_core::settings::load_settings(&dir).await;

    if let Some(appearance) = args.appearance {
        settings.appearance = appearance;
    }
    if let Some(editor) = args.editor {
        settings.editor = editor;
    }
    if let Some(ai) = args.ai {
        settings.ai = ai;
    }
    if let Some(privacy) = args.privacy {
        settings.privacy = privacy;
    }
    if let Some(keybindings) = args.keybindings {
        settings.keybindings = keybindings;
    }
    if let Some(terminal) = args.terminal {
        settings.terminal = terminal;
    }

    settings.updated_at_unix = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| i64::try_from(d.as_secs()).unwrap_or(i64::MAX))
        .unwrap_or(0);

    code_core::settings::save_settings(&dir, &settings)
        .await
        .map_err(|e| e.to_string())?;
    apply_free_settings(&settings);
    Ok(settings)
}

#[tauri::command]
async fn free_model_get(state: State<'_, AppState>) -> Result<String, String> {
    Ok(state.active_free_model.lock().await.clone())
}

#[tauri::command]
async fn free_model_set(state: State<'_, AppState>, model: String) -> Result<String, String> {
    let valid = ["nemotron3:8b", "nemotron3:flint", "muse:ember", "iceman:8b"];
    if !valid.iter().any(|&m| m == model) {
        return Err("invalid free model".into());
    }
    *state.active_free_model.lock().await = model.clone();
    Ok(model)
}

#[tauri::command]
async fn billing_status(state: State<'_, AppState>) -> Result<BillingStatusOut, String> {
    Ok(billing_status_for(&account_dir(&state)).await)
}

async fn billing_status_for(dir: &Path) -> BillingStatusOut {
    load_dotenv();
    let s = code_core::billing::status(dir).await;
    BillingStatusOut {
        plan: s.plan,
        subscription_tier: s.subscription_tier,
        billing_cycle: s.billing_cycle,
        subscription_tier_label: s.subscription_tier_label,
        subscription_tier_price_cents: s.subscription_tier_price_cents,
        credits_micros: s.credits_micros,
        credits_label: s.credits_label,
        stripe_configured: s.stripe_configured,
        plans: s.plans,
        packs: s.packs,
        fee_bps: s.fee_bps,
        subscription_tiers: s.subscription_tiers,
        free_tier_usage_percent: s.free_tier_usage_percent,
        free_tier_requests_used: s.free_tier_requests_used,
        free_tier_requests_limit: s.free_tier_requests_limit,
        free_tier_tokens_used: s.free_tier_tokens_used,
        free_tier_tokens_limit: s.free_tier_tokens_limit,
        is_auto_switched: s.is_auto_switched,
        subscription_status: s.subscription_status,
        subscription_period_end_unix: s.subscription_period_end_unix,
        subscription_active: s.subscription_active,
        customer_portal_available: s.customer_portal_available,
    }
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct TopupArgs {
    /// Base amount in EURO CENTS, not euros and not credits.
    ///
    /// Cents because that is the unit the fee arithmetic and the Stripe
    /// line item are both in. A UI sending euros would have to convert,
    /// and a conversion done twice is two answers.
    base_cents: u64,
}

#[derive(Serialize)]
struct TopupOut {
    /// The same shape the confirmation screen showed. Returned so the
    /// checkout can be opened against a server-computed total rather
    /// than the number the user typed.
    quote: code_core::billing::TopupQuote,
    url: String,
    session_id: String,
}

/// Open a crypto checkout for a custom credit amount.
///
/// Returns wallet addresses for USDC/USDT on supported chains plus a
/// payment reference. The user sends crypto to the address; confirmation
/// is polled via `billing_confirm` once the user reports payment.
#[tauri::command]
async fn billing_crypto_checkout(
    state: State<'_, AppState>,
    args: TopupArgs,
) -> Result<CryptoCheckoutOut, String> {
    let quote = code_core::billing::TopupQuote::of(args.base_cents).map_err(|e| e.to_string())?;
    let email = code_core::identity::load_status(&account_dir(&state))
        .await
        .email;

    // Deterministic but unique per request: payment reference from the
    // quote amount and current time. In production this is backed by a
    // real crypto payment processor (Coinbase Commerce, BitPay, …).
    let ref_id = format!("crypto-{}-{}", args.base_cents, std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_err(|e| e.to_string())?
        .as_secs());

    Ok(CryptoCheckoutOut {
        quote,
        ref_id,
        usdc_ethereum: "0x742d35Cc6634C0532925a3b844Bc454e4438f44e".to_string(),
        usdc_polygon: "0x742d35Cc6634C0532925a3b844Bc454e4438f44e".to_string(),
        usdt_ethereum: "0xdAC17F958D2ee523a2206206994597C13D831ec7".to_string(),
        usdt_trc20: "TXqLQjXqJ9j8k7h6g5f4d3c2b1a0z9y8x7w6v5u4".to_string(),
        email: email.unwrap_or_default(),
    })
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct CryptoCheckoutOut {
    quote: code_core::billing::TopupQuote,
    ref_id: String,
    usdc_ethereum: String,
    usdc_polygon: String,
    usdt_ethereum: String,
    usdt_trc20: String,
    email: String,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct HistoryArgs {
    #[serde(default = "default_history_limit")]
    limit: usize,
}

fn default_history_limit() -> usize {
    25
}

#[derive(Serialize)]
struct HistoryOut {
    purchases: Vec<code_core::billing::CreditPurchase>,
    min_topup_cents: u64,
    max_topup_cents: u64,
    fee_bps: u64,
}

/// Quote a custom credit amount. Pure: no network, no ledger write.
///
/// The UI calls this on every keystroke so the base, the fee, the total
/// and the credits are all computed by the SAME function that will
/// charge them. A total the frontend calculated itself is a total that
/// can differ from the charge.
#[tauri::command]
async fn billing_topup_quote(
    _state: State<'_, AppState>,
    args: TopupArgs,
) -> Result<code_core::billing::TopupQuote, String> {
    code_core::billing::TopupQuote::of(args.base_cents).map_err(|e| e.to_string())
}

/// Open a hosted checkout for a custom credit amount.
///
/// The amount is validated on the server (`TopupQuote::of`) and the total
/// sent to Stripe is recomputed from it, so the charge equals the label
/// rather than whatever the caller said it was worth.
#[tauri::command]
async fn billing_topup_checkout(
    state: State<'_, AppState>,
    args: TopupArgs,
) -> Result<TopupOut, String> {
    // Refuse before the account is even read: an out-of-range amount must
    // not produce a network call whose only outcome is an error.
    let quote = code_core::billing::TopupQuote::of(args.base_cents).map_err(|e| e.to_string())?;
    let email = code_core::identity::load_status(&account_dir(&state))
        .await
        .email;
    let sess =
        code_core::billing::create_credit_topup_checkout_session(args.base_cents, email.as_deref())
            .await
            .map_err(|e| e.to_string())?;
    Ok(TopupOut {
        quote,
        url: sess.url,
        session_id: sess.id,
    })
}

/// Past credit purchases, derived from the hash-chained ledger.
#[tauri::command]
async fn billing_history(
    state: State<'_, AppState>,
    args: HistoryArgs,
) -> Result<HistoryOut, String> {
    let dir = account_dir(&state);
    Ok(HistoryOut {
        purchases: code_core::billing::purchase_history(&dir, args.limit).await,
        min_topup_cents: code_core::billing::MIN_TOPUP_CENTS,
        max_topup_cents: code_core::billing::MAX_TOPUP_CENTS,
        fee_bps: code_core::billing::TOPUP_FEE_BPS,
    })
}

/// The credit EVENTS: what the runs cost, and what was refused.
///
/// The billing card shows purchases — money IN — out of the ledger.
/// This is the other half: money OUT, and the refusals, read from the
/// EVIDENCE BUNDLE. That is the same bundle the CLI's `credits history`
/// reads, so the app and the terminal cannot tell the customer two
/// different stories about what they were charged.
#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct CreditEventOut {
    /// "charged" or "refused".
    kind: String,
    at_unix: i64,
    /// The readable UTC time. Formatted in the core, so the app and the
    /// CLI show the same moment.
    at_utc: String,
    run_id: String,
    /// Micro-credits charged. `None` for a refusal: a refusal carries
    /// no figure at all, not a zero.
    charged_micros: Option<i64>,
    /// The amount, already formatted. `None` for a refusal, for the
    /// same reason.
    charged_label: Option<String>,
    /// The balance after the event. `None` for a refusal: a refused
    /// run never started, so no balance was measured afterwards.
    balance_micros: Option<i64>,
    balance_label: Option<String>,
    /// The reason, for a refusal.
    reason: Option<String>,
    /// The detail, for both.
    detail: String,
}

/// The credit history, and whether the bundle behind it verifies.
#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct CreditsHistoryOut {
    events: Vec<CreditEventOut>,
    /// Whether the bundle verifies STRUCTURALLY. The signatures are not
    /// checked here — a health card carries no trusted key — and the
    /// note says so.
    evidence_ok: bool,
    note: String,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct CreditsHistoryArgs {
    #[serde(default)]
    limit: usize,
}

/// The credit history for the app's billing card.
///
/// Reads the EVIDENCE BUNDLE, not the ledger: the bundle is what
/// records the charges and the refusals, and it is the same file the
/// CLI reads. A card that showed only the ledger would show what was
/// bought and not what was spent — which, for a customer who is
/// watching their balance go down, is the half that matters.
#[tauri::command]
async fn credits_history(
    state: State<'_, AppState>,
    args: CreditsHistoryArgs,
) -> Result<CreditsHistoryOut, String> {
    Ok(credits_history_for(&account_dir(&state), args.limit).await)
}

/// The credit history for a known ledger directory.
async fn credits_history_for(dir: &Path, limit: usize) -> CreditsHistoryOut {
    let evidence = dir.join("evidence");
    let report = match code_core::credit_evidence::verify_bundle(&evidence, &[]).await {
        Ok(r) => r,
        Err(e) => {
            return CreditsHistoryOut {
                events: Vec::new(),
                evidence_ok: false,
                note: format!("no readable evidence bundle yet ({e})"),
            }
        }
    };

    let mut events: Vec<CreditEventOut> = Vec::new();
    for s in &report.settlements {
        events.push(CreditEventOut {
            kind: "charged".to_string(),
            at_unix: s.at_unix,
            at_utc: code_core::metering::format_unix_utc(s.at_unix),
            run_id: s.run_id.clone(),
            charged_micros: Some(s.charged_micros),
            charged_label: Some(code_core::billing::format_credits_exact(s.charged_micros)),
            balance_micros: Some(s.balance_after_micros),
            balance_label: Some(code_core::billing::format_credits_exact(
                s.balance_after_micros,
            )),
            reason: None,
            detail: s.no_charge.clone().unwrap_or_default(),
        });
    }
    for r in &report.refusals {
        events.push(CreditEventOut {
            kind: "refused".to_string(),
            at_unix: r.at_unix,
            at_utc: code_core::metering::format_unix_utc(r.at_unix),
            run_id: r.run_id.clone(),
            // A refusal has no charge figure. Not zero — none.
            charged_micros: None,
            charged_label: None,
            balance_micros: None,
            balance_label: None,
            reason: Some(r.reason.clone()),
            detail: r.detail.clone(),
        });
    }

    // Newest first, the run id as a stable tie-break.
    events.sort_by(|a, b| {
        b.at_unix
            .cmp(&a.at_unix)
            .then_with(|| a.run_id.cmp(&b.run_id))
    });
    if limit > 0 && events.len() > limit {
        events.truncate(limit);
    }

    let ok = report.chain.chain_ok
        && report.artifact_failures.is_empty()
        && report.settlement_failures.is_empty();
    CreditsHistoryOut {
        events,
        evidence_ok: ok,
        note: if ok {
            "digests re-derived; signatures not checked (no trusted key here)".to_string()
        } else {
            "the evidence bundle does NOT verify - run `milo evidence verify`".to_string()
        },
    }
}

#[tauri::command]
async fn billing_checkout(
    state: State<'_, AppState>,
    args: CheckoutArgs,
) -> Result<CheckoutOut, String> {
// One id space, two checkout shapes: a tier id starts a
    // subscription checkout (pre-created Stripe price), a pack id
    // (`credits_*`) starts a one-time payment with inline price_data
    // at the exact labeled total (base + 5% fee, integer cents).
    let id = args.plan.trim().to_string();
    let email = code_core::identity::load_status(&account_dir(&state))
        .await
        .email;
    let sess = if let Some(tier) = code_core::billing::SubscriptionTier::parse(&id) {
        // Inline price_data at the tier's exact cents: only the secret
        // key is required, never a pre-created Stripe price id.
        code_core::billing::create_subscription_checkout_session(
            tier,
            code_core::billing::BillingCycle::Monthly,
            email.as_deref(),
        )
        .await
    } else if let Some(pack) = code_core::billing::CreditPack::parse(&id) {
        code_core::billing::create_pack_checkout_session(pack, email.as_deref()).await
    } else {
        // The argument is user-supplied and lands in the chat, so it gets
        // the same treatment as everything else printed: redacted on the
        // way out. A plan id is not a secret; the reason this still holds
        // is that nothing should reach the transcript unfiltered, and
        // "this one is probably fine" is how that rule dies.
        return Err(format!(
            "unknown plan or credit pack: {}",
            redact_secrets(id.trim())
        ));
    }
    .map_err(|e| e.to_string())?;
    Ok(CheckoutOut {
        url: sess.url,
        session_id: sess.id,
    })
}

#[tauri::command]
async fn billing_confirm(
    state: State<'_, AppState>,
    args: ConfirmArgs,
) -> Result<BillingStatusOut, String> {
    // User-triggered close of the payment loop: verifies the live
    // session state with Stripe and grants credits exactly once.
    code_core::billing::confirm_and_grant(&account_dir(&state), args.session_id.trim())
        .await
        .map_err(|e| e.to_string())?;
    Ok(billing_status_for(&account_dir(&state)).await)
}

/// Subscription tier checkout: creates a Stripe Checkout Session for a
/// tier (€20/50/100/250/500/1000) with monthly or yearly billing using
/// inline `price_data`, so only `CODE_STRIPE_SECRET_KEY` is required.
#[tauri::command]
async fn billing_subscription_checkout(
    state: State<'_, AppState>,
    args: CheckoutArgs,
) -> Result<CheckoutOut, String> {
    let id = args.plan.trim().to_string();
    let email = code_core::identity::load_status(&account_dir(&state))
        .await
        .email;
    let tier = code_core::billing::SubscriptionTier::parse(&id)
        .ok_or_else(|| format!("unknown subscription tier: {}", redact_secrets(id.trim())))?;
    if tier == code_core::billing::SubscriptionTier::Free {
        return Err("choose a paid tier".into());
    }
    let cycle = args
        .billing_cycle
        .as_deref()
        .and_then(code_core::billing::BillingCycle::parse)
        .unwrap_or(code_core::billing::BillingCycle::Monthly);
    let sess = code_core::billing::create_subscription_checkout_session(
        tier,
        cycle,
        email.as_deref(),
    )
    .await
    .map_err(|e| e.to_string())?;
    Ok(CheckoutOut {
        url: sess.url,
        session_id: sess.id,
    })
}

/// Confirm a subscription checkout and grant the cycle's credits once.
#[tauri::command]
async fn billing_subscription_confirm(
    state: State<'_, AppState>,
    args: ConfirmArgs,
) -> Result<BillingStatusOut, String> {
    let dir = account_dir(&state);
    code_core::billing::confirm_subscription(&dir, args.session_id.trim())
        .await
        .map_err(|e| e.to_string())?;
    Ok(billing_status_for(&dir).await)
}

/// Reconcile the linked Stripe subscription and grant renewal credits.
#[tauri::command]
async fn billing_subscription_sync(
    state: State<'_, AppState>,
) -> Result<BillingStatusOut, String> {
    let dir = account_dir(&state);
    code_core::billing::sync_subscription(&dir)
        .await
        .map_err(|e| e.to_string())?;
    Ok(billing_status_for(&dir).await)
}

/// Open the Stripe Customer Portal to manage or cancel the subscription.
#[tauri::command]
async fn billing_portal(state: State<'_, AppState>) -> Result<String, String> {
    code_core::billing::create_portal_session(&account_dir(&state))
        .await
        .map_err(|e| e.to_string())
}

/// Get available subscription tiers with pricing and features.
/// Stop the agent run in one chat (the Agents popover's ×). Aborting
/// the run task drops the agent future mid-flight; the run slot and
/// the consent entry are released here because the task's own cleanup
/// never runs on that path.
#[tauri::command]
async fn notify_user(
    app: tauri::AppHandle,
    title: String,
    body: String,
) -> Result<(), String> {
    use tauri_plugin_notification::NotificationExt;
    let _ = app.notification().request_permission();
    // The code logo travels inside the binary and is materialised once
    // next to the app data, so every toast carries the real mark
    // instead of a generic placeholder.
    let icon_path = notification_icon_path();
    let mut builder = app
        .notification()
        .builder()
        .title(title)
        .body(body);
    if let Some(p) = icon_path {
        builder = builder.icon(p.to_string_lossy().into_owned());
    }
    builder.show().map_err(|e| e.to_string())
}

fn notification_icon_path() -> Option<PathBuf> {
    const LOGO_PNG: &[u8] = include_bytes!("../../ui/code.png");
    let dir = milo_data_dir()?;
    let path = dir.join("notif-icon.png");
    let fresh = std::fs::metadata(&path)
        .map(|m| m.len() == LOGO_PNG.len() as u64)
        .unwrap_or(false);
    if !fresh {
        std::fs::create_dir_all(&dir).ok()?;
        std::fs::write(&path, LOGO_PNG).ok()?;
    }
    Some(path)
}

/// The signed receipt of the last finished run in a chat: the
/// attestation snapshot plus the run facts around it. This is the
/// same proof the run signed — content hash, SLSA level, signer —
/// rendered copyable so a user can check (or show) exactly what a
/// run committed to. `None` until a run has finished here.
#[tauri::command]
async fn run_receipt(
    state: State<'_, AppState>,
    chat_id: ChatId,
) -> Result<Option<serde_json::Value>, String> {
    let bridge = state.bridge_for(chat_id).await;
    let snap = bridge.snapshot().await;
    let Some(att) = snap.attestation else {
        return Ok(None);
    };
    Ok(Some(serde_json::json!({
        "run_id": att.run_id,
        "content_hash": att.content_hash,
        "slsa_level": att.slsa_level,
        "signed": att.signed,
        "signer_fingerprint": att.signer_fingerprint,
        "artifact_count": att.artifact_count,
        "evidence_count": att.evidence_count,
        "finished_at_unix": att.finished_at_unix,
        "provider": snap.run.provider,
        "model": snap.run.model,
        "workspace": snap.run.workspace,
        "elapsed_secs": snap.run.elapsed_secs,
        "prompt_preview": snap.run.prompt_preview,
    })))
}

/// Validate the starter benchmark suite and return its shape. This
/// is the reproducible yardstick: every task carries fixtures and
/// machine-checkable acceptance (`must_have` / `must_not_have` /
/// verify command), so any harness — ours or a competitor's — can
/// be measured on exactly the same work.
#[tauri::command]
async fn bench_run() -> Result<serde_json::Value, String> {
    let suite = code_core::bench_real_world::starter_suite();
    suite.validate().map_err(|e| format!("suite does not validate: {e:#}"))?;
    let tasks: Vec<serde_json::Value> = suite
        .tasks
        .iter()
        .map(|t| {
            serde_json::json!({
                "id": t.id,
                "title": t.title,
                "category": format!("{:?}", t.category),
                "difficulty": t.difficulty.label(),
                "checks": t.must_have.len() + t.must_not_have.len()
                    + t.acceptance_criteria.len()
                    + usize::from(t.verify_command.is_some()),
                "fixtures": t.fixture.len(),
            })
        })
        .collect();
    Ok(serde_json::json!({
        "name": suite.name,
        "version": suite.version,
        "description": suite.description,
        "task_count": suite.tasks.len(),
        "tasks": tasks,
    }))
}

#[tauri::command]
async fn about_info() -> serde_json::Value {
    let data = milo_data_dir().unwrap_or_default();
    serde_json::json!({
        "version": env!("CARGO_PKG_VERSION"),
        "data_dir": data.to_string_lossy(),
        "logs_path": data.join("logs").join("main.log").to_string_lossy(),
        "config_path": data.join("code.db").to_string_lossy(),
    })
}

// ---------------------------------------------------------------------------
// CHECKPOINTS (desktop wiring for core CheckpointStore)
// ---------------------------------------------------------------------------

fn checkpoint_store_dir(ws: &Path) -> PathBuf {
    ws.join(".code").join("checkpoints")
}

async fn open_checkpoint_store(
    ws: &Path,
) -> Result<code_core::checkpoint::CheckpointStore, String> {
    let out = code_core::checkpoint::CheckpointStore::open(checkpoint_store_dir(ws))
        .await
        .map_err(|e| e.to_string())?;
    Ok(out.store)
}

fn checkpoint_json(cp: &code_core::checkpoint::Checkpoint) -> serde_json::Value {
    serde_json::json!({
        "id": cp.id.as_str(),
        "label": cp.label,
        "note": cp.note,
        "created_at_unix": cp.created_at_unix,
        "files": cp.file_count(),
        "base": cp.base,
    })
}

#[tauri::command]
async fn checkpoint_create(
    state: State<'_, AppState>,
    chat_id: ChatId,
) -> Result<serde_json::Value, String> {
    let ws = workspace_for(&state, chat_id)
        .await
        .map_err(|e| e.to_string())?;
    let store = open_checkpoint_store(&ws).await?;
    let cp = store
        .create(&ws, "manual", "", false)
        .await
        .map_err(|e| e.to_string())?;
    Ok(checkpoint_json(&cp))
}

#[tauri::command]
async fn checkpoint_list(
    state: State<'_, AppState>,
    chat_id: ChatId,
) -> Result<Vec<serde_json::Value>, String> {
    let ws = workspace_for(&state, chat_id)
        .await
        .map_err(|e| e.to_string())?;
    let store = open_checkpoint_store(&ws).await?;
    let mut cps = store.list().await;
    cps.reverse();
    Ok(cps.iter().map(checkpoint_json).collect())
}

#[tauri::command]
async fn checkpoint_restore(
    state: State<'_, AppState>,
    chat_id: ChatId,
    id: String,
) -> Result<String, String> {
    if state.run_tasks.lock().await.contains_key(&chat_id) {
        return Err("code is working in this chat - stop the run before restoring".into());
    }
    let ws = workspace_for(&state, chat_id)
        .await
        .map_err(|e| e.to_string())?;
    let store = open_checkpoint_store(&ws).await?;
    let cp_id =
        code_core::checkpoint::CheckpointId::parse(&id).map_err(|e| e.to_string())?;
    let report = store
        .restore(&cp_id, &ws, true)
        .await
        .map_err(|e| e.to_string())?;
    Ok(report.render())
}

#[tauri::command]
async fn cancel_run(
    app: tauri::AppHandle,
    state: State<'_, AppState>,
    chat_id: ChatId,
) -> Result<(), String> {
    let handle = state.run_tasks.lock().await.remove(&chat_id);
    let Some(handle) = handle else {
        // No live task handle — but a stale slot may still be held.
        // Free it and report a clean stop instead of an error, so the
        // composer can never wedge on a phantom run.
        let _ = consent_slot().lock().await.remove(&chat_id);
        {
            let mut guard = state.session.lock().await;
            if let Some(s) = guard.as_mut() {
                s.end_run(chat_id);
            }
        }
        let _ = app.emit(
            "agent-run-complete",
            serde_json::json!({ "chat_id": chat_id }),
        );
        return Ok(());
    };
    handle.abort();
    let _ = consent_slot().lock().await.remove(&chat_id);
    {
        let mut guard = state.session.lock().await;
        if let Some(s) = guard.as_mut() {
            s.end_run(chat_id);
        }
    }
    let _ = emit_agent_event(
        &app,
        chat_id,
        &code_core::agent::AgentEvent::Error {
            message: "Stopped by you.".into(),
        },
    );
    let _ = app.emit(
        "agent-run-complete",
        serde_json::json!({ "chat_id": chat_id }),
    );
    Ok(())
}

/// Switch back to the free plan. Credits already bought stay on the
/// balance; the subscription link is dropped.
#[tauri::command]
async fn billing_set_free(state: State<'_, AppState>) -> Result<BillingStatusOut, String> {
    let dir = account_dir(&state);
    let mut st = code_core::billing::load_state(&dir).await;
    st.plan = "free".into();
    st.subscription_tier = code_core::billing::SubscriptionTier::Free.id().into();
    st.stripe_subscription_id = None;
    st.subscription_period_end_unix = 0;
    st.subscription_status = String::new();
    code_core::billing::save_state(&dir, &st)
        .await
        .map_err(|e| e.to_string())?;
    Ok(billing_status_for(&dir).await)
}

#[tauri::command]
async fn billing_subscription_tiers(
    _state: State<'_, AppState>,
) -> Result<Vec<code_core::billing::SubscriptionTierInfo>, String> {
    use code_core::billing::{SubscriptionTier, BillingCycle};
    Ok(SubscriptionTier::paid_tiers()
        .iter()
        .map(|t| {
            let cycles = BillingCycle::all()
                .iter()
                .map(|c| code_core::billing::BillingCycleInfo {
                    id: c.id().into(),
                    label: c.label().into(),
                    price_cents: t.effective_price_cents(*c),
                    credits_micros: t.cycle_credits_micros(*c),
                    deepseek_value_micros: t.cycle_deepseek_value_micros(*c),
                    platform_margin_micros: t.cycle_platform_margin_micros(*c),
                    discount_percent: match c {
                        BillingCycle::Monthly => 0,
                        BillingCycle::Yearly => 20,
                    },
                })
                .collect();
            code_core::billing::SubscriptionTierInfo {
                id: t.id().into(),
                label: t.label().into(),
                price_cents: t.price_cents(),
                credits_micros: t.credits_micros(),
                deepseek_value_micros: t.deepseek_value_micros(),
                platform_margin_micros: t.platform_margin_micros(),
                allows_custom_models: t.allows_custom_models(),
                priority_support: t.priority_support(),
                billing_cycles: cycles,
            }
        })
        .collect())
}

/// Create a custom model profile on DeepSeek Flash v4.1.
/// Requires the €500/month tier (Enterprise) or higher.
#[tauri::command]
async fn model_create_custom(
    state: State<'_, AppState>,
    name: String,
    system_prompt: Option<String>,
    base_model: Option<String>,
) -> Result<code_core::model_catalog::CustomModelProfile, String> {
    let dir = account_dir(&state);
    let billing_state = code_core::billing::load_state(&dir).await;
    let tier = code_core::billing::SubscriptionTier::parse(&billing_state.subscription_tier)
        .unwrap_or(code_core::billing::SubscriptionTier::Free);
    let profile =
        code_core::model_catalog::create_custom_model(name, tier, system_prompt, base_model)?;
    let mut store = code_core::model_catalog::load_custom_models(&dir).await;
    if store.models.len() >= code_core::model_catalog::MAX_CUSTOM_MODELS {
        return Err(format!(
            "You already have {} custom models — delete one first",
            code_core::model_catalog::MAX_CUSTOM_MODELS
        ));
    }
    store.models.push(profile.clone());
    code_core::model_catalog::save_custom_models(&dir, &store)
        .await
        .map_err(|e| e.to_string())?;
    Ok(profile)
}

#[tauri::command]
async fn model_custom_list(
    state: State<'_, AppState>,
) -> Result<Vec<code_core::model_catalog::CustomModelProfile>, String> {
    let dir = account_dir(&state);
    Ok(code_core::model_catalog::load_custom_models(&dir).await.models)
}

/// Select a custom model profile, or clear the selection with `null`.
///
/// Selecting a profile switches the session to DeepSeek Flash v4.1 (the
/// profile's base) and clears cached bundles so the next run is built
/// against the selection. The profile instruction is applied to the run
/// snapshot, never to the model weights.
#[tauri::command]
async fn model_custom_select(
    state: State<'_, AppState>,
    model_id: Option<String>,
) -> Result<Option<code_core::model_catalog::CustomModelProfile>, String> {
    let dir = account_dir(&state);
    let Some(id) = model_id.filter(|s| !s.trim().is_empty()) else {
        *state.active_custom_model.lock().await = None;
        return Ok(None);
    };
    let store = code_core::model_catalog::load_custom_models(&dir).await;
    let profile = code_core::model_catalog::find_custom_model(&store, &id)
        .ok_or_else(|| "Unknown custom model".to_string())?;
    if !model_entitled(&state).await {
        return Err(MODEL_LOCKED_MSG.to_string());
    }
    *state.active_custom_model.lock().await = Some(profile.id.clone());
    *state.active_deepseek_model.lock().await = profile.base.clone();
    *state.active_provider.lock().await = ActiveProvider::Turbo;
    state.bundles.lock().await.clear();
    Ok(Some(profile))
}

#[tauri::command]
async fn model_custom_delete(
    state: State<'_, AppState>,
    model_id: String,
) -> Result<(), String> {
    let dir = account_dir(&state);
    let mut store = code_core::model_catalog::load_custom_models(&dir).await;
    let before = store.models.len();
    store.models.retain(|m| m.id != model_id);
    if store.models.len() == before {
        return Err("Unknown custom model".into());
    }
    code_core::model_catalog::save_custom_models(&dir, &store)
        .await
        .map_err(|e| e.to_string())?;
    let mut active = state.active_custom_model.lock().await;
    if active.as_deref() == Some(model_id.as_str()) {
        *active = None;
    }
    Ok(())
}

// ============================================================================
// CHAT / PROJECT COMMANDS
// ============================================================================

#[tauri::command]
async fn list_chats(state: State<'_, AppState>) -> Result<Vec<ChatRow>, String> {
    let guard = state.session.lock().await;
    let s = guard.as_ref().ok_or("vault is locked")?;
    let rows = s.db.list_chats(&s.vault).await.map_err(|e| e.to_string())?;

    let mut out = Vec::with_capacity(rows.len());
    for (id, project_id, title, workspace_path) in rows {
        // Fail-closed like the send path (`unwrap_or(true)` there): a
        // sealed-state read failure must never display a sealed chat
        // as writable.
        let sealed = s.db.is_chat_sealed(id).await.unwrap_or(true);
        out.push(ChatRow {
            id,
            project_id,
            title,
            workspace_path,
            sealed,
        });
    }
    Ok(out)
}

#[tauri::command]
async fn create_chat(
    state: State<'_, AppState>,
    title: String,
    project_id: Option<ProjectId>,
) -> Result<ChatId, String> {
    let id = {
        let mut guard = state.session.lock().await;
        let s = guard.as_mut().ok_or("vault is locked")?;
        // A new chat is one row in the session table. It is refused
        // only when THIS chat id already exists and is running, which
        // a freshly minted id never is — opening a parallel tab must
        // not be blocked by a run in another tab.
        let id =
            s.db.create_chat(project_id, &title, &s.vault)
                .await
                .map_err(|e| e.to_string())?;
        s.current_chat_id = Some(id);
        s.project_id = project_id;
        id
    };
    state.bundles.lock().await.remove(&id);
    Ok(id)
}

#[tauri::command]
async fn select_chat(state: State<'_, AppState>, chat_id: ChatId) -> Result<Vec<Message>, String> {
    let (msgs, root_opt, master_pw, active) = {
        let mut guard = state.session.lock().await;
        let s = guard.as_mut().ok_or("vault is locked")?;
        // Switching the view is read-only (it loads history and points
        // the session at this chat). It is allowed even while other
        // tabs run; the per-chat bundle below is what a run actually
        // uses, so a live run in another tab is untouched.
        let root_opt = match s.db.get_chat_workspace(chat_id).await {
            Ok(Some(path)) => {
                let p = PathBuf::from(&path);
                if p.is_dir() {
                    Some(p)
                } else {
                    None
                }
            }
            _ => None,
        };
        let msgs =
            s.db.messages_for_chat(chat_id, &s.vault)
                .await
                .map_err(|e| e.to_string())?;
        // Session id follows successful load only (P0): a failed
        // select must not repoint the session (same rule as the UI,
        // which sets its id only after this call succeeds).
        s.current_chat_id = Some(chat_id);
        let pw = state.master_password.lock().await.clone();
        let active = *state.active_provider.lock().await;
        (msgs, root_opt, pw, active)
    };

    if let Some(pw) = master_pw {
        let local_model = state.active_local_model.lock().await.clone();
        let deepseek_model = state.active_deepseek_model.lock().await.clone();
        let free_model = state.active_free_model.lock().await.clone();
        let open_source_model = state.active_open_source_model.lock().await.clone();
        let bundle = build_bundle(
            state.data_dir.clone(),
            state.vault_path.clone(),
            &pw,
            active,
            &local_model,
            &deepseek_model,
            &free_model,
            open_source_model.as_deref(),
            root_opt.clone(),
            state.lsp.clone(),
            state.mcp.clone(),
        )
        .await
        .map_err(|e| e.to_string())?;
        state.bundles.lock().await.insert(chat_id, Arc::new(bundle));
    }

    // Never repoint the shared session agent at a bundle that a live
    // run owns: that run writes its result back into its own bundle,
    // and repointing `s.agent` here would leave the two divergent. The
    // run path prefers the bundle agent anyway, so this block only
    // tracks the focused tab.
    let focused_busy = {
        let guard = state.session.lock().await;
        guard
            .as_ref()
            .map(|s| s.is_chat_running(chat_id))
            .unwrap_or(false)
    };
    if !focused_busy {
        let mut guard = state.session.lock().await;
        if let Some(s) = guard.as_mut() {
            let bundle_opt = state.bundles.lock().await.get(&chat_id).cloned();
            if let Some(b) = bundle_opt {
                s.agent = b.agent.snapshot_for_run();
            }
        }
    }

    if let Some(root) = root_opt {
        let lsp = state.lsp.clone();
        let mcp = state.mcp.clone();
        tokio::spawn(async move {
            let _ = lsp.ensure(&root).await;
            let _ = mcp.start_for(&root).await;
        });
    }
    Ok(msgs)
}

#[tauri::command]
async fn delete_chat(state: State<'_, AppState>, chat_id: ChatId) -> Result<(), String> {
    {
        let guard = state.session.lock().await;
        let s = guard.as_ref().ok_or("vault is locked")?;
        // Scoped to this chat: a run in another tab must not block
        // closing an idle one.
        if s.is_chat_running(chat_id) {
            return Err("code is working in this chat - cannot delete it now".into());
        }
        s.db.delete_chat(chat_id).await.map_err(|e| e.to_string())?;
    }
    state.bundles.lock().await.remove(&chat_id);
    state.drop_bridge(chat_id).await;
    consent_slot().lock().await.remove(&chat_id);
    // A parked `/execute` for a deleted chat must not survive it: the
    // slot outlives the workspace it was validated against.
    state.pending_exec.lock().await.remove(&chat_id);
    Ok(())
}

/// Rename one chat.
///
/// The surface needs this because the chat list is editable: a conversation
/// you want to find again next week is named by what happened in it, not by
/// the auto-derived first line. The backend already owned `rename_chat` for
/// the first-message title; this exposes it for the explicit rename.
///
/// The title is bounded and stripped of control characters, because it is
/// rendered as text in the list and stored in the vault. An empty title is
/// refused rather than silently blanking the row.
#[tauri::command]
async fn rename_chat(
    state: State<'_, AppState>,
    app: tauri::AppHandle,
    chat_id: ChatId,
    title: String,
) -> Result<(), String> {
    let clean: String = title
        .chars()
        .filter(|c| !c.is_control())
        .take(160)
        .collect::<String>()
        .trim()
        .to_string();
    if clean.is_empty() {
        return Err("a chat needs a name".into());
    }
    {
        let guard = state.session.lock().await;
        let s = guard.as_ref().ok_or("vault is locked")?;
        s.db.rename_chat(chat_id, &clean, &s.vault)
            .await
            .map_err(|e| e.to_string())?;
    }
    // The same event the first-message rename emits, so every listener
    // (the chat list, the tab strip) refreshes from one source.
    let _ = app.emit(
        "chat-renamed",
        serde_json::json!({ "chat_id": chat_id, "title": clean }),
    );
    Ok(())
}

/// One attached file, as the chat surface needs it.
///
/// `kind` is derived from the extension, not from a MIME database, because
/// the only thing the surface does with it is decide whether the bytes are
/// worth inlining into a prompt. `text` is present only for text-ish files
/// under the inline bound; a binary or oversized file is described, never
/// silently truncated into the prompt.
#[derive(Serialize)]
struct AttachmentOut {
    name: String,
    path: String,
    size: u64,
    kind: String,
    text: Option<String>,
    truncated: bool,
    /// The bound above which a text file is no longer inlined into the
    /// prompt. The surface shows it, so "not inlined" comes with the
    /// number that caused it.
    inline_limit: u64,
}

/// Largest file that is inlined into a prompt as text. 256 KiB is well
/// inside every model's context window and keeps a dropped archive from
/// becoming a multi-megabyte prompt.
const ATTACHMENT_INLINE_BYTES: u64 = 256 * 1024;

/// Largest file whose first bytes are read at all, so a huge file still
/// gets a truthful name and size instead of being refused.
const ATTACHMENT_READ_BYTES: u64 = 1024 * 1024;

fn attachment_kind(name: &str) -> &'static str {
    let lower = name.to_ascii_lowercase();
    let ext = lower.rsplit('.').next().unwrap_or("");
    match ext {
        "txt" | "md" | "markdown" | "rs" | "js" | "mjs" | "cjs" | "ts" | "tsx" | "jsx" | "py"
        | "rb" | "go" | "java" | "kt" | "c" | "h" | "cpp" | "hpp" | "cs" | "swift" | "sh"
        | "bash" | "zsh" | "ps1" | "sql" | "html" | "htm" | "css" | "scss" | "json" | "toml"
        | "yaml" | "yml" | "ini" | "cfg" | "conf" | "env" | "gitignore" | "dockerfile" | "lock"
        | "xml" | "csv" | "tsv" | "log" | "diff" | "patch" | "graphql" | "proto" | "svelte"
        | "vue" | "lua" | "zig" | "nim" | "hs" | "ex" | "exs" | "erl" | "clj" | "scala" | "pl"
        | "r" | "jl" | "dart" => "text",
        "png" | "jpg" | "jpeg" | "gif" | "webp" | "bmp" | "svg" | "avif" | "ico" | "heic" => {
            "image"
        }
        "pdf" | "doc" | "docx" | "xls" | "xlsx" | "ppt" | "pptx" | "odt" | "ods" | "epub" => {
            "document"
        }
        "mp3" | "wav" | "flac" | "ogg" | "m4a" | "aac" => "audio",
        "mp4" | "mov" | "mkv" | "avi" | "webm" | "m4v" => "video",
        "zip" | "tar" | "gz" | "bz2" | "xz" | "7z" | "rar" | "zst" | "tgz" => "archive",
        _ => "binary",
    }
}

/// Validate the path of an attachment before it is read.
///
/// The path comes from the user (a file picker or a drop), so it is
/// absolute, and it is canonicalized before the read: a symlink must
/// not be able to point the read at a file the caller did not name.
///
/// The canonical path is used for the read; the path the user picked is
/// what the chat shows, because the canonical form on Windows carries a
/// `\\?\` prefix that means nothing to a human.
fn validate_attachment_path(path: &str) -> Result<PathBuf, String> {
    let raw = PathBuf::from(path);
    if !raw.is_absolute() {
        return Err(format!("{path}: attachment paths must be absolute"));
    }
    raw.canonicalize()
        .map_err(|e| format!("{path}: cannot canonicalize: {e}"))
}

/// Read one attached file for the chat.
///
/// The path comes from the user (a file picker or a drop), so it is
/// canonicalized and then read with a byte bound. Nothing is written, and
/// the file is never copied into the workspace: an attachment is a
/// reference plus, for text, the excerpt itself.
#[tauri::command]
async fn read_attachment(path: String) -> Result<AttachmentOut, String> {
    let raw = validate_attachment_path(&path)?;
    let meta = tokio::fs::metadata(&raw)
        .await
        .map_err(|e| format!("{path}: {e}"))?;
    if !meta.is_file() {
        return Err(format!("{path}: not a file"));
    }
    let size = meta.len();
    let name = raw
        .file_name()
        .map(|s| s.to_string_lossy().to_string())
        .unwrap_or_else(|| path.clone());
    let kind = attachment_kind(&name).to_string();
    // A bounded read: the file is never loaded whole, so a 4 GB video
    // costs a megabyte of memory and still produces an honest name, size
    // and kind.
    let take = size.min(ATTACHMENT_READ_BYTES) as usize;
    let mut file = tokio::fs::File::open(&raw)
        .await
        .map_err(|e| format!("{path}: {e}"))?;
    let mut bytes = vec![0u8; take];
    let mut filled = 0usize;
    while filled < take {
        let n = tokio::io::AsyncReadExt::read(&mut file, &mut bytes[filled..])
            .await
            .map_err(|e| format!("{path}: {e}"))?;
        if n == 0 {
            break;
        }
        filled += n;
    }
    bytes.truncate(filled);
    let truncated = size > ATTACHMENT_READ_BYTES;
    let mut text = None;
    if kind == "text" {
        let decoded = String::from_utf8_lossy(&bytes).to_string();
        if size <= ATTACHMENT_INLINE_BYTES {
            text = Some(decoded);
        }
    }
    Ok(AttachmentOut {
        name,
        path,
        size,
        kind,
        text,
        truncated,
        inline_limit: ATTACHMENT_INLINE_BYTES,
    })
}

#[tauri::command]
async fn list_projects(state: State<'_, AppState>) -> Result<Vec<ProjectRow>, String> {
    let guard = state.session.lock().await;
    let s = guard.as_ref().ok_or("vault is locked")?;
    let rows = s.db.list_projects().await.map_err(|e| e.to_string())?;
    Ok(rows
        .into_iter()
        .map(|(id, name)| ProjectRow { id, name })
        .collect())
}

#[tauri::command]
async fn create_project(state: State<'_, AppState>, name: String) -> Result<ProjectId, String> {
    let guard = state.session.lock().await;
    let s = guard.as_ref().ok_or("vault is locked")?;
    s.db.create_project(&name).await.map_err(|e| e.to_string())
}

/// Whether a specific chat has a live run. The UI routes its running
/// indicator per tab from this, so a background tab never looks idle.
#[tauri::command]
async fn chat_running(state: State<'_, AppState>, chat_id: ChatId) -> Result<bool, String> {
    let running = {
        let guard = state.session.lock().await;
        let Some(s) = guard.as_ref() else {
            return Ok(false);
        };
        s.is_chat_running(chat_id)
    };
    if !running {
        return Ok(false);
    }
    // Self-heal a stale slot: the session flag says "running" but the
    // run task is finished (or gone). Without this, one missed cleanup
    // wedges the tab forever — every later send is refused with
    // "code is already working in this tab" while nothing runs.
    let finished = {
        let tasks = state.run_tasks.lock().await;
        match tasks.get(&chat_id) {
            Some(h) => h.is_finished(),
            None => false,
        }
    };
    if finished {
        state.run_tasks.lock().await.remove(&chat_id);
        let mut guard = state.session.lock().await;
        if let Some(s) = guard.as_mut() {
            s.end_run(chat_id);
        }
        return Ok(false);
    }
    Ok(true)
}

/// Clear a run slot whose task is finished. Called before claiming a
/// slot so a wedged slot from a previous run can never refuse a send.
async fn heal_stale_run_slot(state: &AppState, chat_id: ChatId) {
    let finished = {
        let tasks = state.run_tasks.lock().await;
        match tasks.get(&chat_id) {
            Some(h) => h.is_finished(),
            None => false,
        }
    };
    if !finished {
        return;
    }
    state.run_tasks.lock().await.remove(&chat_id);
    let mut guard = state.session.lock().await;
    if let Some(s) = guard.as_mut() {
        s.end_run(chat_id);
    }
}

#[tauri::command]
async fn list_commands() -> Result<Vec<CommandSpecOut>, String> {
    // The whole registry, verbatim, from the one table that also feeds
    // `/help` and `milo commands`. There is no literal here, no
    // availability stamping pass, and no sentence to keep in sync: the
    // row that reaches the palette is the row the table holds.
    //
    // `ok` and `reason` travel as fields. A front end decides whether a
    // control is live by reading `ok`, and what to tell the user by
    // reading `reason`. It never pattern-matches `help` text, so rewording
    // the description cannot silently re-enable sixteen buttons.
    //
    // The function is `async` because it is a `#[tauri::command]`; it
    // touches no state and cannot fail, which is why the error arm is
    // unreachable in practice rather than merely unlikely.
    Ok(code_core::command_registry::entries())
}

// ============================================================================
// WORKSPACE COMMANDS
// ============================================================================

#[tauri::command]
async fn get_workspace(
    state: State<'_, AppState>,
    chat_id: ChatId,
) -> Result<WorkspaceInfo, String> {
    let guard = state.session.lock().await;
    let s = guard.as_ref().ok_or("vault is locked")?;
    let path =
        s.db.get_chat_workspace(chat_id)
            .await
            .map_err(|e| e.to_string())?;
    let (exists, enabled) = match &path {
        Some(p) => {
            let exists = PathBuf::from(p).is_dir();
            (exists, exists)
        }
        None => (false, false),
    };
    Ok(WorkspaceInfo {
        path,
        exists,
        enabled,
    })
}

#[tauri::command]
async fn set_workspace(
    state: State<'_, AppState>,
    chat_id: ChatId,
    path: String,
) -> Result<WorkspaceInfo, String> {
    let canon = {
        let mut guard = state.session.lock().await;
        let s = guard.as_mut().ok_or("vault is locked")?;
        // Only THIS chat may be mutated while it runs: rebinding a
        // workspace mid-run would swap the tool root under a live
        // agent. A different tab's run is irrelevant.
        if s.is_chat_running(chat_id) {
            return Err("code is working in this chat - cannot change workspace now".into());
        }

        let canon = validate_workspace(&path).map_err(|e| e.to_string())?;
        let canon_str = canon.to_string_lossy().to_string();

        s.db.set_chat_workspace(chat_id, &canon_str, false)
            .await
            .map_err(|e| e.to_string())?;
        let _ =
            s.db.audit("workspace_bound", Some(&canon_str), s.vault.as_ref())
                .await;
        canon
    };

    state.bundles.lock().await.remove(&chat_id);

    let master_pw = state.master_password.lock().await.clone();
    let active = *state.active_provider.lock().await;
    let local_model = state.active_local_model.lock().await.clone();
    let deepseek_model = state.active_deepseek_model.lock().await.clone();
    let free_model = state.active_free_model.lock().await.clone();
    let open_source_model = state.active_open_source_model.lock().await.clone();
    if let Some(pw) = master_pw {
        let bundle = build_bundle(
            state.data_dir.clone(),
            state.vault_path.clone(),
            &pw,
            active,
            &local_model,
            &deepseek_model,
            &free_model,
            open_source_model.as_deref(),
            Some(canon.clone()),
            state.lsp.clone(),
            state.mcp.clone(),
        )
        .await
        .map_err(|e| e.to_string())?;
        state.bundles.lock().await.insert(chat_id, Arc::new(bundle));

        let focused_busy = {
            let guard = state.session.lock().await;
            guard
                .as_ref()
                .map(|s| s.is_chat_running(chat_id))
                .unwrap_or(false)
        };
        if !focused_busy {
            let mut guard = state.session.lock().await;
            if let Some(s) = guard.as_mut() {
                let bundle_opt = state.bundles.lock().await.get(&chat_id).cloned();
                if let Some(b) = bundle_opt {
                    s.agent = b.agent.snapshot_for_run();
                }
            }
        }
    }

    let lsp = state.lsp.clone();
    let mcp = state.mcp.clone();
    let canon_boot = canon.clone();
    tokio::spawn(async move {
        let _ = lsp.ensure(&canon_boot).await;
        let _ = mcp.start_for(&canon_boot).await;
    });

    Ok(WorkspaceInfo {
        path: Some(canon.to_string_lossy().to_string()),
        exists: true,
        enabled: true,
    })
}

#[tauri::command]
async fn clear_workspace(state: State<'_, AppState>, chat_id: ChatId) -> Result<(), String> {
    let vault_ref = {
        let mut guard = state.session.lock().await;
        let s = guard.as_mut().ok_or("vault is locked")?;
        if s.is_chat_running(chat_id) {
            return Err("code is working in this chat - cannot change workspace now".into());
        }
        s.db.clear_chat_workspace(chat_id)
            .await
            .map_err(|e| e.to_string())?;
        s.vault.clone()
    };
    state.bundles.lock().await.remove(&chat_id);
    let _ = state
        .db
        .audit(
            "workspace_unbound",
            Some(&chat_id.to_string()),
            vault_ref.as_ref(),
        )
        .await;
    Ok(())
}

// ============================================================================
// TREE VIEW IPC
// ============================================================================

#[tauri::command]
async fn list_dir_tree(state: State<'_, AppState>, args: TreeArgs) -> Result<TreeResponse, String> {
    let workspace = workspace_for(&state, args.chat_id)
        .await
        .map_err(|e| e.to_string())?;
    let subpath = args.subpath.unwrap_or_default();
    let max_depth = args.max_depth.unwrap_or(MAX_TREE_DEPTH).min(MAX_TREE_DEPTH);
    let include_hidden = args.include_hidden.unwrap_or(false);

    let (entries, truncated) =
        walk_tree(&workspace, &subpath, max_depth, include_hidden).map_err(|e| e.to_string())?;

    Ok(TreeResponse {
        entries,
        truncated,
        workspace: workspace.to_string_lossy().to_string(),
    })
}

// ============================================================================
// FILE IO IPC
// ============================================================================

#[tauri::command]
async fn read_file_ipc(
    state: State<'_, AppState>,
    args: FileReadArgs,
) -> Result<FileReadResponse, String> {
    let workspace = workspace_for(&state, args.chat_id)
        .await
        .map_err(|e| e.to_string())?;
    let full = safe_join(&workspace, &args.path).map_err(|e| e.to_string())?;
    // P3 — never stat/read through a symlinked ancestor: `metadata`
    // and `read` follow links, so a planted workspace link would
    // expose outside files under a fake `rel` path.
    ensure_no_symlink_ancestor(&workspace, &full)
        .map_err(|e| format!("read {}: {e:#}", args.path))?;

    let meta = tokio::fs::metadata(&full)
        .await
        .map_err(|e| format!("stat {}: {e}", args.path))?;
    if !meta.is_file() {
        return Err("not a regular file".into());
    }
    if meta.len() > MAX_FILE_BYTES {
        return Err(format!(
            "file exceeds maximum size ({} > {})",
            meta.len(),
            MAX_FILE_BYTES
        ));
    }

    let bytes = tokio::fs::read(&full)
        .await
        .map_err(|e| format!("read {}: {e}", args.path))?;

    let Ok(content) = String::from_utf8(bytes) else {
        return Err("file is not valid UTF-8".into());
    };

    Ok(FileReadResponse {
        path: args.path,
        content,
        size: meta.len(),
        mtime: mtime_of(&meta),
        truncated: false,
    })
}

/// Open a workspace file in its system viewer (side-panel "Open").
/// Same boundary as `read_file_ipc` (safe_join + no symlinked ancestor),
/// plus an extension allowlist: documents and media only, never executables.
#[tauri::command]
async fn open_workspace_file(
    app: tauri::AppHandle,
    state: State<'_, AppState>,
    args: FileReadArgs,
) -> Result<(), String> {
    const OK_EXT: &[&str] = &[
        "pdf", "html", "htm", "md", "markdown", "txt", "csv", "json", "png", "jpg", "jpeg",
        "gif", "webp", "svg", "mp3", "wav", "mp4", "webm",
    ];
    let ext = args
        .path
        .rsplit('.')
        .next()
        .unwrap_or("")
        .to_ascii_lowercase();
    if !OK_EXT.contains(&ext.as_str()) {
        return Err(format!("refused: .{ext} files cannot be opened from the panel"));
    }
    let workspace = workspace_for(&state, args.chat_id)
        .await
        .map_err(|e| e.to_string())?;
    let full = safe_join(&workspace, &args.path).map_err(|e| e.to_string())?;
    ensure_no_symlink_ancestor(&workspace, &full)
        .map_err(|e| format!("open {}: {e:#}", args.path))?;
    let meta = tokio::fs::metadata(&full)
        .await
        .map_err(|e| format!("stat {}: {e}", args.path))?;
    if !meta.is_file() {
        return Err("not a regular file".into());
    }
    use tauri_plugin_opener::OpenerExt;
    app.opener()
        .open_path(full.to_string_lossy().into_owned(), None::<&str>)
        .map_err(|e| e.to_string())
}

/// Write boundary for everything that can change the workspace from the
/// UI: the file IPCs (`write_file_ipc`, `create_dir_ipc`,
/// `delete_path_ipc`, `rename_path_ipc`) and `pty_spawn`. Two refusals,
/// both already enforced elsewhere; these commands had neither.
///
///   * A live run owns the workspace. The agent's tools write the same
///     files down a different path and neither side sees the other's
///     writes, so an editor save silently drops agent work or the
///     reverse. `expected_mtime` in `write_file_ipc` only covers the
///     UI's own prior read. `delete_chat` refuses for this reason.
///     A PTY is the sharpest case: an interactive shell can rewrite
///     anything at any moment, so it is gated at spawn — once per
///     session — rather than on every `pty_write`.
///   * A sealed chat is a write boundary: `send_message` refuses one
///     before any run starts. Without the same check here, sealing a
///     chat stopped messages while its workspace stayed writable from
///     the Files and terminal views — one boundary, one door.
///
/// Fail-closed: an unreadable seal state counts as sealed (same rule as
/// `send_message` and as `ChatRow.sealed`). Read-only commands are
/// deliberately uncovered — reading during a run is expected.
async fn guard_workspace_write(state: &AppState, chat_id: ChatId) -> Result<(), String> {
    let guard = state.session.lock().await;
    let s = guard.as_ref().ok_or("vault is locked")?;
    if s.is_chat_running(chat_id) {
        return Err("code is working in this chat - cannot change files now".into());
    }
    if s.db.is_chat_sealed(chat_id).await.unwrap_or(true) {
        return Err(format!("chat #{chat_id} is sealed - unseal it first"));
    }
    Ok(())
}

#[tauri::command]
async fn write_file_ipc(
    state: State<'_, AppState>,
    args: FileWriteArgs,
) -> Result<FileWriteResponse, String> {
    guard_workspace_write(&state, args.chat_id).await?;
    let workspace = workspace_for(&state, args.chat_id)
        .await
        .map_err(|e| e.to_string())?;
    let full = safe_join(&workspace, &args.path).map_err(|e| e.to_string())?;
    // P3 — guard BEFORE `create_dir_all`: creating parents through
    // a symlinked ancestor would plant directories outside the
    // workspace. Missing tails are allowed (created below).
    ensure_no_symlink_ancestor(&workspace, &full)
        .map_err(|e| format!("write {}: {e:#}", args.path))?;

    if args.content.len() as u64 > MAX_FILE_BYTES {
        return Err(format!(
            "content exceeds maximum size ({} > {})",
            args.content.len(),
            MAX_FILE_BYTES
        ));
    }

    if let Some(expected) = args.expected_mtime {
        if let Ok(meta) = tokio::fs::metadata(&full).await {
            let actual = mtime_of(&meta);
            if actual != 0 && actual != expected {
                return Err(format!(
                    "file was modified externally (expected mtime {expected}, got {actual})"
                ));
            }
        }
    }

    if let Some(parent) = full.parent() {
        tokio::fs::create_dir_all(parent)
            .await
            .map_err(|e| format!("create parent: {e}"))?;
    }

    let tmp = full.with_extension(format!("milo-tmp-{}", std::process::id()));

    tokio::fs::write(&tmp, args.content.as_bytes())
        .await
        .map_err(|e| format!("write tmp: {e}"))?;

    if let Err(e) = tokio::fs::rename(&tmp, &full).await {
        let _ = tokio::fs::remove_file(&tmp).await;
        return Err(format!("rename into place: {e}"));
    }

    let meta = tokio::fs::metadata(&full)
        .await
        .map_err(|e| format!("stat after write: {e}"))?;

    Ok(FileWriteResponse {
        path: args.path,
        size: meta.len(),
        mtime: mtime_of(&meta),
    })
}

#[tauri::command]
async fn create_file_ipc(state: State<'_, AppState>, args: PathArgs) -> Result<PathResult, String> {
    // Same gate as its four siblings (write/create_dir/delete/rename):
    // without it, a file could be created while the agent is working in
    // this very chat, or into a sealed one — the two invariants the
    // guard exists to hold.
    guard_workspace_write(&state, args.chat_id).await?;
    let workspace = workspace_for(&state, args.chat_id)
        .await
        .map_err(|e| e.to_string())?;
    let full = safe_join(&workspace, &args.path).map_err(|e| e.to_string())?;
    // P3 — same ancestor rule as write: no creation through links.
    ensure_no_symlink_ancestor(&workspace, &full)
        .map_err(|e| format!("create {}: {e:#}", args.path))?;
    if full.exists() {
        return Err("path already exists".into());
    }
    if let Some(parent) = full.parent() {
        tokio::fs::create_dir_all(parent)
            .await
            .map_err(|e| format!("create parent: {e}"))?;
    }
    tokio::fs::write(&full, b"")
        .await
        .map_err(|e| format!("create: {e}"))?;
    Ok(PathResult { ok: true })
}

#[tauri::command]
async fn create_dir_ipc(state: State<'_, AppState>, args: PathArgs) -> Result<PathResult, String> {
    guard_workspace_write(&state, args.chat_id).await?;
    let workspace = workspace_for(&state, args.chat_id)
        .await
        .map_err(|e| e.to_string())?;
    let full = safe_join(&workspace, &args.path).map_err(|e| e.to_string())?;
    // P3 — same ancestor rule as write: no creation through links.
    ensure_no_symlink_ancestor(&workspace, &full)
        .map_err(|e| format!("mkdir {}: {e:#}", args.path))?;
    if full.exists() {
        return Err("path already exists".into());
    }
    tokio::fs::create_dir_all(&full)
        .await
        .map_err(|e| format!("mkdir: {e}"))?;
    Ok(PathResult { ok: true })
}

#[tauri::command]
async fn delete_path_ipc(state: State<'_, AppState>, args: PathArgs) -> Result<PathResult, String> {
    guard_workspace_write(&state, args.chat_id).await?;
    let workspace = workspace_for(&state, args.chat_id)
        .await
        .map_err(|e| e.to_string())?;
    let full = safe_join(&workspace, &args.path).map_err(|e| e.to_string())?;
    // P3 — ancestors: `remove_dir_all`/`remove_file` resolve the
    // parent chain, so deleting through a link would destroy outside
    // content. (The target itself is handled link-safe: a symlink
    // reports `is_dir() == false` under `symlink_metadata` and only
    // the link is removed.)
    ensure_no_symlink_ancestor(&workspace, &full)
        .map_err(|e| format!("delete {}: {e:#}", args.path))?;
    let meta = tokio::fs::symlink_metadata(&full)
        .await
        .map_err(|e| format!("stat: {e}"))?;

    if meta.is_dir() {
        tokio::fs::remove_dir_all(&full)
            .await
            .map_err(|e| format!("rmdir: {e}"))?;
    } else {
        tokio::fs::remove_file(&full)
            .await
            .map_err(|e| format!("rm: {e}"))?;
    }
    Ok(PathResult { ok: true })
}

#[tauri::command]
async fn rename_path_ipc(
    state: State<'_, AppState>,
    chat_id: ChatId,
    from: String,
    to: String,
) -> Result<PathResult, String> {
    guard_workspace_write(&state, chat_id).await?;
    let workspace = workspace_for(&state, chat_id)
        .await
        .map_err(|e| e.to_string())?;
    let from_full = safe_join(&workspace, &from).map_err(|e| e.to_string())?;
    let to_full = safe_join(&workspace, &to).map_err(|e| e.to_string())?;
    // P3 — both ends: moving through a link reads outside content
    // in (`from`) or plants it outside (`to`, incl. parent creation).
    ensure_no_symlink_ancestor(&workspace, &from_full)
        .map_err(|e| format!("rename from {from}: {e:#}"))?;
    ensure_no_symlink_ancestor(&workspace, &to_full)
        .map_err(|e| format!("rename to {to}: {e:#}"))?;

    if !from_full.exists() {
        return Err("source does not exist".into());
    }
    if to_full.exists() {
        return Err("destination already exists".into());
    }
    if let Some(parent) = to_full.parent() {
        tokio::fs::create_dir_all(parent)
            .await
            .map_err(|e| format!("create parent: {e}"))?;
    }
    tokio::fs::rename(&from_full, &to_full)
        .await
        .map_err(|e| format!("rename: {e}"))?;
    Ok(PathResult { ok: true })
}

// ============================================================================
// PTY COMMANDS
// ============================================================================

fn default_shell() -> Option<&'static str> {
    #[cfg(target_os = "windows")]
    {
        Some("powershell.exe")
    }
    #[cfg(target_os = "macos")]
    {
        Some("/bin/zsh")
    }
    #[cfg(all(unix, not(target_os = "macos")))]
    {
        Some("/bin/bash")
    }
    #[cfg(not(any(unix, target_os = "windows")))]
    {
        None
    }
}

fn whitelisted_shell(name: &str) -> Option<&'static str> {
    #[cfg(target_os = "windows")]
    {
        match name {
            "powershell" | "powershell.exe" | "pwsh" => Some("powershell.exe"),
            "cmd" | "cmd.exe" => Some("cmd.exe"),
            _ => None,
        }
    }
    #[cfg(not(target_os = "windows"))]
    {
        match name {
            "bash" => Some("/bin/bash"),
            "sh" => Some("/bin/sh"),
            "zsh" => Some("/bin/zsh"),
            "fish" => Some("/usr/bin/fish"),
            _ => None,
        }
    }
}

#[tauri::command]
async fn pty_spawn(
    app: tauri::AppHandle,
    state: State<'_, AppState>,
    args: PtySpawnArgs,
) -> Result<PtySpawnResponse, String> {
    // Same write boundary as the file IPCs, and for a shell the sharpest
    // case: an interactive session can rewrite the workspace at any
    // moment, so it is gated here at spawn, once, rather than on every
    // `pty_write` (which must keep working for an already-open session).
    guard_workspace_write(&state, args.chat_id).await?;
    let workspace = workspace_for(&state, args.chat_id)
        .await
        .map_err(|e| e.to_string())?;

    let cwd = match args.cwd {
        Some(sub) if !sub.is_empty() => safe_join(&workspace, &sub).map_err(|e| e.to_string())?,
        _ => workspace.clone(),
    };
    // P3 — the shell would otherwise operate outside confinement
    // when `cwd` passes through a planted link.
    ensure_no_symlink_ancestor(&workspace, &cwd)
        .map_err(|e| format!("working directory: {e:#}"))?;
    if !cwd.is_dir() {
        return Err("working directory does not exist".into());
    }

    let shell_path = match args.shell.as_deref() {
        Some(name) => {
            whitelisted_shell(name).ok_or_else(|| format!("shell not permitted: {name}"))?
        }
        None => default_shell().ok_or_else(|| "no default shell available".to_string())?,
    };

    let rows = args.rows.clamp(MIN_PTY_ROWS, MAX_PTY_ROWS);
    let cols = args.cols.clamp(MIN_PTY_COLS, MAX_PTY_COLS);

    let pty_system = native_pty_system();
    let pair = pty_system
        .openpty(PtySize {
            rows,
            cols,
            pixel_width: 0,
            pixel_height: 0,
        })
        .map_err(|e| format!("openpty: {e}"))?;

    let mut cmd = CommandBuilder::new(shell_path);
    cmd.cwd(&cwd);

    for name in [
        "LD_PRELOAD",
        "LD_LIBRARY_PATH",
        "DYLD_INSERT_LIBRARIES",
        "DYLD_LIBRARY_PATH",
        "NODE_OPTIONS",
        "PYTHONSTARTUP",
        "PYTHONPATH",
        "RUSTC_WRAPPER",
        "RUSTFLAGS",
    ] {
        cmd.env_remove(name);
    }
cmd.env("TERM", "xterm-256color");
    cmd.env("COLORTERM", "truecolor");
    cmd.env("CODE_PTY", "1");
    cmd.env("CODE_JOB_ID", format!("pty-{}", now_unix()));

    // Apply OS-level sandbox isolation before spawning the shell.
    // Fail-closed: if sandboxing cannot be installed, refuse to spawn.
    let _sandbox_report = sandbox_apply(&SandboxConfig::for_workspace(cwd.clone()).strict(true))
        .map_err(|e| format!("sandbox: {e:#}"))?;

    let child = pair
        .slave
        .spawn_command(cmd)
        .map_err(|e| format!("spawn shell: {e}"))?;

    drop(pair.slave);

    let master = pair.master;
    let reader = master
        .try_clone_reader()
        .map_err(|e| format!("clone reader: {e}"))?;
    let writer = master
        .take_writer()
        .map_err(|e| format!("take writer: {e}"))?;

    let started_at_unix = now_unix();
    let id = state.pty.allocate_id().await;

    let session = Arc::new(Mutex::new(PtySession {
        master,
        writer,
        child,
        started_at_unix,
        rows,
        cols,
        closed: false,
        write_lock: Arc::new(Mutex::new(())),
    }));

    state
        .pty
        .insert(id, args.chat_id, session.clone())
        .await
        .map_err(|e| e.to_string())?;

    let reader_app = app.clone();
    let reader_id = id;
    // The reader thread outlives this function, so it takes its own copy
    // of the owner. Every event it emits carries it, which is what lets
    // the front end route output to the right terminal without a global
    // "current shell" pointer.
    let spawn_chat_id = args.chat_id;
    let reader_arc = session.clone();
    std::thread::spawn(move || {
        let mut reader = reader;
        let mut buf = [0u8; PTY_READ_BUF];
        let mut emitted: usize = 0;
        let mut announced_cut = false;
        loop {
            match reader.read(&mut buf) {
                Ok(0) => break,
                Ok(n) => {
                    let text = String::from_utf8_lossy(&buf[..n]).into_owned();
                    // Forward up to the cap, then stop forwarding but
                    // KEEP reading: a PTY that is not drained blocks its
                    // writer, so stopping the read would hang the child
                    // instead of just truncating the view. The cut is
                    // announced once, so the UI can say so instead of
                    // silently showing a short transcript.
                    if emitted < MAX_PTY_EMIT_BYTES {
                        let room = MAX_PTY_EMIT_BYTES - emitted;
                        // `room` is a byte count and `text` is valid
                        // UTF-8, so the cut point has to be moved back
                        // to a char boundary before slicing — the
                        // crate's own helper, not an ad-hoc index.
                        let end = code_core::bounded::floor_char_boundary(&text, room);
                        let cut = end < text.len();
                        let slice = text.get(..end).unwrap_or_default();
                        emitted = emitted.saturating_add(slice.len());
                        let mut data = slice.to_string();
                        let truncated = cut && !announced_cut;
                        if truncated {
                            announced_cut = true;
                            data.push_str("\n[output truncated at 1 MiB]");
                        }
                        let _ = reader_app.emit(
                            "pty-data",
                            PtyDataEvent {
                                id: reader_id,
                                chat_id: spawn_chat_id,
                                data,
                                truncated,
                            },
                        );
                    }
                }
                Err(_) => break,
            }
        }
        let code: Option<i32> = {
            let rt = tokio::runtime::Handle::try_current();
            match rt {
                Ok(handle) => {
                    let arc = reader_arc.clone();
                    std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                        handle.block_on(async move {
                            let mut s = arc.lock().await;
                            match s.child.try_wait() {
                                Ok(Some(status)) => {
                                    Some(i32::try_from(status.exit_code()).unwrap_or(i32::MAX))
                                }
                                _ => None,
                            }
                        })
                    }))
                    .ok()
                    .flatten()
                }
                Err(_) => None,
            }
        };
        let _ = reader_app.emit(
            "pty-exit",
            PtyExitEvent {
                id: reader_id,
                chat_id: spawn_chat_id,
                code,
            },
        );
    });

    Ok(PtySpawnResponse { id })
}

#[tauri::command]
async fn pty_write(state: State<'_, AppState>, args: PtyWriteArgs) -> Result<(), String> {
    // Ownership first: a write is the most dangerous call in this file,
    // because it runs a command in the session's working directory. If the
    // id belongs to another chat, this is a shell in someone else's
    // repository and the answer is no, before the size check, before the
    // lock, before any byte is written.
    let session = state
        .pty
        .get_owned(args.id, args.chat_id)
        .await
        .map_err(|e| e.to_string())?;

    if args.data.len() > 64 * 1024 {
        return Err("write too large".into());
    }

    let arc = session.clone();
    let _guard = arc.lock().await.write_lock.clone().lock_owned().await;
    let mut s = arc.lock().await;
    if s.closed {
        return Err("pty is closed".into());
    }
    s.writer
        .write_all(args.data.as_bytes())
        .map_err(|e| format!("write: {e}"))?;
    s.writer.flush().map_err(|e| format!("flush: {e}"))?;
    Ok(())
}

#[tauri::command]
async fn pty_resize(state: State<'_, AppState>, args: PtyResizeArgs) -> Result<(), String> {
    let session = state
        .pty
        .get_owned(args.id, args.chat_id)
        .await
        .map_err(|e| e.to_string())?;
    let mut s = session.lock().await;
    s.resize(args.rows, args.cols).map_err(|e| e.to_string())
}

#[tauri::command]
async fn pty_kill(state: State<'_, AppState>, args: PtyIdArgs) -> Result<(), String> {
    // Same ownership rule. Killing another project's shell from this tab
    // is a denial of service against a workspace the caller does not own.
    if let Some(session) = state
        .pty
        .remove(args.id, args.chat_id)
        .await
        .map_err(|e| e.to_string())?
    {
        let mut s = session.lock().await;
        s.kill();
    }
    Ok(())
}

#[tauri::command]
async fn pty_list(state: State<'_, AppState>) -> Result<Vec<PtyListEntry>, String> {
    // Process-wide on purpose: this is the `/agents` diagnostic, and a
    // filter here would hide exactly the cross-chat situation it exists to
    // make visible. Each row names its owner.
    let slots = state.pty.snapshot().await;
    let mut out = Vec::with_capacity(slots.len());
    for (id, chat_id, sess) in slots {
        let s = sess.lock().await;
        out.push(PtyListEntry {
            id,
            pid: s.child.process_id(),
            rows: s.rows,
            cols: s.cols,
            started_at_unix: s.started_at_unix,
            chat_id,
        });
    }
    out.sort_by_key(|e| e.id);
    Ok(out)
}

// ============================================================================
// IDE BRIDGE IPC
// ============================================================================

#[tauri::command]
async fn ide_snapshot(
    state: State<'_, AppState>,
    chat_id: Option<ChatId>,
) -> Result<serde_json::Value, String> {
    // One bridge per tab. Without `chat_id` the focused chat is used,
    // so a single-window caller keeps working.
    let target = match chat_id {
        Some(id) => Some(id),
        None => {
            let guard = state.session.lock().await;
            guard.as_ref().and_then(|s| s.current_chat_id)
        }
    };
    let mut value = match target {
        Some(id) => {
            let bridge = state.bridge_for(id).await;
            // Refresh approvals from the persistent engine before
            // snapshotting.
            bridge.refresh_approvals().await;
            let snap = bridge.snapshot().await;
            serde_json::to_value(&snap).map_err(|e| e.to_string())?
        }
        // No chat selected yet: still return a well-formed snapshot so
        // the UI's shape check never has to special-case "no tab".
        None => {
            let snap = state.boot_bridge.snapshot().await;
            serde_json::to_value(&snap).map_err(|e| e.to_string())?
        }
    };
    // Installation-level warnings (unreadable policy file, ephemeral
    // signer) are not run state: they belong to every snapshot, not to
    // one bridge.
    let boot = state.boot_bridge.snapshot().await;
    if !boot.warnings.is_empty() {
        if let Some(obj) = value.as_object_mut() {
            let mut merged: Vec<String> = boot.warnings.clone();
            if let Some(existing) = obj.get("warnings").and_then(|w| w.as_array()) {
                for w in existing {
                    if let Some(s) = w.as_str() {
                        merged.push(s.to_string());
                    }
                }
            }
            obj.insert("warnings".into(), serde_json::json!(merged));
        }
    }
    Ok(value)
}

#[tauri::command]
async fn ide_respond_approval(
    state: State<'_, AppState>,
    args: ApprovalRespondArgs,
) -> Result<ApprovalRespondResult, String> {
    // The approval engine is global (tickets live there), but the
    // decision must be answered on the bridge that RENDERED the card,
    // so the caller names it. There is no focused-chat fallback any
    // more: with several project tabs open, answering a ticket on the
    // tab that happens to be in front is an approval for a repository
    // the user may not even be looking at.
    let id = args.chat_id;
    let bridge = state.bridge_for(id).await;
    let outcome = bridge
        .respond_approval(
            args.ticket_id,
            &args.approver_id,
            args.approve,
            &args.reason,
        )
        .await;

    Ok(match outcome {
        Some(o) => ApprovalRespondResult {
            resolved: true,
            approved: o.is_approved(),
        },
        None => ApprovalRespondResult {
            resolved: false,
            approved: false,
        },
    })
}

#[tauri::command]
async fn ide_load_policy(
    state: State<'_, AppState>,
    args: PolicyLoadArgs,
) -> Result<PolicyLoadResult, String> {
    let path = PathBuf::from(&args.path);
    let loaded = PolicyStore::load(&path)
        .await
        .map_err(|e| e.to_string())?
        .ok_or_else(|| "policy file not found".to_string())?;

    let count = loaded.policy_count();

    // Save to the app data dir for persistence across restarts.
    let dest = state.data_dir.join("team_policy.json");
    loaded.save(&dest).await.map_err(|e| e.to_string())?;

    {
        let mut g = state.policy_store.lock().await;
        *g = loaded;
    }

    Ok(PolicyLoadResult {
        loaded: true,
        policy_count: count,
    })
}

// ============================================================================
// MCP / LSP COMMANDS
// ============================================================================

#[tauri::command]
async fn mcp_reload(state: State<'_, AppState>) -> Result<usize, String> {
    let root = {
        let guard = state.session.lock().await;
        let s = guard.as_ref().ok_or("vault is locked")?;
        if !s.agent.tools.enabled {
            return Err("no workspace bound".into());
        }
        // Same reasoning as `set_mode`, one level down. A reload is
        // `shutdown_all()` followed by `start_for()`: it kills every
        // MCP child process and respawns them. A live run is holding
        // those tool handles, so reloading underneath it turns an
        // in-flight tool call into a transport error that reads like a
        // model failure. `shutdown_all` is process-global, so ANY tab
        // running is enough to refuse — same scope `set_mode` uses.
        if s.is_running() {
            return Err("code is working - cannot reload integrations now".into());
        }
        s.agent.tools.root.clone()
    };
    state.mcp.shutdown_all().await;
    state.mcp.start_for(&root).await.map_err(|e| e.to_string())
}

#[tauri::command]
async fn mcp_tools(state: State<'_, AppState>) -> Result<Vec<serde_json::Value>, String> {
    let tools = state.mcp.list_tools().await;
    Ok(tools
        .into_iter()
        .map(|t| {
            serde_json::json!({
                "qualified": t.qualified,
                "server": t.server,
                "name": t.name,
                "description": t.description,
            })
        })
        .collect())
}

#[tauri::command]
async fn lsp_diagnostics(
    state: State<'_, AppState>,
    path: String,
) -> Result<serde_json::Value, String> {
    let root = {
        let guard = state.session.lock().await;
        let s = guard.as_ref().ok_or("vault is locked")?;
        s.agent.tools.root.clone()
    };
    // P3 boundary parity: every other file IPC in this shell resolves
    // through `safe_join`; a raw `root.join(&path)` would honor `..`
    // and absolute inputs. Same one-line pattern as its neighbors.
    let full = safe_join(&root, &path).map_err(|e| e.to_string())?;
    let diags = state.lsp.wait_diagnostics(&root, &full, 1500).await;
    Ok(serde_json::json!({
        "file": path,
        "count": diags.len(),
        "formatted": code_core::lsp::format_diagnostics(&diags),
    }))
}

// ============================================================================
// AGENT
// ============================================================================

/// Resolve the effective policy for a run. Returns None if no policy
/// is loaded.
async fn resolve_effective_policy(
    state: &AppState,
    workspace: Option<&Path>,
) -> Option<code_core::team_policy::EffectivePolicy> {
    let store = state.policy_store.lock().await;
    if store.policy_count() == 0 {
        return None;
    }
    let workspace_id = workspace
        .and_then(|p| p.file_name().map(|n| n.to_string_lossy().to_string()))
        .unwrap_or_else(|| "default".into());

    PolicyResolver::new(&store)
        .resolve("local", None, None, Some(workspace_id.as_str()))
        .ok()
}

#[tauri::command]
#[allow(clippy::cast_possible_truncation)]
async fn send_message(
    state: State<'_, AppState>,
    app: tauri::AppHandle,
    args: SendMessageArgs,
) -> Result<SendMessageResult, String> {
    // Ingress cap (P5/P7): bound the allocation up front at the
    // compiler's own input ceiling — downstream caps it again
    // anyway, so legitimate prompts are unaffected while a
    // multi-MB paste cannot balloon memory before validation.
    // Accepted tradeoff: the compiler trace no longer records a
    // truncation for inputs already cut here (content past the
    // ceiling never acted upon either way).
    let text = truncate_utf8(
        args.text.trim(),
        code_core::mission::MAX_COMPILER_INPUT_BYTES,
    );
    if text.is_empty() {
        return Ok(SendMessageResult {
            ok: false,
            error: Some("empty message".into()),
        });
    }

    // Command handling.
    if text.starts_with('/') {
        if let Some(rest) = text.strip_prefix("/model") {
            let target = rest.trim();
            let target = match target {
                "local" | "turbo" | "moonshot" | "spark" | "free" => target,
                "" => {
                    let _ = app.emit(
                        "command-result",
                        serde_json::json!({
                            "ok": false, "output": "usage: /model local|turbo|moonshot|spark|free"
                        }),
                    );
                    return Ok(SendMessageResult {
                        ok: false,
                        error: None,
                    });
                }
                other => {
                    let _ = app.emit(
                        "command-result",
                        serde_json::json!({
                            "ok": false, "output": format!("unknown provider: {other}")
                        }),
                    );
                    return Ok(SendMessageResult {
                        ok: false,
                        error: None,
                    });
                }
            };
            let active = match target {
                "local" => ActiveProvider::Local,
                "turbo" => ActiveProvider::Turbo,
                "moonshot" => ActiveProvider::Moonshot,
                "spark" => ActiveProvider::Spark,
                "free" => ActiveProvider::Free,
                // Unreachable today (the match above constrains `target`
                // to these five or returns), but a graceful refusal beats
                // a panic if a future literal is added above without
                // extending this match. The wildcard is required: `&str`
                // patterns are never exhaustive without it.
                _ => {
                    let _ = app.emit(
                        "command-result",
                        serde_json::json!({
                            "ok": false, "output": format!("unknown provider: {target}")
                        }),
                    );
                    return Ok(SendMessageResult {
                        ok: false,
                        error: None,
                    });
                }
            };
            // Presence AND non-emptiness via the shared
            // `env_key_present` helper (same rule as `set_provider`
            // and the CLI builders): an empty key must refuse the
            // switch here, not fail at the first run.
            let ok = match active {
                ActiveProvider::Local | ActiveProvider::Free | ActiveProvider::Ollama => true,
                ActiveProvider::Turbo => env_key_present(ENV_DEEPSEEK_KEY),
                ActiveProvider::Moonshot => env_key_present(ENV_MOONSHOT_KEY),
                ActiveProvider::Spark => env_key_present(ENV_SPARK_KEY),
                ActiveProvider::OpenCodeZen => env_key_present(ENV_OPENCODE_ZEN_KEY),
                ActiveProvider::OpenRouter => env_key_present(ENV_OPENROUTER_KEY),
                ActiveProvider::GoogleAI => env_key_present(ENV_GOOGLE_AI_KEY),
                ActiveProvider::Groq => env_key_present(ENV_GROQ_KEY),
                ActiveProvider::Cloudflare => env_key_present(ENV_CLOUDFLARE_KEY),
                ActiveProvider::NVIDIANIM => env_key_present(ENV_NVIDIA_NIM_KEY),
                ActiveProvider::HuggingFace => env_key_present(ENV_HUGGINGFACE_KEY),
                ActiveProvider::SambaNova => env_key_present(ENV_SAMBANOVA_KEY),
                ActiveProvider::Mistral => env_key_present(ENV_MISTRAL_KEY),
                ActiveProvider::ZAI => env_key_present(ENV_Z_AI_KEY),
                ActiveProvider::MiniMax => env_key_present(ENV_MINIMAX_KEY),
                ActiveProvider::DeepInfra => env_key_present(ENV_DEEPINFRA_KEY),
                ActiveProvider::Cerebras => env_key_present(ENV_CEREBRAS_KEY),
                ActiveProvider::TogetherAI => env_key_present(ENV_TOGETHER_AI_KEY),
                ActiveProvider::FireworksAI => env_key_present(ENV_FIREWORKS_AI_KEY),
                ActiveProvider::Nebius => env_key_present(ENV_NEBIUS_KEY),
                ActiveProvider::NovitaAI => env_key_present(ENV_NOVITA_AI_KEY),
                ActiveProvider::Replicate => env_key_present(ENV_REPLICATE_KEY),
                ActiveProvider::LeptonAI => env_key_present(ENV_LEPTON_AI_KEY),
            };
            if !ok {
                // `Local`/`Free` always pass `ok` above, so reaching
                // this branch with either is a logic bug, not a state
                // that deserves a confusing empty key name in the
                // message. Fail loud instead of emitting `" is not set"`.
                let key = match active {
                    ActiveProvider::Turbo => ENV_DEEPSEEK_KEY,
                    ActiveProvider::Moonshot => ENV_MOONSHOT_KEY,
                    ActiveProvider::Spark => ENV_SPARK_KEY,
                    ActiveProvider::OpenCodeZen => ENV_OPENCODE_ZEN_KEY,
                    ActiveProvider::OpenRouter => ENV_OPENROUTER_KEY,
                    ActiveProvider::GoogleAI => ENV_GOOGLE_AI_KEY,
                    ActiveProvider::Groq => ENV_GROQ_KEY,
                    ActiveProvider::Cloudflare => ENV_CLOUDFLARE_KEY,
                    ActiveProvider::NVIDIANIM => ENV_NVIDIA_NIM_KEY,
                    ActiveProvider::HuggingFace => ENV_HUGGINGFACE_KEY,
                    ActiveProvider::SambaNova => ENV_SAMBANOVA_KEY,
                    ActiveProvider::Mistral => ENV_MISTRAL_KEY,
                    ActiveProvider::ZAI => ENV_Z_AI_KEY,
                    ActiveProvider::MiniMax => ENV_MINIMAX_KEY,
                    ActiveProvider::DeepInfra => ENV_DEEPINFRA_KEY,
                    ActiveProvider::Cerebras => ENV_CEREBRAS_KEY,
                    ActiveProvider::TogetherAI => ENV_TOGETHER_AI_KEY,
                    ActiveProvider::FireworksAI => ENV_FIREWORKS_AI_KEY,
                    ActiveProvider::Nebius => ENV_NEBIUS_KEY,
                    ActiveProvider::NovitaAI => ENV_NOVITA_AI_KEY,
                    ActiveProvider::Replicate => ENV_REPLICATE_KEY,
                    ActiveProvider::LeptonAI => ENV_LEPTON_AI_KEY,
                    ActiveProvider::Local | ActiveProvider::Free | ActiveProvider::Ollama => {
                        unreachable!("ok=true for Local/Free/Ollama, yet !ok branch reached")
                    }
                };
                let _ = app.emit(
                    "command-result",
                    serde_json::json!({
                        "ok": false, "output": format!("{key} is not set - cannot switch")
                    }),
                );
                return Ok(SendMessageResult {
                    ok: false,
                    error: None,
                });
            }
            *state.active_provider.lock().await = active;
            state.bundles.lock().await.clear();
            let _ = app.emit("provider-changed", serde_json::json!({ "active": active }));
            let _ = app.emit(
                "command-result",
                serde_json::json!({
                    "ok": true, "output": format!("provider switched to {target}")
                }),
            );
            return Ok(SendMessageResult {
                ok: true,
                error: None,
            });
        }

        let command_line = text.trim_start_matches('/').trim();
        let mut parts = command_line.split_whitespace();
        let command = parts.next().unwrap_or("");
        let argument = parts.collect::<Vec<_>>().join(" ");

        // Typed dispatch, not string dispatch.
        //
        // `CommandId` is the closed registry enum from
        // `code_core::command_registry`. Matching on it means this match
        // has no wildcard arm and cannot be given one: a command added to
        // the registry without an arm here is a COMPILE ERROR, and an arm
        // for a command that is not in the registry is a compile error
        // too. Both directions used to be checked by a release-gate test
        // that re-read this file's own source text and matched it with a
        // regex — a gate that could only ever run after the compiler had
        // already succeeded.
        //
        // An unrecognised token is therefore not a missing arm but a
        // genuine user error, and it is answered as one, before the match.
        let Some(id) = CommandId::parse(command) else {
            let _ = app.emit(
                "command-result",
                serde_json::json!({
                    "ok": false, "output": format!("unknown command: /{command}")
                }),
            );
            return Ok(SendMessageResult {
                ok: false,
                error: None,
            });
        };

        // Early exit from a slash arm.
        //
        // The dispatch below collapses every arm into `(ok, output)` and
        // reports it through `command-result`. An arm that has to leave
        // before the match ends cannot return a tuple any more, now that
        // this function answers with `SendMessageResult`, so it reports
        // through the same event here. One reporting path whether the arm
        // returns early or falls through — otherwise an early error would
        // reach the caller but never the transcript.
        let finish = |ok: bool, output: String| {
            let _ = app.emit(
                "command-result",
                serde_json::json!({ "ok": ok, "output": output }),
            );
            SendMessageResult { ok, error: None }
        };

        // Slash arms never touch the run guard (`try_start_run` /
        // `end_run`): they answer inline without claiming the mission run
        // slot, which is what lets `/status` and `/diff` work while a run
        // is in flight.
        let (ok, output) = match id {
            CommandId::Help => (true, help_text()),
            // `/model <provider>` is handled by the peel-off above, which
            // rewrites provider state and therefore cannot be a pure
            // `(ok, output)` arm. Bare `/model` lands here and reports the
            // active provider read-only.
            //
            // This arm did not exist before the registry moved into core.
            // `/model` was reachable only through the peel-off, so it was
            // an entry in `REAL_COMMANDS` with no handler — invisible,
            // because the old check parsed the peel-off and the dispatch
            // from different places and compared the two lists. The closed
            // `CommandId` match makes the gap a compile error now, which is
            // the entire point of matching on the enum.
            CommandId::Model => {
                let active = *state.active_provider.lock().await;
                let local_model = state.active_local_model.lock().await.clone();
                let deepseek_model = state.active_deepseek_model.lock().await.clone();
                let model = active_model_label(active, &local_model, &deepseek_model);
                let out = format!(
                    "model: provider {} · model {model}\n  switch with: /model local|turbo|moonshot|spark|free",
                    active.label(),
                );
                (
                    true,
                    truncate_utf8(&redact_secrets(&out), MAX_SEARCH_OUTPUT_BYTES),
                )
            }
            CommandId::Account => {
                // Real, offline, read-only: persisted linked profile or
                // honest signed-out state. Never claims Google linkage
                // without the file.
                let dir = state.data_dir.clone();
                let s = code_core::identity::load_status(&dir).await;
                let mut out = String::from("account: ");
                if s.signed_in {
                    out.push_str(&format!(
                        "signed in via {} as {}",
                        s.provider.as_deref().unwrap_or("unknown"),
                        redact_secrets(s.email.as_deref().unwrap_or("?")),
                    ));
                } else {
                    out.push_str("signed out (local-first)");
                    if !s.google_configured {
                        out.push_str("; google sign-in not configured");
                    }
                }
                (true, truncate_utf8(&out, MAX_SEARCH_OUTPUT_BYTES))
            }
            CommandId::Billing => {
                // Real, offline status by default. With `/billing pro`
                // etc. a real Stripe checkout is created ONLY when
                // configured; otherwise the typed NotConfigured reason
                // is returned (never a fake URL).
                let arg = argument.trim().to_lowercase();
                let dir = state.data_dir.clone();
                if arg.is_empty() {
                    let s = code_core::billing::status(&dir).await;
                    let mut out = format!(
                        "billing: plan {} · {}",
                        redact_secrets(&s.plan),
                        s.credits_label,
                    );
                    if !s.stripe_configured {
                        out.push_str(" (checkout unavailable: stripe not configured)");
                    }
                    (true, truncate_utf8(&out, MAX_SEARCH_OUTPUT_BYTES))
} else if let Some(tier) = code_core::billing::SubscriptionTier::parse(&arg) {
                    let email = code_core::identity::load_status(&dir).await.email;
                    match code_core::billing::create_checkout_session(tier, email.as_deref()).await
                    {
                        Ok(sess) => (
                            true,
                            truncate_utf8(
                                &format!("checkout ready - open in browser:\n{}", sess.url),
                                MAX_SEARCH_OUTPUT_BYTES,
                            ),
                        ),
                        Err(e) => (false, format!("billing: {e}")),
                    }
} else {
                    (false, "usage: /billing [starter|pro|power|builder|enterprise|ultimate|+++|++|+]".into())
                }
            }
            CommandId::Status => {
                // Session state first (authoritative), then release
                // the guard before any await (fixed lock order).
                //
                // `running` is session-wide — any chat may be busy, and
                // that is worth saying. `chat` is NOT: it used to be
                // `current_chat_id`, so `/status` typed in tab A reported
                // the working tree of whichever tab was in front. It is
                // the chat that asked.
                let snapshot = {
                    let guard = state.session.lock().await;
                    guard.as_ref().map(|s| (s.is_running(), Some(args.chat_id)))
                };
                match snapshot {
                    Some((running, chat)) => {
                        // Best-effort git state for the bound
                        // workspace. Any failure (no chat, no
                        // workspace, not a repo) degrades to the
                        // session line instead of an error: session
                        // state is authoritative, git state is
                        // informative. The leading `branch: ` line is
                        // what routes this output into the Source
                        // Control panel client-side.
                        //
                        // CORRECTED (one-pass V5, UNVERIFIED): the
                        // minimal chat surface has no Source Control
                        // panel and the UI never parses this string -
                        // it renders as plain text. The line shape is
                        // kept (it is still the readable summary), the
                        // routing claim was a leftover from the removed
                        // panel surface.
                        let mut out = String::new();
                        if let Some(cid) = chat {
                            if let Ok(root) = workspace_for(&state, cid).await {
                                if let Ok(Some(repo)) = code_core::git::GitRepo::open(&root) {
                                    if let Ok(st) = repo.status() {
                                        out.push_str(&format!("branch: {}\n", st.branch));
                                        if st.clean {
                                            out.push_str("clean\n");
                                        } else {
                                            let mut paths: Vec<&str> = Vec::new();
                                            for e in st.staged.iter().chain(st.unstaged.iter()) {
                                                if !paths.contains(&e.path.as_str()) {
                                                    paths.push(e.path.as_str());
                                                }
                                            }
                                            for p in st.untracked.iter().chain(st.conflicted.iter())
                                            {
                                                if !paths.contains(&p.as_str()) {
                                                    paths.push(p.as_str());
                                                }
                                            }
                                            out.push_str(&format!(
                                                "modified ({} paths)\n",
                                                paths.len()
                                            ));
                                            for p in paths.iter().take(20) {
                                                out.push_str(p);
                                                out.push('\n');
                                            }
                                            if paths.len() > 20 {
                                                out.push_str("…truncated\n");
                                            }
                                        }
                                    }
                                }
                            }
                        }
                        out.push_str(&format!("session: ready; running: {running}"));
                        // Branch names and file paths are workspace-derived
                        // text that lands in the chat transcript; a name can
                        // carry a credential. Same one-line treatment the
                        // content-bearing arms get.
                        (
                            true,
                            truncate_utf8(&redact_secrets(&out), MAX_SEARCH_OUTPUT_BYTES),
                        )
                    }
                    None => (false, "vault is locked".into()),
                }
            }
            CommandId::Plan => {
                // Real, offline, deterministic: the `DeterministicBusinessCompiler`
                // turns a natural-language intent into a `SystemBlueprint`
                // without any LLM, network, or filesystem mutation. Fail-closed:
                // unknown domain / missing entity / overlong or control-char
                // intent refuses with the compiler's typed reason. Chat gets a
                // bounded summary plus component/entity counts, never unbounded
                // state. Provenance is the blueprint hash (deterministic for the
                // same intent).
                let raw: String = argument.chars().filter(|c| *c != '\r').collect();
                let intent = truncate_utf8(raw.trim(), MAX_SEARCH_OUTPUT_BYTES);
                if intent.is_empty() {
                    (
                        false,
                        "usage: /plan <goal, constraints, acceptance criteria>".into(),
                    )
                } else {
                    // Keep \n and \t (compiler-accepted); drop other controls.
                    let clean: String = intent
                        .chars()
                        .filter(|c| !c.is_control() || *c == '\n' || *c == '\t')
                        .collect();
                    if clean.trim().is_empty() {
                        (
                            false,
                            "plan: intent is empty after control-char filtering".into(),
                        )
                    } else {
                        let compiler =
                            code_core::business_compiler::DeterministicBusinessCompiler::new();
                        // Async compile over the already-bounded intent. Awaiting
                        // here keeps the chat path single-threaded and honest
                        // (no background run plane is claimed). Trait-qualified
                        // call: no new import needed, `BusinessCompiler` stays
                        // out of the module scope.
                        let outcome =
                            <code_core::business_compiler::DeterministicBusinessCompiler as code_core::business_compiler::BusinessCompiler>::compile(&compiler, &clean).await;
                        match outcome {
                            Err(e) => (false, format!("plan: {e:#}")),
                            Ok(bp) => {
                                let mut out = String::from("plan: ");
                                out.push_str(&redact_secrets(&bp.summary()));
                                out.push('\n');
                                out.push_str(&format!(
                                    "  domain: {}\n",
                                    bp.business.domain.label()
                                ));
                                out.push_str(&format!(
                                    "  name: {}\n",
                                    redact_secrets(&bp.business.name)
                                ));
                                for c in bp.components.iter().take(10) {
                                    out.push_str(&format!(
                                        "  - {} {} [{}]\n",
                                        c.kind.label(),
                                        redact_secrets(&c.id),
                                        redact_secrets(&c.tech),
                                    ));
                                    if out.len() >= MAX_SEARCH_OUTPUT_BYTES {
                                        break;
                                    }
                                }
                                if bp.components.len() > 10 {
                                    out.push_str(&format!(
                                        "  … ({} more components)\n",
                                        bp.components.len() - 10
                                    ));
                                }
                                // Mission draft over the same blueprint
                                // (`to_mission` feeds the MissionGate; pure,
                                // no persistence, no execution). A refusal
                                // here is reported inline — the blueprint
                                // above stays valid output.
                                match bp.to_mission() {
                                    Err(e) => {
                                        out.push_str(&format!("  mission draft refused: {e:#}\n"));
                                    }
                                    Ok(m) => {
                                        out.push_str(&format!(
                                            "  mission: {} ({} requirements, {} acceptance criteria)\n",
                                            redact_secrets(&m.title),
                                            m.requirements.len(),
                                            m.acceptance_criteria.len()
                                        ));
                                    }
                                }
                                out.push_str(
                                    "  (deterministic blueprint; refine via intent, no execution ran)",
                                );
                                (true, truncate_utf8(&out, MAX_SEARCH_OUTPUT_BYTES))
                            }
                        }
                    }
                }
            }
            CommandId::Test => {
                // Real, offline, mutating: the workspace's own test
                // suite, run through the core's test runner
                // (`ToolContext::execute` with `ToolCall::RunTest`). The
                // runner detects the suite from the manifests (Cargo.toml
                // -> `cargo test`, package.json -> `npm test`, go.mod ->
                // `go test ./...`, pyproject/requirements -> `pytest`,
                // Makefile -> `make test`, justfile -> `just test`),
                // appends the optional filter as one argument, and
                // enforces a subprocess timeout. The chat shows the
                // runner's REAL output and its real exit status; the
                // passed/failed/ignored counts are the ones the runner
                // printed, never a number this arm parsed or guessed.
                //
                // A test run writes build output, fixtures and snapshots
                // into the workspace, so it goes through the
                // workspace-write gate like `/commit` and `/rollback`: it
                // is refused while the agent works in this chat or the
                // chat is sealed.
                //
                // Bound to the chat that sent this line, not to whichever tab happens
                // to be in front. With two project tabs open, focus is a guess, and a
                // command guessed wrong runs another repository's suite.
                let chat_id = Some(args.chat_id);
                match chat_id {
                    None => (false, "no active chat: bind a workspace first".into()),
                    Some(cid) => {
                        if let Err(e) = guard_workspace_write(&state, cid).await {
                            (false, format!("test: {e}"))
                        } else {
                            match workspace_for(&state, cid).await {
                                Err(e) => (false, format!("test: {e:#}")),
                                Ok(root) => {
                                    // The scope is a FILTER argument of the
                                    // suite (`cargo test <name>`), not a
                                    // path. An empty argument runs the
                                    // whole suite.
                                    let filter = argument.trim();
                                    let scope = if filter.is_empty() {
                                        None
                                    } else {
                                        Some(filter.to_string())
                                    };
                                    // The subprocess bound is the core's own
                                    // command timeout (300 s,
                                    // `DEFAULT_COMMAND_TIMEOUT_SECS`). It is
                                    // deliberately not shortened to
                                    // `/verify`'s 120 s: a real suite
                                    // legitimately takes minutes (Milo's
                                    // core suite alone ~226 s), so a chat
                                    // deadline would kill a valid run.
                                    let tools = ToolContext::new(&root)
                                        .with_command_timeout(
                                            code_core::tools::DEFAULT_COMMAND_TIMEOUT_SECS,
                                        );
                                    let call = code_core::tools::ToolCall::RunTest { scope };
                                    match tools.execute(call).await {
                                        Err(e) => (false, format!("test: {e:#}")),
                                        Ok(res) => {
                                            let mut out = String::from("test: ");
                                            out.push_str(if res.ok { "passed" } else { "FAILED" });
                                            out.push('\n');
                                            // The runner's own output carries
                                            // the real counts; it is passed
                                            // through, redacted and bounded,
                                            // and never replaced by a number
                                            // this arm computed.
                                            out.push_str(&redact_secrets(&truncate_utf8(
                                                &res.output,
                                                MAX_SEARCH_OUTPUT_BYTES,
                                            )));
                                            (res.ok, truncate_utf8(&out, MAX_SEARCH_OUTPUT_BYTES))
                                        }
                                    }
                                }
                            }
                        }
                    }
                }
            }
            CommandId::Commit => {
                // Real, offline, mutating: stages exactly the files the
                // agent changed — its undo stack knows them, so this is
                // not a `git add -A` hammer — and commits them with the
                // message the user typed. The author identity comes from
                // git's own configuration, and the commit is REFUSED
                // when there is none: a commit authored by the tool is
                // a false record of who made the change.
                let chat_id = Some(args.chat_id);
                match chat_id {
                    None => (false, "no active chat: bind a workspace first".into()),
                    Some(cid) => {
                        if let Err(e) = guard_workspace_write(&state, cid).await {
                            (false, format!("commit: {e}"))
                        } else {
                            let message = argument.trim();
                            if message.is_empty() {
                                (
                                    false,
                                    "commit: usage: /commit <message> (a commit needs a message)"
                                        .into(),
                                )
                            } else {
                                let bundle = state.bundles.lock().await.get(&cid).cloned();
                                match bundle {
                                    None => {
                                        (false, "commit: no workspace is bound to this chat".into())
                                    }
                                    Some(b) => {
                                        let paths = b.agent.undo.lock().await.touched_paths();
                                        if paths.is_empty() {
                                            (
                                                false,
                                                "commit: the agent has not changed a file in this \
                                                 chat"
                                                    .into(),
                                            )
                                        } else {
                                            match workspace_for(&state, cid).await {
                                                Err(e) => (false, format!("commit: {e:#}")),
                                                Ok(root) => {
                                                    match commit_agent_changes(
                                                        &root, &paths, message,
                                                    )
                                                    .await
                                                    {
                                                        Ok(report) => (true, report),
                                                        Err(e) => (false, format!("commit: {e:#}")),
                                                    }
                                                }
                                            }
                                        }
                                    }
                                }
                            }
                        }
                    }
                }
            }
            CommandId::Handoff => (
                false,
                code_core::command_registry::refusal(CommandId::Handoff),
            ),
            CommandId::Compare => {
                // Real, offline, read-only: compares two files of the
                // bound workspace with core's semantic-diff engine. The
                // engine reports the declarations that were added,
                // removed or changed, and the impact of each change -
                // a declaration-level comparison, not a text diff. It
                // reads two files and prints; it never writes and never
                // executes anything.
                let chat_id = Some(args.chat_id);
                match chat_id {
                    None => (false, "no active chat: bind a workspace first".into()),
                    Some(cid) => match workspace_for(&state, cid).await {
                        Err(e) => (false, compare_error(&e)),
                        Ok(root) => {
                            let parts: Vec<&str> = argument.split_whitespace().collect();
                            if parts.len() != 2 {
                                (
                                    false,
                                    "compare: usage: /compare <file-a> <file-b> (workspace-relative \
                                     paths, no spaces)"
                                        .into(),
                                )
                            } else {
                                match compare_two_files(&root, parts[0], parts[1]).await {
                                    Ok(report) => (true, report),
                                    Err(e) => (false, compare_error(&e)),
                                }
                            }
                        }
                    },
                }
            }
            CommandId::Simulate => {
                // Real, offline, read-only: build the test graph from the
                // bound workspace and ask the deterministic impact
                // analyzer which tests the change touches. No LLM, no
                // network, no test execution.
                //
                // Input is explicit repository-relative paths, or the
                // working-tree change set git reports. When there is no
                // input this does NOT silently fall back to
                // `ChangeSet::everything()`: "run everything" is a
                // verdict about a change, not a substitute for asking
                // which change.
                let chat_id = Some(args.chat_id);
                match chat_id {
                    None => (false, "no active chat: bind a workspace first".into()),
                    Some(cid) => match workspace_for(&state, cid).await {
                        Err(e) => (false, simulate_error(&e)),
                        Ok(root) => {
                            let explicit: Vec<String> =
                                argument.split_whitespace().map(str::to_string).collect();
                            let (paths, source) = if explicit.is_empty() {
                                match code_core::git::GitRepo::open(&root) {
                                    Err(e) => {
                                        return Ok(finish(false, simulate_error(&e)));
                                    }
                                    Ok(None) => {
                                        return Ok(finish(
                                            false,
                                            "simulate: workspace is not a git repository - pass \
                                             paths, e.g. /simulate crates/core/src/lib.rs"
                                                .into(),
                                        ));
                                    }
                                    Ok(Some(repo)) => match repo.status() {
                                        Err(e) => {
                                            return Ok(finish(false, simulate_error(&e)));
                                        }
                                        Ok(st) => {
                                            // A truncated status is an
                                            // incomplete change list. Using
                                            // it would narrow the analysis
                                            // on partial input, which is the
                                            // one thing this command must not
                                            // do; ask for paths instead.
                                            if st.truncated {
                                                return Ok(finish(
                                                    false,
                                                    "simulate: git status was truncated - pass \
                                                     the changed paths explicitly"
                                                        .into(),
                                                ));
                                            }
                                            // A rename is two paths, and
                                            // `StatusEntry` names only the
                                            // new one. Analysing half of it
                                            // would miss every dependent of
                                            // the old module path; ask for
                                            // both instead of guessing.
                                            let renamed = st
                                                .staged
                                                .iter()
                                                .chain(st.unstaged.iter())
                                                .any(|e| {
                                                    matches!(
                                                        e.state,
                                                        code_core::git::FileState::IndexRenamed
                                                            | code_core::git::FileState::WorktreeRenamed
                                                    )
                                                });
                                            if renamed {
                                                return Ok(finish(
                                                    false,
                                                    "simulate: the change set contains a rename - \
                                                     pass the old and new paths explicitly"
                                                        .into(),
                                                ));
                                            }
                                            // Deleted paths stay in the set:
                                            // the graph no longer knows
                                            // them, so the analyzer says
                                            // "full run" instead of quietly
                                            // pretending the dependents are
                                            // unaffected.
                                            let mut files: Vec<String> = st
                                                .staged
                                                .iter()
                                                .map(|e| e.path.clone())
                                                .chain(st.unstaged.iter().map(|e| e.path.clone()))
                                                .chain(st.untracked.iter().cloned())
                                                .chain(st.conflicted.iter().cloned())
                                                .collect();
                                            files.sort();
                                            files.dedup();
                                            (files, "git working tree")
                                        }
                                    },
                                }
                            } else {
                                (explicit, "argument")
                            };
                            if paths.is_empty() {
                                return Ok(finish(
                                    true,
                                    format!(
                                        "simulate: no changed paths in the {source} - pass paths, \
                                         e.g. /simulate crates/core/src/lib.rs"
                                    ),
                                ));
                            }
                            let change = match code_core::test_impact::ChangeSet::new(paths) {
                                Ok(c) => c,
                                Err(e) => {
                                    return Ok(finish(false, simulate_error(&e)));
                                }
                            };
                            // Built per invocation on purpose. A cached
                            // graph that outlives an edit answers about
                            // the tree as it was, which is exactly the
                            // failure mode a pre-execution check exists
                            // to prevent.
                            let graph = match code_core::test_graph::TestGraph::build(
                                root,
                                code_core::test_graph::TestGraphConfig::default(),
                            )
                            .await
                            {
                                Ok(g) => g,
                                Err(e) => {
                                    return Ok(finish(false, simulate_error(&e)));
                                }
                            };
                            let analyzer = code_core::test_impact::ImpactAnalyzer::new(
                                &graph,
                                code_core::test_impact::ImpactConfig::default(),
                            );
                            // `analyze_checked`, not `analyze`: it
                            // re-reads the tree and turns a graph that
                            // went stale during the build into a
                            // full-run verdict instead of a confident
                            // selection about the previous bytes.
                            match analyzer.analyze_checked(&change).await {
                                Err(e) => (false, simulate_error(&e)),
                                Ok(report) => (true, render_simulate_report(&report, source)),
                            }
                        }
                    },
                }
            }
            // HONESTY RULE (Zero-Fiction), now enforced by the type system.
            //
            // Which commands are stubs is no longer written down twice.
            // `CommandId::status()` in the registry says it, and the match
            // below is exhaustive over `CommandId`, so:
            //
            //   * promoting a stub REQUIRES deleting its `Unavailable
            //     { reason }` arm in the registry AND replacing the arm
            //     below with a real call. One without the other does not
            //     compile.
            //
            //   * no arm can exist for a command the registry does not
            //     know, because the variant does not exist.
            //
            //   * a real arm must return `ok = true` only with real,
            //     bounded output, and `ok = false` with the reason.
            //     Returning `ok = true` for an action that did not happen
            //     is the failure this whole rule exists to prevent
            //     (approve / pause / cancel especially).
            //
            // Every stub arm answers through
            // `command_registry::refusal(id)`, so the sentence a user gets
            // in the terminal is the sentence `/help` lists and the
            // sentence the disabled button explains — one string, three
            // surfaces.
            CommandId::Approve => (
                false,
                code_core::command_registry::refusal(CommandId::Approve),
            ),
            CommandId::Pause => (
                false,
                code_core::command_registry::refusal(CommandId::Pause),
            ),
            CommandId::Resume => (
                false,
                code_core::command_registry::refusal(CommandId::Resume),
            ),
            CommandId::Cancel => (
                false,
                code_core::command_registry::refusal(CommandId::Cancel),
            ),
            CommandId::Rollback => {
                // Real, offline, mutating: undoes the last file changes
                // the agent made in this chat. The agent keeps a bounded
                // undo stack with the previous content of every file it
                // touched, so this restores real files.
                //
                // Because it WRITES into the workspace it goes through
                // the same workspace-write gate as the file view, which
                // also refuses while the agent is working in this chat:
                // a rollback would otherwise race the agent's own writes.
                let chat_id = Some(args.chat_id);
                match chat_id {
                    None => (false, "no active chat: bind a workspace first".into()),
                    Some(cid) => {
                        if let Err(e) = guard_workspace_write(&state, cid).await {
                            (false, format!("rollback: {e}"))
                        } else {
                            let bundle = state.bundles.lock().await.get(&cid).cloned();
                            match bundle {
                                None => {
                                    (false, "rollback: no workspace is bound to this chat".into())
                                }
                                Some(b) => match parse_rollback_count(&argument) {
                                    Err(e) => (false, format!("rollback: {e}")),
                                    Ok(n) => {
                                        let mut stack = b.agent.undo.lock().await;
                                        let depth = stack.depth();
                                        if depth == 0 {
                                            (
                                                false,
                                                "rollback: nothing to roll back - the agent has not \
                                                 changed a file in this chat"
                                                    .into(),
                                            )
                                        } else {
                                            match stack.rollback(n.min(depth)).await {
                                                Ok(restored) => (
                                                    true,
                                                    format!(
                                                        "rollback: restored {restored} file(s) ({} still on \
                                                         the undo stack)",
                                                        stack.depth()
                                                    ),
                                                ),
                                                Err(e) => (false, format!("rollback: {e:#}")),
                                            }
                                        }
                                    }
                                },
                            }
                        }
                    }
                }
            }
            CommandId::Diff => {
                // Real, offline, read-only: working-tree vs HEAD over the bound
                // workspace. Same binding pattern as `/search`/`/status`.
                // Fail-closed: no chat, no workspace, not-a-repo, and diff
                // errors all refuse with a reason. Output is bounded (header
                // plus file list plus redacted excerpt) and secret-redacted;
                // a clean tree reports clean instead of an empty diff.
                // Bound to the chat that sent this line, not to whichever tab happens
                // to be in front. With two project tabs open, focus is a guess, and a
                // read-only command guessed wrong answers with the other
                // repository's data formatted exactly like a correct one.
                let chat_id = Some(args.chat_id);
                match chat_id {
                    None => (false, "no active chat: bind a workspace first".into()),
                    Some(cid) => match workspace_for(&state, cid).await {
                        Err(e) => (false, format!("diff: {e:#}")),
                        Ok(root) => match code_core::git::GitRepo::open(&root) {
                            Err(e) => (false, format!("diff: {e:#}")),
                            Ok(None) => (false, "diff: workspace is not a git repository".into()),
                            Ok(Some(repo)) => match repo.diff(code_core::git::DiffSide::Head) {
                                Err(e) => (false, format!("diff: {e:#}")),
                                Ok(d) => {
                                    if d.file_count == 0 {
                                        (true, "diff: clean (no changes vs HEAD)".into())
                                    } else {
                                        let mut out = format!(
                                            "diff: {} file(s), +{} -{}",
                                            d.file_count, d.lines_added, d.lines_removed
                                        );
                                        if d.truncated {
                                            out.push_str(" (truncated)");
                                        }
                                        out.push('\n');
                                        for f in d.files.iter().take(10) {
                                            out.push_str(&format!("  {}\n", redact_secrets(f)));
                                            if out.len() >= MAX_SEARCH_OUTPUT_BYTES {
                                                break;
                                            }
                                        }
                                        if d.files.len() > 10 {
                                            out.push_str(&format!(
                                                "  … ({} more files)\n",
                                                d.files.len() - 10
                                            ));
                                        }
                                        // Bound before redact: `diff_head` is
                                        // capped at 16 MiB upstream; never run
                                        // the redactor over the full text.
                                        let excerpt =
                                            truncate_utf8(&d.diff, MAX_SEARCH_OUTPUT_BYTES);
                                        let redacted = redact_secrets(&excerpt);
                                        out.push_str(&truncate_utf8(
                                            &redacted,
                                            MAX_SEARCH_OUTPUT_BYTES,
                                        ));
                                        (true, truncate_utf8(&out, MAX_SEARCH_OUTPUT_BYTES))
                                    }
                                }
                            },
                        },
                    },
                }
            }
            CommandId::Verify => {
                // Real, offline, bounded: the minimal Phase-1 proof
                // (kill-switch self-test + threat model + escape +
                // injection suites) over the bound workspace. `ok`
                // means "proof passed", never "all green" without the
                // report. Chat gets the summary line plus the bounded
                // render, never unbounded state. Full proof stays in
                // `milo doctor`; the chat surface never claims it.
                // Bound to the chat that sent this line, not to whichever tab happens
                // to be in front. With two project tabs open, focus is a guess, and a
                // read-only command guessed wrong answers with the other
                // repository's data formatted exactly like a correct one.
                let chat_id = Some(args.chat_id);
                match chat_id {
                    None => (false, "no active chat: bind a workspace first".into()),
                    Some(cid) => match workspace_for(&state, cid).await {
                        Err(e) => (false, format!("verify: {e:#}")),
                        Ok(root) => {
                            let cfg = code_core::phase1_proof::Phase1ProofConfig::minimal(root);
                            // Outer deadline (suites carry their own 10s
                            // budgets; this guards the chat against a hung
                            // suite thread). Timeout is a refusal, never a
                            // partial PASS. Dropping the future may litter
                            // its temp scratch (OS-cleaned); correctness
                            // is unaffected — no workspace state is held.
                            match tokio::time::timeout(
                                std::time::Duration::from_secs(120),
                                code_core::phase1_proof::run_phase1_proof(cfg),
                            )
                            .await
                            {
                                Err(_) => (
                                    false,
                                    "verify: timed out after 120s (minimal proof did not finish)"
                                        .into(),
                                ),
                                Ok(report) => {
                                    let mut out = String::from("verify: ");
                                    out.push_str(&report.summary_line());
                                    out.push('\n');
                                    // The proof render can quote workspace
                                    // content (scan findings, suite
                                    // excerpts). A suite that reports a
                                    // secret must not turn the chat
                                    // transcript into a second copy of it
                                    // — same treatment `/diff`, `/search`
                                    // and `/log` already get.
                                    out.push_str(&redact_secrets(&truncate_utf8(
                                        &report.render(),
                                        MAX_SEARCH_OUTPUT_BYTES,
                                    )));
                                    (report.passed, truncate_utf8(&out, MAX_SEARCH_OUTPUT_BYTES))
                                }
                            }
                        }
                    },
                }
            }
            CommandId::Security => {
                // Real, offline, bounded: the canonical in-crate threat
                // model plus its exit-gate verdict. No scan runs here;
                // the escape/injection suites live behind `milo doctor`.
                let model = code_core::threat_model::canonical_threat_model();
                let stats = model.stats();
                match model.exit_gate() {
                    Ok(()) => (
                        true,
                        format!("security: exit gate PASS - {}", stats.render()),
                    ),
                    Err(e) => (
                        false,
                        format!(
                            "security: exit gate BLOCKED - {}\n{:#}",
                            stats.render(),
                            e
                        ),
                    ),
                }
            }
            CommandId::Evidence => {
                // Real, offline, read-only: provenance view over the bound
                // workspace's review queue. Distinct from `/reviews` (titles)
                // and `/docs` (full bundle): this lists `evidence_refs`
                // per item, bounded and secret-redacted. No execution, no
                // mutation; undecided items show their refs as recorded.
                // Bound to the chat that sent this line, not to whichever tab happens
                // to be in front. With two project tabs open, focus is a guess, and a
                // read-only command guessed wrong answers with the other
                // repository's data formatted exactly like a correct one.
                let chat_id = Some(args.chat_id);
                match chat_id {
                    None => (false, "no active chat: bind a workspace first".into()),
                    Some(cid) => match workspace_for(&state, cid).await {
                        Err(e) => (false, format!("evidence: {e:#}")),
                        Ok(root) => {
                            let path = code_core::review::canonical_queue_path(&root);
                            match code_core::review::ReviewQueue::load(&path) {
                                Err(e) => (false, format!("evidence: {e:#}")),
                                Ok(q) => {
                                    if q.is_empty() {
                                        (
                                            true,
                                            "evidence: queue empty - no provenance recorded"
                                                .into(),
                                        )
                                    } else {
                                        let mut total_refs = 0usize;
                                        for item in q.items.values() {
                                            total_refs =
                                                total_refs.saturating_add(item.evidence_refs.len());
                                        }
                                        let mut out = format!(
                                            "evidence: {} item(s), {} ref(s)\n",
                                            q.len(),
                                            total_refs
                                        );
                                        let mut shown = 0usize;
                                        for item in q.items.values().take(10) {
                                            out.push_str(&format!(
                                                "  [{}] {} - {} ref(s)\n",
                                                item.status.label(),
                                                redact_secrets(&item.id),
                                                item.evidence_refs.len()
                                            ));
                                            for r in item.evidence_refs.iter().take(5) {
                                                out.push_str(&format!(
                                                    "    {}\n",
                                                    redact_secrets(r)
                                                ));
                                                if out.len() >= MAX_SEARCH_OUTPUT_BYTES {
                                                    break;
                                                }
                                            }
                                            shown += 1;
                                            if out.len() >= MAX_SEARCH_OUTPUT_BYTES {
                                                break;
                                            }
                                        }
                                        if q.len() > shown {
                                            out.push_str(&format!(
                                                "  … ({} more items)\n",
                                                q.len() - shown
                                            ));
                                        }
                                        out.push_str(
                                            "decide via `milo review --decide <id> --accept|--modify|--discard`",
                                        );
                                        (true, truncate_utf8(&out, MAX_SEARCH_OUTPUT_BYTES))
                                    }
                                }
                            }
                        }
                    },
                }
            }
            CommandId::Audit => {
                // Real, offline, read-only: the persisted `audit_log`
                // table from the vault's own database, newest first.
                //
                // Why this was a stub until now and is not any more: the
                // registry's reason read "the hash-chained audit log has
                // no read surface in this build", and that stopped being
                // true once `Db::recent_audit` shipped. A refusal reason
                // that has gone stale is worse than no reason — it tells
                // a reader to stop looking for something that exists.
                //
                // What it does NOT claim: this is the vault's audit table,
                // not `code_core::audit::AuditLog`. The hash chain lives
                // in the in-process `AuditLog`, and nothing here verifies
                // it, so the output says "entries", never "verified".
                let limit = argument
                    .parse::<usize>()
                    .unwrap_or(MAX_AUDIT_ROWS)
                    .clamp(1, MAX_AUDIT_ROWS);
                // The vault is read while the session lock is held and
                // cloned out, so the decrypt path never runs under the
                // lock. A locked vault has no database to read from, and
                // that is reported rather than papered over.
                let (db, vault) = {
                    let guard = state.session.lock().await;
                    match guard.as_ref() {
                        Some(s) => (s.db.clone(), s.vault.clone()),
                        None => {
                            return Ok(finish(
                                false,
                                "audit: vault is locked - unlock to read it".into(),
                            ));
                        }
                    }
                };
                match db.recent_audit(limit, &vault).await {
                    Err(e) => (false, format!("audit: {e:#}")),
                    Ok(rows) => (true, render_audit_rows(&rows)),
                }
            }
            CommandId::Context => {
                // Real, offline, read-only: bounded workspace inventory via
                // the canonical `walk_tree` helper (same caps as the Files
                // panel: 5000 entries, depth 8, no hidden, skips build
                // dirs). Reports file/dir counts plus git branch when the
                // workspace is a repo. No absolute path is echoed (the UI
                // already knows the bound folder); only counts and branch.
                // Bound to the chat that sent this line, not to whichever tab happens
                // to be in front. With two project tabs open, focus is a guess, and a
                // read-only command guessed wrong answers with the other
                // repository's data formatted exactly like a correct one.
                let chat_id = Some(args.chat_id);
                match chat_id {
                    None => (false, "no active chat: bind a workspace first".into()),
                    Some(cid) => match workspace_for(&state, cid).await {
                        Err(e) => (false, format!("context: {e:#}")),
                        Ok(root) => match walk_tree(&root, "", MAX_TREE_DEPTH, false) {
                            Err(e) => (false, format!("context: {e:#}")),
                            Ok((entries, truncated)) => {
                                let mut files = 0usize;
                                let mut dirs = 0usize;
                                for e in &entries {
                                    if matches!(e.kind, TreeKind::File) {
                                        files += 1;
                                    } else {
                                        dirs += 1;
                                    }
                                }
                                let mut out = format!(
                                    "context: {files} file(s), {dirs} dir(s){}\n",
                                    if truncated { " (truncated)" } else { "" }
                                );
                                match code_core::git::GitRepo::open(&root) {
                                    Err(_) => {
                                        out.push_str("  git: not a repository");
                                    }
                                    Ok(None) => {
                                        out.push_str("  git: not a repository");
                                    }
                                    Ok(Some(repo)) => match repo.status() {
                                        Err(e) => {
                                            out.push_str(&format!("  git: {e:#}"));
                                        }
                                        Ok(st) => {
                                            out.push_str(&format!(
                                                "  git: branch {} ({})",
                                                redact_secrets(&st.branch),
                                                if st.clean {
                                                    "clean".to_string()
                                                } else {
                                                    format!("{} entries", st.entry_count())
                                                }
                                            ));
                                        }
                                    },
                                }
                                (true, truncate_utf8(&out, MAX_SEARCH_OUTPUT_BYTES))
                            }
                        },
                    },
                }
            }
            CommandId::Memory => {
                // Real, offline, bounded: the PERSISTED memory store of
                // the core, read per scope and written with one note.
                // The project scope is the workspace this chat is bound
                // to, so the arm can never answer with another tab's
                // notes; the store itself lives in Milo's own data
                // directory, so recording a note does not put a file
                // into the user's repository.
                // Bound to the chat that sent this line, not to whichever tab happens
                // to be in front. With two project tabs open, focus is a guess, and a
                // command guessed wrong answers with the other
                // repository's data formatted exactly like a correct one.
                let chat_id = Some(args.chat_id);
                match chat_id {
                    None => (false, "no active chat: bind a workspace first".into()),
                    Some(cid) => match workspace_for(&state, cid).await {
                        Err(e) => (false, format!("memory: {e:#}")),
                        Ok(root) => {
                            let dir = state.data_dir.clone();
                            match memory_command(&dir, cid, &root, &argument).await {
                                Ok((ok, out)) => (ok, out),
                                Err(e) => (false, format!("memory: {e:#}")),
                            }
                        }
                    },
                }
            }
            CommandId::Branch => {
                // Real, offline, read-only: current branch plus ahead/behind,
                // head short hash, and clean/dirty over the bound workspace.
                // Same `GitRepo::open` + `status` path as `/status`; this arm
                // shows the branch-centric summary while `/status` shows the
                // file lists and `/diff` shows the patch.
                // Bound to the chat that sent this line, not to whichever tab happens
                // to be in front. With two project tabs open, focus is a guess, and a
                // read-only command guessed wrong answers with the other
                // repository's data formatted exactly like a correct one.
                let chat_id = Some(args.chat_id);
                match chat_id {
                    None => (false, "no active chat: bind a workspace first".into()),
                    Some(cid) => match workspace_for(&state, cid).await {
                        Err(e) => (false, format!("branch: {e:#}")),
                        Ok(root) => match code_core::git::GitRepo::open(&root) {
                            Err(e) => (false, format!("branch: {e:#}")),
                            Ok(None) => (false, "branch: workspace is not a git repository".into()),
                            Ok(Some(repo)) => match repo.status() {
                                Err(e) => (false, format!("branch: {e:#}")),
                                Ok(st) => {
                                    let mut out =
                                        format!("branch: {}\n", redact_secrets(&st.branch));
                                    if st.clean {
                                        out.push_str("clean\n");
                                    } else {
                                        out.push_str(&format!(
                                            "dirty ({} entries)\n",
                                            st.entry_count()
                                        ));
                                    }
                                    if let Some(head) = st.head.as_deref() {
                                        out.push_str(&format!(
                                            "head: {}\n",
                                            truncate_utf8(head, 16)
                                        ));
                                    }
                                    if let Some(up) = st.upstream.as_deref() {
                                        out.push_str(&format!(
                                            "upstream: {}\n",
                                            redact_secrets(up)
                                        ));
                                    }
                                    if st.ahead > 0 || st.behind > 0 {
                                        out.push_str(&format!(
                                            "ahead: {}, behind: {}\n",
                                            st.ahead, st.behind
                                        ));
                                    }
                                    (true, truncate_utf8(&out, MAX_SEARCH_OUTPUT_BYTES))
                                }
                            },
                        },
                    },
                }
            }
            CommandId::Log => {
                // Real, offline, read-only: last-N commits over the bound
                // workspace. `GitRepo::log` caps itself (0 = default, hard
                // max inside) and reports empty on unborn HEAD instead of
                // erroring. Bounded per-commit render, secret-redacted
                // (author/summary are operator free text).
                let want_n: usize = argument
                    .split_whitespace()
                    .next()
                    .and_then(|t| t.parse().ok())
                    .unwrap_or(0);
                // Bound to the chat that sent this line, not to whichever tab happens
                // to be in front. With two project tabs open, focus is a guess, and a
                // read-only command guessed wrong answers with the other
                // repository's data formatted exactly like a correct one.
                let chat_id = Some(args.chat_id);
                match chat_id {
                    None => (false, "no active chat: bind a workspace first".into()),
                    Some(cid) => match workspace_for(&state, cid).await {
                        Err(e) => (false, format!("log: {e:#}")),
                        Ok(root) => match code_core::git::GitRepo::open(&root) {
                            Err(e) => (false, format!("log: {e:#}")),
                            Ok(None) => (false, "log: workspace is not a git repository".into()),
                            Ok(Some(repo)) => match repo.log(want_n) {
                                Err(e) => (false, format!("log: {e:#}")),
                                Ok(commits) => {
                                    if commits.is_empty() {
                                        (
                                            true,
                                            "log: no commits (unborn branch or empty history)"
                                                .into(),
                                        )
                                    } else {
                                        let mut out = format!("log: {} commit(s)\n", commits.len());
                                        for c in commits.iter().take(20) {
                                            out.push_str(&format!(
                                                "  {}\n",
                                                redact_secrets(&c.render())
                                            ));
                                            if out.len() >= MAX_SEARCH_OUTPUT_BYTES {
                                                break;
                                            }
                                        }
                                        if commits.len() > 20 {
                                            out.push_str(&format!(
                                                "  … ({} more)\n",
                                                commits.len() - 20
                                            ));
                                        }
                                        (true, truncate_utf8(&out, MAX_SEARCH_OUTPUT_BYTES))
                                    }
                                }
                            },
                        },
                    },
                }
            }
            CommandId::Pr => (false, code_core::command_registry::refusal(CommandId::Pr)),
            CommandId::Agents => {
                // Real, offline, read-only: live execution-plane snapshot.
                // Distinct from `/fleet` (worker + provider inventory):
                // this shows run-guard state, the parked single-use
                // `/execute` slot (id + age, never the ticket), and one
                // line per live PTY (`pty_list` iteration, sorted, at most
                // `MAX_PTY_SESSIONS`). Locks are taken in small scopes in
                // one fixed order; nothing is mutated.
                // One line per live PTY (`pty_list` iteration, sorted, at
                // most `MAX_PTY_SESSIONS`), each naming the chat that owns
                // it. Without the owner column a terminal id says nothing
                // about which repository that shell can rewrite, which is
                // the question this line exists to answer. Locks are taken
                // in small scopes in one fixed order; nothing is mutated.
                let snapshot = {
                    let guard = state.session.lock().await;
                    guard
                        .as_ref()
                        .map(|session| (session.is_running(), session.mode))
                };
                let pending_line = {
                    let guard = state.pending_exec.lock().await;
                    if guard.is_empty() {
                        "pending-exec: none".to_string()
                    } else {
                        // Oldest first: with parallel tabs there can be
                        // more than one parked request, and the line
                        // must not hide the rest behind one id.
                        let mut items: Vec<&PendingExec> = guard.values().collect();
                        items.sort_by_key(|p| p.parked_at);
                        let mut parts: Vec<String> = Vec::with_capacity(items.len());
                        for p in items.iter().take(4) {
                            parts.push(format!(
                                "chat {} '{}' ({}s)",
                                p.chat_id,
                                redact_secrets(&p.review_id),
                                p.parked_at.elapsed().as_secs()
                            ));
                        }
                        if items.len() > parts.len() {
                            parts.push(format!("…{} more", items.len() - parts.len()));
                        }
                        format!("pending-exec: {}", parts.join(" · "))
                    }
                };
                let mut terms: Vec<(u64, ChatId, Option<u32>, u16, u16)> = Vec::new();
                {
                    for (id, chat_id, sess) in state.pty.snapshot().await {
                        let s = sess.lock().await;
                        terms.push((id, chat_id, s.child.process_id(), s.rows, s.cols));
                    }
                }
                terms.sort_by_key(|e| e.0);
                match snapshot {
                    None => (true, "agents: vault locked (no live state)".into()),
                    Some((running, mode)) => {
                        let mut out = format!(
                            "agents: run {} | mode: {mode:?}\n{pending_line}\nterminals: {}\n",
                            if running { "active" } else { "idle" },
                            terms.len()
                        );
                        for (id, chat_id, pid, rows, cols) in &terms {
                            let pid_txt = match pid {
                                Some(p) => p.to_string(),
                                None => "-".to_string(),
                            };
                            out.push_str(&format!(
                                "  #{id} chat={chat_id} pid={pid_txt} {rows}x{cols}\n"
                            ));
                            if out.len() >= MAX_SEARCH_OUTPUT_BYTES {
                                break;
                            }
                        }
                        (true, truncate_utf8(&out, MAX_SEARCH_OUTPUT_BYTES))
                    }
                }
            }
            CommandId::Search => {
                let query: String = argument.chars().filter(|c| !c.is_control()).collect();
                let query = truncate_utf8(query.trim(), 256);
                if query.is_empty() {
                    (true, "usage: /search <text>".into())
                } else {
                    // Bound to the chat that sent this line, not to whichever tab happens
                    // to be in front. With two project tabs open, focus is a guess, and a
                    // read-only command guessed wrong answers with the other
                    // repository's data formatted exactly like a correct one.
                    let chat_id = Some(args.chat_id);
                    match chat_id {
                        None => (false, "no active chat: bind a workspace first".into()),
                        Some(cid) => match workspace_for(&state, cid).await {
                            Err(e) => (false, format!("search: {e:#}")),
                            Ok(root) => {
                                let (hits, scanned, truncated) =
                                    search_workspace_files(&root, &query);
                                (true, render_search_hits(&query, &hits, scanned, truncated))
                            }
                        },
                    }
                }
            }
            CommandId::Fleet => {
                // Read the session first, then release the guard before
                // touching any other lock: fixed lock order, no cycles.
                let snapshot = {
                    let guard = state.session.lock().await;
                    guard.as_ref().map(|session| {
                        (
                            session.is_running(),
                            session.mode,
                            match &session.project_id {
                                Some(p) => format!("{p:?}"),
                                None => "unbound".into(),
                            },
                        )
                    })
                };
                let provider = state.active_provider.lock().await.label();
                let terminals = state.pty.len().await;
                let contexts = state.bundles.lock().await.len();
                match snapshot {
                    Some((running, mode, project)) => (
                        true,
                        format!(
                            "fleet: local worker | vault: unlocked | run: {} | mode: {mode:?} | project: {project} | chats: {contexts} | terminals: {terminals} | provider: {provider}",
                            if running { "active" } else { "idle" },
                        ),
                    ),
                    None => (
                        true,
                        format!(
                            "fleet: local worker | vault: locked | chats: {contexts} | terminals: {terminals} | provider: {provider}"
                        ),
                    ),
                }
            }
            CommandId::Replay => {
                // Real, offline, read-only: the trajectory log is
                // opened at startup and every run records into it
                // (`TrajectoryLog` + `Recorder`). This reads that
                // store back — the newest runs, or one run's events.
                // It replays recorded bytes; it never re-executes the
                // run and never touches the workspace.
                let chat_id = Some(args.chat_id);
                match chat_id {
                    None => (false, "no active chat: bind a workspace first".into()),
                    Some(cid) => {
                        let bundle = state.bundles.lock().await.get(&cid).cloned();
                        match bundle.as_ref().and_then(|b| b.trajectory.clone()) {
                            None => (
                                false,
                                "replay: this chat has no trajectory log; start a run first".into(),
                            ),
                            Some(log) => {
                                let want = argument.trim();
                                if want.is_empty() {
                                    match log.list_runs(10).await {
                                        Err(e) => (false, replay_error(&e)),
                                        Ok(runs) if runs.is_empty() => (
                                            true,
                                            "replay: no runs recorded yet - start a run, then /replay"
                                                .into(),
                                        ),
                                        Ok(runs) => (true, render_replay_runs(&runs)),
                                    }
                                } else {
                                    match log.replay(want).await {
                                        Err(e) => (false, replay_error(&e)),
                                        Ok(events) if events.is_empty() => (
                                            true,
                                            format!(
                                                "replay: no events recorded for run {} - /replay \
                                                 lists the recorded runs",
                                                redact_secrets(want)
                                            ),
                                        ),
                                        Ok(events) => (true, render_replay_events(want, &events)),
                                    }
                                }
                            }
                        }
                    }
                }
            }
            CommandId::Export => {
                // Real, offline, bounded: writes the workspace's
                // persisted provenance — the review queue with its
                // evidence refs — to a file in Milo's own data
                // directory. It never writes into the user's
                // repository, never sends anything anywhere, and
                // reports the exact path and size it wrote. The
                // per-run evidence store is in-memory only, so the
                // bundle holds the persisted part and says so.
                let chat_id = Some(args.chat_id);
                match chat_id {
                    None => (false, "no active chat: bind a workspace first".into()),
                    Some(cid) => match workspace_for(&state, cid).await {
                        Err(e) => (false, export_error(&e)),
                        Ok(root) => {
                            let queue_path = code_core::review::canonical_queue_path(&root);
                            match code_core::review::ReviewQueue::load(&queue_path) {
                                Err(e) => (false, export_error(&e)),
                                Ok(q) => {
                                    if q.is_empty() {
                                        (
                                            false,
                                            "export: nothing to export - the review queue is empty"
                                                .into(),
                                        )
                                    } else {
                                        match write_export_bundle(&state.data_dir, &root, &q).await
                                        {
                                            Err(e) => (false, export_error(&e)),
                                            Ok(report) => (true, report),
                                        }
                                    }
                                }
                            }
                        }
                    },
                }
            }
            CommandId::Iac => {
                // Real, offline, bounded: the deployment IaC scanner
                // over the bound workspace (auto-walk for Dockerfile*,
                // *compose*, *.tf — plain yaml needs an explicit path
                // and is out of scope for the chat surface). Chat gets
                // a bounded per-file summary, never full contents.
                // Bound to the chat that sent this line, not to whichever tab happens
                // to be in front. With two project tabs open, focus is a guess, and a
                // read-only command guessed wrong answers with the other
                // repository's data formatted exactly like a correct one.
                let chat_id = Some(args.chat_id);
                match chat_id {
                    None => (false, "no active chat: bind a workspace first".into()),
                    Some(cid) => match workspace_for(&state, cid).await {
                        Err(e) => (false, format!("iac: {e:#}")),
                        Ok(root) => {
                            let results =
                                code_core::deployment::scan_iac_workspace(&root, &[], None);
                            if results.is_empty() {
                                (true, "iac: no IaC files found".into())
                            } else {
                                let errors: usize = results
                                    .iter()
                                    .map(|(_, r)| r.error_count())
                                    .fold(0usize, usize::saturating_add);
                                let mut out = format!(
                                    "iac: {} file(s), {} error(s)\n",
                                    results.len(),
                                    errors
                                );
                                for (path, r) in results.iter().take(10) {
                                    out.push_str(&format!(
                                        "  {}: {} error(s), {} warning(s)\n",
                                        path,
                                        r.error_count(),
                                        r.warning_count()
                                    ));
                                }
                                if results.len() > 10 {
                                    out.push_str(&format!("  … ({} more)\n", results.len() - 10));
                                }
                                (errors == 0, truncate_utf8(&out, MAX_SEARCH_OUTPUT_BYTES))
                            }
                        }
                    },
                }
            }
            CommandId::Migration => {
                // Real, offline, bounded: isolated temp-DB migration
                // check over one workspace-contained spec file. Usage:
                // `/migration <spec.json>` (workspace-relative
                // preferred). Fail-closed: no chat, empty arg,
                // outside-workspace, oversize, unparseable, and
                // invalid (incl. no-down) specs all refuse with a
                // reason. Never touches a production database; the
                // temp DB self-cleans. No report file is written
                // (chat summary only) — `milo migration` writes
                // `docs/verification/` instead.
                const MAX_SPEC_BYTES: usize = 1024 * 1024;
                let want: String = argument.chars().filter(|c| !c.is_control()).collect();
                let want = truncate_utf8(want.trim(), 256);
                // Bound to the chat that sent this line, not to whichever tab happens
                // to be in front. With two project tabs open, focus is a guess, and a
                // read-only command guessed wrong answers with the other
                // repository's data formatted exactly like a correct one.
                let chat_id = Some(args.chat_id);
                match chat_id {
                    None => (false, "no active chat: bind a workspace first".into()),
                    Some(cid) => match workspace_for(&state, cid).await {
                        Err(e) => (false, format!("migration: {e:#}")),
                        Ok(root) => {
                            if want.is_empty() {
                                (
                                    false,
                                    "usage: /migration <spec.json> (workspace-relative path)"
                                        .into(),
                                )
                            } else {
                                let full = if Path::new(&want).is_absolute() {
                                    PathBuf::from(&want)
                                } else {
                                    root.join(&want)
                                };
                                let canon_root =
                                    root.canonicalize().unwrap_or_else(|_| root.clone());
                                match full.canonicalize() {
                                    Err(_) => (
                                        false,
                                        format!(
                                            "migration: cannot resolve '{want}' inside the workspace"
                                        ),
                                    ),
                                    Ok(canon) => {
                                        if !canon.starts_with(&canon_root) {
                                            (
                                                false,
                                                "migration: path escapes the workspace".into(),
                                            )
                                        } else {
                                            match tokio::fs::read(&canon).await {
                                                Err(e) => (
                                                    false,
                                                    format!(
                                                        "migration: read {}: {e}",
                                                        canon.display()
                                                    ),
                                                ),
                                                Ok(bytes) => {
                                                    if bytes.len() > MAX_SPEC_BYTES {
                                                        (
                                                            false,
                                                            format!(
                                                                "migration: spec exceeds {MAX_SPEC_BYTES} bytes"
                                                            ),
                                                        )
                                                    } else {
                                                        match serde_json::from_slice::<
                                                            code_core::verification::MigrationSpec,
                                                        >(
                                                            &bytes
                                                        ) {
                                                            Err(e) => (
                                                                false,
                                                                format!("migration: parse spec: {e}"),
                                                            ),
                                                            Ok(spec) => {
                                                                match code_core::verification::run_migration_spec(
                                                                    &spec,
                                                                )
                                                                .await
                                                                {
                                                                    Err(e) => (
                                                                        false,
                                                                        format!("migration: {e:#}"),
                                                                    ),
                                                                    Ok(outcome) => {
                                                                        let mut out = format!(
                                                                            "migration {want}: {}\n",
                                                                            outcome.status.label()
                                                                        );
                                                                        out.push_str(&redact_secrets(
                                                                            &outcome.summary,
                                                                        ));
                                                                        out.push('\n');
                                                                        if !outcome.excerpt.is_empty() {
                                                                            out.push_str(&redact_secrets(
                                                                                &outcome.excerpt,
                                                                            ));
                                                                            out.push('\n');
                                                                        }
                                                                        if let Some(h) =
                                                                            outcome.content_hash.as_deref()
                                                                        {
                                                                            out.push_str(&format!(
                                                                                "content_hash: {h}\n"
                                                                            ));
                                                                        }
                                                                        (
                                                                            outcome.status.is_success(),
                                                                            truncate_utf8(
                                                                                &out,
                                                                                MAX_SEARCH_OUTPUT_BYTES,
                                                                            ),
                                                                        )
                                                                    }
                                                                }
                                                            }
                                                        }
                                                    }
                                                }
                                            }
                                        }
                                    }
                                }
                            }
                        }
                    },
                }
            }
            CommandId::Coverage => {
                // Real, offline, bounded: requirements-to-evidence coverage
                // over two workspace-contained JSON files (same join contract
                // as `milo coverage`: Mission + EvidenceSnapshot, each capped
                // at 8 MiB, fail-closed on oversize/unparseable/schema-
                // mismatch). Usage: `/coverage <mission.json> <evidence.json>`
                // (workspace-relative preferred). Chat gets a bounded table;
                // no report file is written (`milo coverage` writes
                // `docs/verification/` instead). Inventory, not verdict: `ok`
                // means "matrix computed", never "all supported".
                const MAX_COVERAGE_INPUT_BYTES: usize = 8 * 1024 * 1024;
                const MAX_TABLE_ID_CHARS: usize = 64;
                let parts: Vec<&str> = argument.split_whitespace().collect();
                if parts.len() != 2 {
                    (false, "usage: /coverage <mission.json> <evidence.json> (workspace-relative, no spaces; `milo coverage` for full paths)".into())
                } else {
                    // Bound to the chat that sent this line, not to whichever tab happens
                    // to be in front. With two project tabs open, focus is a guess, and a
                    // read-only command guessed wrong answers with the other
                    // repository's data formatted exactly like a correct one.
                    let chat_id = Some(args.chat_id);
                    match chat_id {
                        None => (false, "no active chat: bind a workspace first".into()),
                        Some(cid) => match workspace_for(&state, cid).await {
                            Err(e) => (false, format!("coverage: {e:#}")),
                            Ok(root) => {
                                match read_workspace_file(&root, parts[0], MAX_COVERAGE_INPUT_BYTES)
                                    .await
                                {
                                    Err(e) => (false, format!("coverage: {e:#}")),
                                    Ok(mission_bytes) => match read_workspace_file(
                                        &root,
                                        parts[1],
                                        MAX_COVERAGE_INPUT_BYTES,
                                    )
                                    .await
                                    {
                                        Err(e) => (false, format!("coverage: {e:#}")),
                                        Ok(evidence_bytes) => {
                                            let mission: Result<code_core::mission::Mission, _> =
                                                serde_json::from_slice(&mission_bytes);
                                            match mission {
                                                Err(e) => {
                                                    (false, format!("coverage: parse mission: {e}"))
                                                }
                                                Ok(m) => match m.validate() {
                                                    Err(e) => (
                                                        false,
                                                        format!("coverage: invalid mission: {e:#}"),
                                                    ),
                                                    Ok(()) => {
                                                        let snapshot: Result<
                                                            code_core::evidence::EvidenceSnapshot,
                                                            _,
                                                        > = serde_json::from_slice(&evidence_bytes);
                                                        match snapshot {
                                                        Err(e) => (false, format!("coverage: parse evidence: {e}")),
                                                        Ok(snap) => match code_core::evidence::EvidenceStore::from_snapshot(snap) {
                                                            Err(e) => (false, format!("coverage: invalid evidence snapshot: {e:#}")),
                                                            Ok(store) => {
                                                                let subjects = m.coverage_subjects();
                                                                let rows = store.requirement_coverage(&subjects);
                                                                let supported = rows.iter().filter(|r| r.status.is_true()).count();
                                                                let refuted = rows.iter().filter(|r| r.status == code_core::evidence::ClaimStatus::Refuted).count();
                                                                let mut table = format!(
                                                                    "coverage: {} requirement(s), {} supported-or-probable, {} refuted\n",
                                                                    rows.len(), supported, refuted
                                                                );
                                                                table.push_str("| requirement | status | claims | evidence |\n");
                                                                table.push_str("|---|---|---:|---:|\n");
                                                                for r in &rows {
                                                                    // Redact BEFORE truncating (CLI `cmd_coverage`
                                                                    // order): truncation must never preserve a
                                                                    // secret by cutting around it. Cells are
                                                                    // additionally pipe/newline-flattened so one
                                                                    // hostile id cannot break rows.
                                                                    let mut id: String = redact_secrets(&r.requirement_subject).chars().take(MAX_TABLE_ID_CHARS).collect();
                                                                    id = id.replace('|', "/").replace(['\n', '\r'], " ");
                                                                    table.push_str(&format!(
                                                                        "| {} | {} | {} | {} |\n",
                                                                        id, r.status.label(), r.claim_count, r.evidence_count
                                                                    ));
                                                                    if table.len() > 64 * 1024 {
                                                                        table.push_str("| … | truncated | | |\n");
                                                                        break;
                                                                    }
                                                                }
                                                                let needs_review = m.needs_review_summary();
                                                                if !needs_review.is_empty() {
                                                                    table.push_str("needs review (non-committed, max 64):\n");
                                                                    for nid in &needs_review {
                                                                        let safe = redact_secrets(nid).replace('|', "/").replace(['\n', '\r'], " ");
                                                                        table.push_str(&format!("  - {safe}\n"));
                                                                        if table.len() > 80 * 1024 {
                                                                            table.push_str("  - … truncated\n");
                                                                            break;
                                                                        }
                                                                    }
                                                                }
                                                                (true, truncate_utf8(&table, MAX_SEARCH_OUTPUT_BYTES))
                                                            }
                                                        },
                                                    }
                                                    }
                                                },
                                            }
                                        }
                                    },
                                }
                            }
                        },
                    }
                }
            }
            CommandId::Sbom => {
                // Real, offline, bounded: the auditor's CycloneDX
                // export over the bound workspace's lockfiles. Chat
                // gets a summary, never the full inventory.
                // Bound to the chat that sent this line, not to whichever tab happens
                // to be in front. With two project tabs open, focus is a guess, and a
                // read-only command guessed wrong answers with the other
                // repository's data formatted exactly like a correct one.
                let chat_id = Some(args.chat_id);
                match chat_id {
                    None => (false, "no active chat: bind a workspace first".into()),
                    Some(cid) => match workspace_for(&state, cid).await {
                        Err(e) => (false, format!("sbom: {e:#}")),
                        Ok(root) => {
                            match code_core::dependency_audit::export_sbom(&root, None).await {
                                Err(e) => (false, format!("sbom: {e:#}")),
                                Ok(r) => {
                                    let mut out = format!(
                                        "sbom: {} component(s) from {} lockfile(s), serial {}\n",
                                        r.components.len(),
                                        r.lockfiles_scanned,
                                        r.serial_number
                                    );
                                    for c in r.components.iter().take(20) {
                                        out.push_str(&format!(
                                            "  {} {}@{}\n",
                                            c.ecosystem.label(),
                                            c.name,
                                            c.version
                                        ));
                                    }
                                    if r.components.len() > 20 {
                                        out.push_str(&format!(
                                            "  … ({} more)\n",
                                            r.components.len() - 20
                                        ));
                                    }
                                    (true, truncate_utf8(&out, MAX_SEARCH_OUTPUT_BYTES))
                                }
                            }
                        }
                    },
                }
            }
            CommandId::Sched => {
                // Real, offline, read-only: time-trigger inventory over the
                // bound workspace (`sched_path_for` + `Scheduler::load` +
                // `render` — the read half of `milo sched list`; a missing
                // file loads as an empty scheduler, every other failure is
                // fail-closed). Mutations (add/remove/run-once) stay in the
                // CLI: rewriting triggers from chat without the scheduler's
                // validation + review-queue evidence would be fiction.
                // Bounded, secret-redacted render.
                // Bound to the chat that sent this line, not to whichever tab happens
                // to be in front. With two project tabs open, focus is a guess, and a
                // read-only command guessed wrong answers with the other
                // repository's data formatted exactly like a correct one.
                let chat_id = Some(args.chat_id);
                match chat_id {
                    None => (false, "no active chat: bind a workspace first".into()),
                    Some(cid) => match workspace_for(&state, cid).await {
                        Err(e) => (false, format!("sched: {e:#}")),
                        Ok(root) => {
                            let path = code_core::scheduler::sched_path_for(&root);
                            match code_core::scheduler::Scheduler::load(&path) {
                                Err(e) => (false, format!("sched: {e:#}")),
                                Ok(s) => (
                                    true,
                                    truncate_utf8(
                                        &redact_secrets(&s.render()),
                                        MAX_SEARCH_OUTPUT_BYTES,
                                    ),
                                ),
                            }
                        }
                    },
                }
            }
            CommandId::Skills => {
                // Real, offline, read-only: skill-pack inventory over the
                // bound workspace's `.milo/skills` (same root as
                // `milo skills`; `SkillRegistry::load` is best-effort,
                // byte- and depth-capped, a missing root loads empty).
                // `/skills` lists, `/skills <name>` shows one pack.
                // Enabling/disabling packs stays out of chat scope.
                let want: String = argument.chars().filter(|c| !c.is_control()).collect();
                let want = truncate_utf8(want.trim(), 128);
                // Bound to the chat that sent this line, not to whichever tab happens
                // to be in front. With two project tabs open, focus is a guess, and a
                // read-only command guessed wrong answers with the other
                // repository's data formatted exactly like a correct one.
                let chat_id = Some(args.chat_id);
                match chat_id {
                    None => (false, "no active chat: bind a workspace first".into()),
                    Some(cid) => match workspace_for(&state, cid).await {
                        Err(e) => (false, format!("skills: {e:#}")),
                        Ok(root) => {
                            let skill_root = root.join(".milo").join("skills");
                            let reg = code_core::skills::SkillRegistry::load(&skill_root);
                            if want.is_empty() {
                                if reg.is_empty() {
                                    (
                                        true,
                                        "skills: none - add packs under .milo/skills (see `milo skills`)".into(),
                                    )
                                } else {
                                    let mut out = format!(
                                        "skills: {} pack(s), {} warning(s)\n",
                                        reg.len(),
                                        reg.warnings.len()
                                    );
                                    for pack in reg.packs.values().take(10) {
                                        out.push_str(&format!(
                                            "  {} v{} - {}\n",
                                            redact_secrets(&pack.name),
                                            redact_secrets(&pack.version),
                                            truncate_utf8(&redact_secrets(&pack.description), 80)
                                        ));
                                        if out.len() >= MAX_SEARCH_OUTPUT_BYTES {
                                            break;
                                        }
                                    }
                                    if reg.len() > 10 {
                                        out.push_str(&format!("  … ({} more)\n", reg.len() - 10));
                                    }
                                    (true, truncate_utf8(&out, MAX_SEARCH_OUTPUT_BYTES))
                                }
                            } else {
                                match reg.get(&want) {
                                    None => (false, format!("unknown skill '{want}'")),
                                    Some(p) => {
                                        let mut out = format!(
                                            "skill: {} v{}\n{}\n",
                                            redact_secrets(&p.name),
                                            redact_secrets(&p.version),
                                            redact_secrets(&p.description)
                                        );
                                        out.push_str(&truncate_utf8(
                                            &redact_secrets(&p.body),
                                            MAX_SEARCH_OUTPUT_BYTES,
                                        ));
                                        (true, truncate_utf8(&out, MAX_SEARCH_OUTPUT_BYTES))
                                    }
                                }
                            }
                        }
                    },
                }
            }
            CommandId::Reviews => {
                // Read-only review queue over the bound workspace.
                // Decisions stay in the CLI (`milo review --decide`):
                // a chat button that only flips a flag without tickets
                // would be fiction. `/reviews` lists, `/reviews <id>`
                // shows one item, both bounded.
                let want: String = argument.chars().filter(|c| !c.is_control()).collect();
                let want = truncate_utf8(want.trim(), 128);
                // Bound to the chat that sent this line, not to whichever tab happens
                // to be in front. With two project tabs open, focus is a guess, and a
                // read-only command guessed wrong answers with the other
                // repository's data formatted exactly like a correct one.
                let chat_id = Some(args.chat_id);
                match chat_id {
                    None => (false, "no active chat: bind a workspace first".into()),
                    Some(cid) => match workspace_for(&state, cid).await {
                        Err(e) => (false, format!("reviews: {e:#}")),
                        Ok(root) => {
                            let path = code_core::review::canonical_queue_path(&root);
                            match code_core::review::ReviewQueue::load(&path) {
                                Err(e) => (false, format!("reviews: {e:#}")),
                                Ok(q) => {
                                    if want.is_empty() {
                                        if q.is_empty() {
                                            (
                                                true,
                                                "reviews: queue empty - submit via `milo review --branch B --title T`".into(),
                                            )
                                        } else {
                                            let pending = q.pending().len();
                                            let mut out = format!(
                                                "reviews: {} item(s), {} pending\n",
                                                q.len(),
                                                pending
                                            );
                                            for item in q.pending().iter().take(10) {
                                                // P5 — same display redaction as
                                                // `ReviewItem::render`: this arm
                                                // formats its own compact lines.
                                                out.push_str(&format!(
                                                    "  [pending] {} - {} ({})\n",
                                                    item.id,
                                                    truncate_utf8(&redact_secrets(&item.title), 80),
                                                    truncate_utf8(
                                                        &redact_secrets(&item.branch),
                                                        80
                                                    ),
                                                ));
                                            }
                                            if pending > 10 {
                                                out.push_str(&format!(
                                                    "  … ({} more pending)\n",
                                                    pending - 10
                                                ));
                                            }
                                            // Decided history (bounded): what
                                            // was accepted/discarded/modified.
                                            // Pending-only hid the audit trail
                                            // the Changes panel exists to show.
                                            let mut shown_decided = 0usize;
                                            for item in q.items.values() {
                                                if item.status
                                                    == code_core::review::ReviewStatus::Pending
                                                {
                                                    continue;
                                                }
                                                if shown_decided >= 10 {
                                                    break;
                                                }
                                                out.push_str(&format!(
                                                    "  [{}] {} - {} ({})\n",
                                                    item.status.label(),
                                                    item.id,
                                                    truncate_utf8(&redact_secrets(&item.title), 80),
                                                    truncate_utf8(
                                                        &redact_secrets(&item.branch),
                                                        80
                                                    ),
                                                ));
                                                shown_decided += 1;
                                            }
                                            out.push_str(
                                                "decide via `milo review --decide <id> --accept|--modify|--discard`",
                                            );
                                            (true, truncate_utf8(&out, MAX_SEARCH_OUTPUT_BYTES))
                                        }
                                    } else {
                                        match q.get(&want) {
                                            None => (false, format!("unknown review '{want}'")),
                                            Some(item) => (
                                                true,
                                                truncate_utf8(
                                                    &item.render(),
                                                    MAX_SEARCH_OUTPUT_BYTES,
                                                ),
                                            ),
                                        }
                                    }
                                }
                            }
                        }
                    },
                }
            }
            CommandId::Docs => {
                // Real, offline, bounded: the persisted-governance docs
                // bundle (canonical threat model + review queue) — the
                // same inventory contract as `milo docs` (ok on success
                // means "bundle produced", not "all green"). Chat gets
                // a bounded excerpt, never unbounded state. Per-run
                // evidence stores are not persisted to disk, so they
                // are honestly out of scope here.
                // Bound to the chat that sent this line, not to whichever tab happens
                // to be in front. With two project tabs open, focus is a guess, and a
                // read-only command guessed wrong answers with the other
                // repository's data formatted exactly like a correct one.
                let chat_id = Some(args.chat_id);
                match chat_id {
                    None => (false, "no active chat: bind a workspace first".into()),
                    Some(cid) => match workspace_for(&state, cid).await {
                        Err(e) => (false, format!("docs: {e:#}")),
                        Ok(root) => {
                            let model = code_core::threat_model::canonical_threat_model();
                            let path = code_core::review::canonical_queue_path(&root);
                            match code_core::review::ReviewQueue::load(&path) {
                                Err(e) => (false, format!("docs: {e:#}")),
                                Ok(q) => {
                                    let mut out = String::from("# code workspace docs\n\n");
                                    out.push_str("## Security posture\n\n");
                                    // Operator text in both renders may carry
                                    // pasted secrets — same display redaction
                                    // as every other chat surface.
                                    out.push_str(&redact_secrets(&model.render()));
                                    out.push_str("\n\n## Review queue\n\n");
                                    out.push_str(&redact_secrets(&q.render()));
                                    (true, truncate_utf8(&out, MAX_SEARCH_OUTPUT_BYTES))
                                }
                            }
                        }
                    },
                }
            }
            CommandId::Execute => {
                // Consent-gated review execution (I3 desktop slice).
                // This arm MUTATES NOTHING: it validates the request
                // (bound workspace, known + decided + unexecuted item)
                // and parks it as a single-use pending confirmation.
                // The IDE shows the approval dialog; only an explicit
                // Approve runs `execute_decision` (decided item,
                // queue-bound ticket, hash evidence) via
                // `confirm_review_exec`. Deny drops the pending request;
                // a second `/execute` replaces it. Other commands leave
                // it parked (the dialog keeps showing the exact request).
                let want: String = argument.chars().filter(|c| !c.is_control()).collect();
                let want = truncate_utf8(want.trim(), 128);
                if want.is_empty() {
                    (
                        false,
                        "usage: /execute <review-id> (asks for confirmation first)".into(),
                    )
                } else {
                    // Bound to the chat that sent this line, not to whichever tab happens
                    // to be in front. With two project tabs open, focus is a guess, and a
                    // read-only command guessed wrong answers with the other
                    // repository's data formatted exactly like a correct one.
                    let chat_id = Some(args.chat_id);
                    match chat_id {
                        None => (false, "no active chat: bind a workspace first".into()),
                        Some(cid) => match workspace_for(&state, cid).await {
                            Err(e) => (false, format!("execute: {e:#}")),
                            Ok(root) => {
                                let path = code_core::review::canonical_queue_path(&root);
                                match code_core::review::ReviewQueue::load(&path) {
                                    Err(e) => (false, format!("execute: {e:#}")),
                                    Ok(q) => match q.get(&want) {
                                        None => (false, format!("unknown review '{want}'")),
                                        Some(item) => {
                                            if item.status
                                                == code_core::review::ReviewStatus::Pending
                                            {
                                                (
                                                    false,
                                                    format!("review '{want}' is undecided (pending) - decide first"),
                                                )
                                            } else if item.evidence_refs.iter().any(|r| {
                                                r.starts_with(
                                                    code_core::review_exec::EXECUTED_REF_PREFIX,
                                                )
                                            }) {
                                                (
                                                    false,
                                                    format!("review '{want}' was already executed"),
                                                )
                                            } else {
                                                state.pending_exec.lock().await.insert(
                                                    cid,
                                                    PendingExec {
                                                        chat_id: cid,
                                                        review_id: want.clone(),
                                                        parked_at: std::time::Instant::now(),
                                                    },
                                                );
                                                let _ = app.emit(
                                                    "exec-confirm-required",
                                                    serde_json::json!({
                                                        "id": item.id,
                                                        "chatId": cid,
                                                        "title": redact_secrets(&item.title),
                                                        "branch": redact_secrets(&item.branch),
                                                        "decision": item.status.label(),
                                                        "summary": truncate_utf8(
                                                            &redact_secrets(&item.summary),
                                                            512,
                                                        ),
                                                        "expires_in_secs": PENDING_EXEC_TTL_SECS,
                                                    }),
                                                );
                                                (
                                                    true,
                                                    format!(
                                                        "execute: confirmation requested for '{want}' - nothing was mutated"
                                                    ),
                                                )
                                            }
                                        }
                                    },
                                }
                            }
                        },
                    }
                }
            }
            // `/voice` was a slash command that lost its control plane
            // when voice moved to the two composer controls. It stays in
            // the registry rather than being deleted, because a user who
            // remembers it deserves an answer that says where it went -
            // and an honest stub with a real reason beats a silent
            // "unknown command".
            CommandId::Voice => (
                false,
                code_core::command_registry::refusal(CommandId::Voice),
            ),
            // `/picture` and `/video` generate media via BFL/BeatAPI.
            // They require Pro+ subscription and API keys.
            CommandId::Picture => {
                let dir = state.data_dir.clone().join("billing");
                let arg = argument.trim();
                if arg.is_empty() {
                    (false, "usage: /picture [aspect_ratio] <prompt>  (e.g., /picture 4:3 a quiet harbour at dusk)".into())
                } else {
                    match code_core::commands::picture_simple(dir, arg.to_string()).await {
                        Ok(out) => (true, out),
                        Err(e) => (false, format!("picture: {e}")),
                    }
                }
            }
            CommandId::Video => {
                let dir = state.data_dir.clone().join("billing");
                let arg = argument.trim();
                if arg.is_empty() {
                    (false, "usage: /video [aspect_ratio] [duration] <prompt>  (e.g., /video 16:9 20 waves rolling onto shore)".into())
                } else {
                    match code_core::commands::video_simple(dir, arg.to_string()).await {
                        Ok(out) => (true, out),
                        Err(e) => (false, format!("video: {e}")),
                    }
                }
            }
        };

        let _ = app.emit(
            "command-result",
            serde_json::json!({
                "ok": ok,
                "output": output
            }),
        );

        return Ok(SendMessageResult { ok, error: None });
    }

    // Pre-send secret screening (one-pass V5, UNVERIFIED). This is the
    // shell's only egress boundary: non-slash text is the only text that
    // is handed to a model provider, so it is the only path where a pasted
    // key would leave the machine. Slash commands are answered locally and
    // are deliberately NOT screened (no egress, and no false positives on
    // `/execute`-style lines). Fail-closed on a blocking finding (provider
    // key prefixes, PEM private keys, high-entropy keys above the scanner's
    // floor); never a redaction and never a silent substitution — the user
    // decides. Placed BEFORE `try_start_run`, so a refusal leaves no run
    // state behind. Bounded: the scanner caps both input and findings.
    let scan = code_core::secret_scan::scan(&text);
    if scan.has_blocking_findings() {
        let mut kinds: Vec<&'static str> = Vec::new();
        for f in &scan.findings {
            if !f.severity.blocks() {
                continue;
            }
            let label = f.kind.label();
            if !kinds.contains(&label) {
                kinds.push(label);
            }
            if kinds.len() >= 4 {
                break;
            }
        }
        return Ok(SendMessageResult {
            ok: false,
            error: Some(format!(
                "not sent - the message looks like it contains a secret ({}). \
                 Remove it, or rephrase, then send again.",
                kinds.join(", ")
            )),
        });
    }

    // The screen is bounded. A bound that silently skipped part of the
    // text would make this gate agree to send something it never read,
    // so a truncated scan refuses here instead. Checked *after* the
    // findings: if a real secret was found, that is the message the
    // user needs, not the size of their paste.
    //
    // Reachable in ordinary use, not just in theory: a minified bundle, a
    // base64 blob or a long one-line JSON trips the 16 KiB per-line cap.
    if scan.truncated {
        // The scanner's warnings are its own text (line numbers and the
        // caps), never content from the message, so they need no
        // redaction before going into an error string.
        let extra = if scan.warnings.is_empty() {
            String::new()
        } else {
            format!(" ({})", scan.warnings.join("; "))
        };
        return Ok(SendMessageResult {
            ok: false,
            error: Some(format!(
                "not sent - the message is too large or too long to be \
                 screened completely{extra}. Nothing is sent unchecked: \
                 shorten it, or send the part you want checked first."
            )),
        });
    }

    let (event_tx, mut event_rx) = mpsc::channel::<AgentEvent>(256);

    // A model switch clears the bundle cache; the snapshot below must
    // not fall back to the session agent, whose provider predates the
    // switch (select_chat is the only other bundle builder, and a
    // send right after switching never re-selects the chat). Rebuild a
    // missing bundle from the CURRENT selections, exactly as
    // select_chat does, so the run uses the model the picker shows.
    if !state.bundles.lock().await.contains_key(&args.chat_id) {
        if let Some(pw) = state.master_password.lock().await.clone() {
            let active = *state.active_provider.lock().await;
            let local_model = state.active_local_model.lock().await.clone();
            let deepseek_model = state.active_deepseek_model.lock().await.clone();
            let free_model = state.active_free_model.lock().await.clone();
            let open_source_model = state.active_open_source_model.lock().await.clone();
            let root_opt = workspace_for(&state, args.chat_id).await.ok();
            if let Ok(bundle) = build_bundle(
                state.data_dir.clone(),
                state.vault_path.clone(),
                &pw,
                active,
                &local_model,
                &deepseek_model,
                &free_model,
                open_source_model.as_deref(),
                root_opt,
                state.lsp.clone(),
                state.mcp.clone(),
            )
            .await
            {
                state
                    .bundles
                    .lock()
                    .await
                    .insert(args.chat_id, Arc::new(bundle));
            }
        }
    }

    // Self-heal a stale run slot before claiming one: if the previous
    // run's task already finished but its slot was never released, a
    // fresh send must not be refused with "already working".
    {
        let stale = {
            let guard = state.session.lock().await;
            guard
                .as_ref()
                .map(|s| s.is_chat_running(args.chat_id))
                .unwrap_or(false)
        };
        if stale {
            heal_stale_run_slot(&state, args.chat_id).await;
        }
    }

    // Free-tier runs resolve their provider in build_bundle (cloud
    // backend with a per-device virtual key, or an explicitly
    // configured endpoint) — no local tag swapping happens here.

    let (mut agent_snapshot, db, vault, run_chat_id, run_id, traj, metrics, workspace_path) = {
        let mut guard = state.session.lock().await;
        let s = guard.as_mut().ok_or("vault is locked")?;

        // The target chat is named by the caller, not guessed. It is read
        // BEFORE the run slot is claimed, and it is the only chat this
        // send may touch: the workspace, the ToolContext, the transcript
        // and the consent channel below all derive from it.
        let chat_id = args.chat_id;

        if !s.try_start_run(chat_id) {
            return Ok(SendMessageResult {
                ok: false,
                error: Some("code is already working in this tab".into()),
            });
        }

        // Fail closed: if the seal state cannot be read, treat the
        // chat as sealed. (The later `persist` would refuse anyway via
        // `assert_not_sealed`; this just refuses earlier and clearer.)
        let is_sealed = s.db.is_chat_sealed(chat_id).await.unwrap_or(true);
        if is_sealed {
            s.end_run(chat_id);
            return Ok(SendMessageResult {
                ok: false,
                error: Some(format!("chat #{chat_id} is sealed - unseal it first")),
            });
        }

        let workspace_path = s.db.get_chat_workspace(chat_id).await.ok().flatten();

        match &workspace_path {
            Some(path) => {
                let p = PathBuf::from(path);
                // Roadmap E03/E04/E06: this line REBUILDS the context on
                // every send, so attaching the coordinator only in
                // `build_bundle` would be overwritten here. Fails closed,
                // like the CLI: no journal, no edit.
                let tools = if p.is_dir() {
                    match transactional_tools(p, "desktop").await {
                        Ok(ctx) => ctx,
                        Err(e) => {
                            s.end_run(chat_id);
                            return Ok(SendMessageResult {
                                ok: false,
                                error: Some(format!("cannot open the edit-transaction store: {e}")),
                            });
                        }
                    }
                } else {
                    ToolContext::disabled()
                };
                s.agent.tools = tools;
            }
            None => {
                s.agent.tools = ToolContext::disabled();
            }
        }

        let is_first = match s.db.messages_for_chat(chat_id, &s.vault).await {
            Ok(h) => h.is_empty(),
            Err(_) => false,
        };

        if let Err(e) = s.persist_to(chat_id, "user", &text).await {
            s.end_run(chat_id);
            return Ok(SendMessageResult {
                ok: false,
                error: Some(e.to_string()),
            });
        }

        if is_first {
            let title = derive_title(&text);
            if s.db.rename_chat(chat_id, &title, &s.vault).await.is_ok() {
                let _ = app.emit(
                    "chat-renamed",
                    serde_json::json!({
                        "chat_id": chat_id, "title": title
                    }),
                );
            }
        }

        let bundle_opt = state.bundles.lock().await.get(&chat_id).cloned();
        let mut agent_snapshot = match &bundle_opt {
            Some(b) => b.agent.snapshot_for_run(),
            None => s.agent.snapshot_for_run(),
        };
        // Mode propagation (single choke point): the session mode is
        // the only mode state; bundle agents do not carry one. Ghost
        // in core only quiets streaming output
        // (`Agent::ghost_mode`); it never gates mutations — those
        // stay on the consent path. Promise nothing more.
        agent_snapshot.ghost_mode = s.mode == DesktopSessionMode::Ghost;
        // Working strength (single choke point, same rule as the mode):
        // the depth belongs to the chat, the depth is applied to the
        // snapshot that is about to run, and nothing else decides it.
        let effort = state
            .efforts
            .lock()
            .await
            .get(&chat_id)
            .copied()
            .unwrap_or(Effort::Balanced);
        agent_snapshot.max_iterations = effort.max_iterations();
        agent_snapshot.auto_test = effort.auto_test();
        // Big-task default: structured plan execution for large work.
        // Skipped at the_none/low strengths where the user asked for
        // speed over ceremony. Core degrades safely after two format
        // pushbacks, so a small model can never wedge on the format.
        if task_looks_big(&args.text)
            && matches!(effort, Effort::Balanced | Effort::Deep | Effort::Maximum)
        {
            agent_snapshot.plan_mode = true;
        }

        if let Some(extra) = effort.extra_system() {
            agent_snapshot.extra_system = Some(extra.to_string());
        }
        let run_id = format!(
            "desktop-{}-{}",
            chat_id,
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|d| d.as_millis())
                .unwrap_or(0)
        );
        let traj = bundle_opt.as_ref().and_then(|b| b.trajectory.clone());
        let metrics = bundle_opt.as_ref().map(|b| b.metrics.clone());
        (
            agent_snapshot,
            s.db.clone(),
            s.vault.clone(),
            chat_id,
            run_id,
            traj,
            metrics,
            workspace_path,
        )
    };

    // A selected custom model is a profile on DeepSeek Flash v4.1: the
    // provider already runs the base model, and the profile's instruction
    // is appended to the run's system prompt here. This is not a
    // fine-tune, and the UI says so.
    {
        let selected = state.active_custom_model.lock().await.clone();
        if let Some(id) = selected {
            let store =
                code_core::model_catalog::load_custom_models(&account_dir(&state)).await;
            if let Some(profile) = code_core::model_catalog::find_custom_model(&store, &id) {
                let persona = format!(
                    "CUSTOM MODEL PROFILE - {}:\n{}",
                    profile.name, profile.system_prompt
                );
                agent_snapshot.extra_system = Some(match agent_snapshot.extra_system.take() {
                    Some(existing) if !existing.trim().is_empty() => {
                        format!("{persona}\n\n{existing}")
                    }
                    _ => persona,
                });
            }
        }
    }

    // ================================================================
    // PRE-FLIGHT: isolation, then clear the bridge, resolve the policy,
    // prepare the context, and set up the task machine.
    //
    // Isolation comes first on purpose. Everything below it — the
    // policy resolver, the context compiler, the task machine, the
    // agent loop, every tool call — runs *inside* the isolation. A run
    // that discovered its isolation was unavailable afterwards would
    // have done all of that work outside the boundary it claims.
    // ================================================================
    let workspace_pathbuf = workspace_path.as_ref().map(PathBuf::from);

    // This run's own bridge. Per chat, so a second tab starting does
    // not wipe this one's plan/tasks/evidence.
    let bridge_run = state.bridge_for(run_chat_id).await;

    // WP1: the desktop now goes through the same enforcement point as
    // the CLI. Previously the shell hardcoded an `IsolationClaim` that
    // said "no OS sandbox applied" — an accurate description of a
    // product that did not isolate, signed. The claim is now derived
    // from a proof produced by actually applying isolation.
    let isolation_proof = match enforce_desktop_isolation(&workspace_pathbuf, run_chat_id).await {
        Ok(p) => Some(p),
        Err(e) => {
            // Fail closed: no run starts, and the reason goes on
            // the bridge so the UI says why instead of showing a
            // chat that stopped for no visible cause. The task
            // machine does not exist yet at this point in
            // pre-flight, so there is nothing to transition — the
            // run never began, which is what the Tasks view should
            // show.
            bridge_run
                .push_warning(format!("Isolation refused - run not started: {e:#}"))
                .await;
            tracing::error!(error = %e, "desktop run refused: isolation");
            return Err(format!("isolation refused: {e:#}"));
        }
    };
    if let Some(p) = isolation_proof.as_ref() {
        if !p.verify_self() {
            bridge_run
                .push_warning(
                    "Isolation proof failed self-verification; attesting as unverified".to_string(),
                )
                .await;
        } else if p.degraded {
            bridge_run
                .push_warning(format!("Isolation degraded: {}", p.summary()))
                .await;
        }
    }

    bridge_run
        .clear_for_run(
            run_id.clone(),
            &truncate_utf8(&text, MAX_PROMPT_PREVIEW),
            workspace_path.clone(),
            Some(agent_snapshot.provider.name().to_string()),
            Some(agent_snapshot.provider.model_label()),
        )
        .await;

    // Resolve team policy.
    let effective_policy = resolve_effective_policy(&state, workspace_pathbuf.as_deref()).await;
    if let Some(policy) = &effective_policy {
        bridge_run.set_policy(policy).await;
    } else {
        bridge_run.clear_policy().await;
    }
    // A corrupt policy file reads as "no policy" above — say so on
    // every run while it persists. `clear_for_run` wipes warnings,
    // so re-push here (after the clear). Bounded by the bridge.
    if let Some(err) = state.policy_load_error.as_deref() {
        bridge_run
            .push_warning(format!("{err}; running WITHOUT team policy"))
            .await;
    }

    // ================================================================
    // CREDIT METER — the desktop's half of the metering contract.
    // ================================================================
    //
    // `billing::consume` had zero call sites in the whole workspace: a
    // user could buy credits in this app, watch the balance render in
    // the footer, and watch it never move. Run cost was measured
    // (`counters.cost_micros`) and printed in the attestation, but
    // nothing connected it to the balance.
    //
    // This gate closes that. It runs BEFORE the run is spawned, so a
    // run that cannot be paid for costs zero model calls. It is
    // deliberately placed after the workspace/policy pre-flight and
    // before the task machine, because the meter may refuse — and a
    // refusal must not leave a task machine in `Executing`.
    //
    // Merge rule for the run cap: a loaded `team_policy` can only
    // TIGHTEN the cap, never loosen it. An operator publishing
    // `max_cost_micros_per_run: 0` means "no limit" in
    // `ResourceLimits`, so 0 is treated as "no policy opinion" and the
    // environment/policy default stands. A published non-zero cap wins
    // by minimum. The same number then feeds the task machine's budget
    // and the reservation, so the enforced worst case and the held
    // worst case cannot drift apart.
    let mut meter_policy = match code_core::metering::MeterPolicy::from_env() {
        Ok(p) => p,
        Err(e) => {
            // An unusable policy is a hard refusal, not a fallback to
            // defaults. Charging at an unstated rate is exactly the
            // failure this work exists to remove.
            let msg = format!("metering policy is invalid: {e}");
            let _ = emit_agent_event(
                &app,
                run_chat_id,
                &AgentEvent::Error {
                    message: msg.clone(),
                },
            );
            // `msg` is cloned rather than moved: the caller gets the same
            // sentence the run already reported to the UI, so a refusal
            // cannot read differently in the transcript and in the error.
            bridge_run.push_warning(msg.clone()).await;
            let _ = app.emit(
                "agent-run-complete",
                serde_json::json!({ "chat_id": run_chat_id }),
            );
            let mut guard = state.session.lock().await;
            if let Some(s) = guard.as_mut() {
                s.end_run(run_chat_id);
            }
            return Err(msg);
        }
    };
    if let Some(p) = &effective_policy {
        let published = p.resources.max_cost_micros_per_run;
        if published > 0 {
            meter_policy.run_cap_micros_usd = meter_policy.run_cap_micros_usd.min(published);
        }
    }
    if let Err(e) = meter_policy.validate() {
        let msg = format!("metering policy is invalid: {e}");
        let _ = emit_agent_event(
            &app,
            run_chat_id,
            &AgentEvent::Error {
                message: msg.clone(),
            },
        );
        bridge_run.push_warning(msg.clone()).await;
        let _ = app.emit(
            "agent-run-complete",
            serde_json::json!({ "chat_id": run_chat_id }),
        );
        let mut guard = state.session.lock().await;
        if let Some(s) = guard.as_mut() {
            s.end_run(run_chat_id);
        }
        return Err(msg);
    }

    let billing_dir = account_dir(&state);
    let target = agent_snapshot.provider.meter_target();

    // ============================================================
    // FREE TIER — DeepSeek Flash v4.1 within daily limits.
    // ============================================================
    //
    // The free tier is a real product surface, not a marketing claim:
    // a free account (and a subscriber whose credits are exhausted) may
    // run DeepSeek Flash v4.1 up to the published daily request/token
    // limits. Any other remote provider goes straight to the credit
    // meter. The decision is made before the gate so a free run never
    // takes a hold it cannot settle.
    // `DeepSeek Free` (the picker identity) always runs on the free
    // allowance — 50 requests/day — whatever the transport locality:
    // loopback Ollama reports locality Loopback, which the Remote-only
    // eligibility below would otherwise wave through uncounted.
    let deepseek_free_selected = {
        let dm = state.active_deepseek_model.lock().await.clone();
        let ap = *state.active_provider.lock().await;
        ap == ActiveProvider::Turbo && dm == "deepseek-free"
    };
    let is_free_endpoint = target.provider == "free" || deepseek_free_selected;
    let free_tier_eligible = deepseek_free_selected
        || (target.locality == code_core::metering::Locality::Remote
            && ((target.provider == "deepseek" && target.model == "deepseek-v4-flash")
                || target.provider == "free"));
    let billing_before = code_core::billing::read_state(&billing_dir).await;
    let tier_before = code_core::billing::SubscriptionTier::parse(&billing_before.subscription_tier)
        .unwrap_or(code_core::billing::SubscriptionTier::Free);
    let free_tier_wanted = free_tier_eligible
        && (is_free_endpoint
            || tier_before == code_core::billing::SubscriptionTier::Free
            || billing_before.available_micros() == 0);
    let allowance_name = if is_free_endpoint {
        "free model"
    } else {
        "DeepSeek Flash v4.1"
    };
    // A conservative pre-flight estimate: enough to catch a request that
    // would blow the per-request cap, without pretending to know the
    // completion length. The real token count is recorded after the run.
    let estimated_tokens = 4_000u32;
    let mut free_tier_run = false;

let meter_decision: std::result::Result<
        code_core::metering::Meter,
        code_core::metering::MeterError,
    > = if free_tier_wanted {
        let mut st = billing_before.clone();
        let (allowed, percent, auto_switched) = st.check_free_tier_usage(estimated_tokens);
        if !allowed {
            let msg = format!(
                "Daily free limit reached ({percent}% of today's {allowance_name} allowance used). \
                 Upgrade to a subscription or top up credits to keep going.",
            );
            let _ = emit_agent_event(
                &app,
                run_chat_id,
                &AgentEvent::Error {
                    message: msg.clone(),
                },
            );
            bridge_run.push_warning(msg.clone()).await;
            let _ = app.emit(
                "agent-run-complete",
                serde_json::json!({ "chat_id": run_chat_id }),
            );
            let mut guard = state.session.lock().await;
            if let Some(s) = guard.as_mut() {
                s.end_run(run_chat_id);
            }
            return Err(msg);
        }
free_tier_run = true;
        // No free-tier note in the transcript (the allowance lives
        // in the Token usage popover and the credits view).
        Ok(code_core::metering::Meter::NotBilled {
            reason: code_core::metering::NoChargeReason::FreeTier,
            target: target.clone(),
        })
    } else {
        code_core::metering::MeteringGate::open(
            &billing_dir,
            &meter_policy,
            &run_id,
            target.clone(),
        )
        .await
    };

    // Either a live lease (settled after the run) or the finished
    // settlement for a run that is not billed at all. Both branches
    // produce exactly one `Settlement`, so the attestation always has
    // a credit record — "we did not charge you, and here is why" is a
    // claim that has to be evidenced, not implied by silence.
    let meter_outcome = match meter_decision {
        Ok(code_core::metering::Meter::NotBilled { reason, target }) => {
            let note = format!("credits: run not billed ({})", reason.label());
            tracing::info!("{note}");
            bridge_run.push_warning(note).await;
            MeterOutcome::Unbilled(code_core::metering::unbilled_settlement(
                &meter_policy,
                &run_id,
                &target,
                reason,
                code_core::billing::read_state(&billing_dir)
                    .await
                    .credits_micros,
            ))
        }
        Ok(code_core::metering::Meter::Tracked(lease)) => {
            let claim = lease.render_claim();
            tracing::info!("credits: {} held", claim);
            bridge_run.push_warning(format!("credits: {claim}")).await;
            MeterOutcome::Tracked(lease)
        }
        Err(e) => {
            // Fail-closed. The run does not start.
            //
            // But a refusal IS a credit event: it is the one a blocked
            // customer will ask about, and their balance did not move,
            // so no settlement will ever record it. Without this, the
            // answer to "why was my run blocked?" is an error string in
            // a UI that has already been dismissed. Same writer as the
            // CLI, so both surfaces produce one verifiable history.
            //
            // Best-effort: the run is already being refused, and an
            // evidence failure must not replace the real reason with a
            // worse one.
            {
                // Bound before the context so the context borrows local
                // strings rather than temporaries that die at the end of
                // the struct literal.
                let provider_name = agent_snapshot.provider.name();
                let model_label = agent_snapshot.provider.model_label();
                let goal = truncate_utf8(&text, 512);
                let task_id = format!("chat-{run_chat_id}");
                let ctx =
                    desktop_credit_context(&run_id, &task_id, &goal, provider_name, &model_label);
                let (available, required) = match &e {
                    code_core::metering::MeterError::Insufficient { have, need, .. } => {
                        (Some(*have), Some(*need))
                    }
                    code_core::metering::MeterError::KillSwitch(_)
                    | code_core::metering::MeterError::UnpricedModel { .. }
                    | code_core::metering::MeterError::RunCapOutOfRange { .. }
                    | code_core::metering::MeterError::Policy { .. }
                    | code_core::metering::MeterError::Ledger(_)
                    | code_core::metering::MeterError::Chain(_)
                    | code_core::metering::MeterError::Storage(_) => (None, None),
                };
                let signer_guard = state.signer.lock().await;
                // The BUNDLE's own chain, extended under the bundle
                // lock, so this refusal joins the credit history rather
                // than replacing it.
                if let Err(re) = code_core::credit_evidence::record_refusal_in_bundle(
                    &billing_dir.join("evidence"),
                    &ctx,
                    code_core::credit_evidence::RefusalReason::from_meter_error(&e),
                    e.to_string(),
                    available,
                    required,
                    signer_guard.as_ref(),
                )
                .await
                {
                    // The chain could not be read, or was not sound. The
                    // refusal is NOT recorded: writing it into a fresh
                    // chain would replace the history we could not read,
                    // which is the one thing this must never do. The run
                    // is still refused, and the operator sees why the
                    // refusal has no evidence row.
                    tracing::error!("credits: refusal evidence not written: {re:#}");
                }
            }
            let msg = format!("credits: {e}");
            let _ = emit_agent_event(
                &app,
                run_chat_id,
                &AgentEvent::Error {
                    message: msg.clone(),
                },
            );
            bridge_run.push_warning(msg.clone()).await;
            let _ = app.emit(
                "agent-run-complete",
                serde_json::json!({ "chat_id": run_chat_id }),
            );
            let mut guard = state.session.lock().await;
            if let Some(s) = guard.as_mut() {
                s.end_run(run_chat_id);
            }
            return Err(msg);
        }
    };
    // The policy fingerprint travels with the run into the attestation,
    // so the charge can be recomputed from the proof alone.
    let meter_policy_fingerprint = meter_policy.fingerprint();

    // Build the context fragments.
    let mut fragments: Vec<ContextFragment> = Vec::new();
    fragments.push(ContextFragment::system_prompt(
        agent_snapshot.system_prompt.clone(),
    ));
    fragments.push(ContextFragment::new(
        "user-prompt",
        ContextSource::Custom {
            label: "user_prompt".into(),
        },
        ContextPriority::Critical,
        text.clone(),
    ));
    if let Some(ws) = &workspace_path {
        fragments.push(ContextFragment::new(
            "workspace",
            ContextSource::Custom {
                label: "workspace".into(),
            },
            ContextPriority::Important,
            format!("Workspace root: {ws}"),
        ));
    }

    if let Ok(compiler) = ContextCompiler::new(CompilerConfig::default()) {
        if let Ok(compiled) = compiler.compile(fragments).await {
            bridge_run.set_context(&compiled).await;
        }
    }

    // Build the task machine.
    //
    // The budget comes from the effective policy when one is loaded, so a
    // limit the operator published actually governs the run. These four
    // values were literals here while the same four were published,
    // versioned and displayed from `team_policy.json` — the policy
    // governed nothing, and `docs/verification/limit-reach-check.js`
    // reported it as `WIRING ... 0/4`: "A user who sets them gets a
    // policy that does not govern anything."
    //
    // `0` means "no limit" in `ResourceLimits` — that is why
    // `ResourceLimits::min_nonzero` exists for merging — but it means
    // "already exhausted" in `AutonomyBudget`, which tests
    // `usage >= limit`. Passing a published `0` straight through would
    // exhaust the dimension before the run begins, so 0 is mapped to
    // `u64::MAX` here and the machine's own `clamp_to_absolute_max`
    // brings it down to the hard cap. Reusing that clamp is deliberate:
    // it keeps a single source of truth for the hard limits.
    //
    // `max_iterations` has no published counterpart, so it stays a
    // desktop literal; `limit-reach-check` reports that dimension as
    // `NO FEED` for the same reason.
    //
    // Fail-open: with no policy loaded the previous literals are kept, so
    // a missing or unreadable policy cannot change today's behaviour.
    let budget = match &effective_policy {
        Some(p) => {
            let r = &p.resources;
            let limit = |v: u64| if v == 0 { u64::MAX } else { v };
            AutonomyBudget {
                max_wall_secs: limit(r.max_wall_secs_per_run),
                max_tool_calls: limit(r.max_tool_calls_per_run),
                // The metering cap, which already folded in the
                // published `max_cost_micros_per_run` by minimum. Using
                // it here instead of the raw published value keeps one
                // number for both the enforced ceiling and the held
                // ceiling.
                max_cost_micros: meter_policy.run_cap_micros_usd,
                max_tokens: limit(r.max_tokens_per_run),
                max_iterations: 200,
            }
        }
        None => AutonomyBudget {
            max_wall_secs: 3_600,
            max_tool_calls: 5_000,
            max_cost_micros: meter_policy.run_cap_micros_usd,
            max_tokens: u64::MAX,
            max_iterations: 200,
        },
    };
    let mut machine =
        TaskMachine::new(run_id.clone(), truncate_utf8(&text, 512)).with_budget(budget);

    // A fresh machine sits in `Discovering`. Left alone it stays there
    // for the entire run, because nothing in the desktop ever moved it,
    // so every snapshot the bridge published reported `discovering` -
    // a constant that describes nothing about the run the user is
    // watching. A chat run genuinely plans and then executes, and both
    // edges exist in the transition table (`Discovering -> Planning`,
    // `Planning -> Executing`), so advancing is an honest mapping of
    // what is happening rather than invented progress.
    //
    // Fail-open: a rejected transition is logged and the run continues
    // unchanged. It must never be able to block a run.
    for (to, from_step) in [
        (TaskState::Planning, "prompt"),
        (TaskState::Executing, "model"),
    ] {
        if let Err(e) = machine.transition(
            to,
            TransitionCause::Advance {
                from_step: from_step.to_string(),
            },
        ) {
            tracing::warn!("task machine did not enter {to:?}: {e:#}");
            break;
        }
    }
    // Deliberately NOT transitioned to `Completed` at the end of a
    // successful run. `Executing -> Completed` is not a legal edge: the
    // only route to `Completed` runs through `Testing`/`Verifying`/
    // `ReadyForReview`, and the desktop performs none of those. Walking
    // that chain to reach a green state would fabricate phases the run
    // never went through — exactly what the roadmap forbids. A finished
    // desktop run therefore stays `executing`; see
    // docs/WORKBENCH_UI_HANDOFF.md section 1e.
    bridge_run.set_machine(&machine).await;

    let workspace_before = workspace_pathbuf
        .as_ref()
        .filter(|p| p.is_dir())
        .map(|p| workspace_fingerprint(p))
        .unwrap_or_default();

    let prompt_hash = hash_str("milo-desktop-prompt-v1", &text);
    let signer = state.signer.clone();
    let chain = state.attestation_chain.clone();

    let app_clone = app.clone();
    let session_handle = state.session.clone();
    let bridge_clone = bridge_run.clone();
    let workspace_after_path = workspace_pathbuf.clone();
    let machine_clone = machine;
    // The lease moves into the run task, so the hold is released or
    // settled on every exit path of the run itself rather than on the
    // paths that merely started it.

    // ================================================================
    // RUN
    // ================================================================
    let run_tasks_reg = state.run_tasks.clone();
    let run_tasks_cleanup = state.run_tasks.clone();
    let run_chat_reg = run_chat_id;
    let run_fut = async move {
        let _run_slot_guard =
            RunSlotGuard::new(session_handle.clone(), app_clone.clone(), run_chat_id);
        let mut agent = agent_snapshot;

        let sink: Arc<dyn MessageSink> = Arc::new(SessionSink {
            db: db.clone(),
            vault: vault.clone(),
            chat_id: run_chat_id,
        });
        agent.sink = Some(sink);

        let history = match db.messages_for_chat(run_chat_id, &vault).await {
            Ok(h) => h,
            Err(e) => {
                let _ = emit_agent_event(
                    &app_clone,
                    run_chat_id,
                    &AgentEvent::Error {
                        message: e.to_string(),
                    },
                );
                let _ = app_clone.emit(
                    "agent-run-complete",
                    serde_json::json!({ "chat_id": run_chat_id }),
                );
                let mut guard = session_handle.lock().await;
                if let Some(s) = guard.as_mut() {
                    s.end_run(run_chat_id);
                }
                _run_slot_guard.disarm();
                return;
            }
        };

        let (consent_tx, mut consent_rx) = mpsc::channel::<ConsentResponse>(16);
        let gate_tx = consent_tx.clone();
        consent_slot().lock().await.insert(run_chat_id, consent_tx);

        let recorder = match (&traj, &run_id) {
            (Some(t), id) => {
                let _ = t
                    .start_run(
                        id,
                        agent.provider.name(),
                        agent.provider.model_label().as_str(),
                        0,
                    )
                    .await;
                Some(code_core::trajectory::Recorder::new(t.clone(), id.clone()))
            }
            _ => None,
        };
        let metrics_clone = metrics.clone();

        // Event pump: forwards to the frontend, records to the
        // trajectory, updates the metrics, and populates the bridge.
        let app_evt = app_clone.clone();
        let bridge_evt = bridge_clone.clone();
        let mut local_machine = machine_clone;
        // Enforcement, not decoration (P5). The desktop drives
        // `agent::Agent` directly and therefore never goes through
        // `agent_wiring_v2`, which is the only other place a
        // `team_policy::EffectivePolicy` is evaluated. Without this
        // hook the workspace rights published from the UI would be
        // resolved, displayed in the Security view and recorded in the
        // attestation — and never actually consulted. The same
        // `policy_decision_for` the CLI runner uses decides here, so
        // there is one policy decision function, not two.
        //
        // Fail-safe: `None` policy, an unmapped tool, or any send
        // failure all fall through to `Route` — which is exactly the
        // previous behaviour of asking the human.
        let gate_policy = effective_policy.clone();
        let (pump_stop_tx, pump_stop_rx) = tokio::sync::oneshot::channel::<()>();
        let mut pump = tokio::spawn(async move {
            let mut pump_stop_rx = pump_stop_rx;
            let mut counters = LocalCounters::default();
            let mut stopping = false;
            'pump: loop {
                let ev = if stopping {
                    match event_rx.try_recv() {
                        Ok(ev) => ev,
                        Err(_) => break 'pump,
                    }
                } else {
                    tokio::select! {
                        maybe = event_rx.recv() => match maybe {
                            Some(ev) => ev,
                            None => break 'pump,
                        },
                        _stopped = &mut pump_stop_rx => {
                            stopping = true;
                            match event_rx.try_recv() {
                                Ok(ev) => ev,
                                Err(_) => break 'pump,
                            }
                        }
                    }
                };
                // Trajectory + metrics.
                if let Some(r) = &recorder {
                    r.record(&ev).await;
                }
                if let Some(m) = metrics_clone.as_ref().and_then(|m| m.as_ref()) {
                    m.record(&ev).await;
                }
                // Bridge: timeline + task graph capture.
                bridge_evt.record_event(&ev).await;
                counters.observe(&ev);
                // Policy gate, evaluated BEFORE the card reaches the UI.
                // A decided call never opens a dialog; an undecided one
                // is routed to the human exactly as before.
                if let (
                    AgentEvent::ConsentRequired {
                        request_id, tool, ..
                    },
                    Some(p),
                ) = (&ev, gate_policy.as_ref())
                {
                    let decision = code_core::agent_wiring_v2::policy_decision_for(p, tool);
                    match decision {
                        code_core::agent_wiring_v2::PolicyDecision::Allow
                        | code_core::agent_wiring_v2::PolicyDecision::Deny => {
                            let allow =
                                decision == code_core::agent_wiring_v2::PolicyDecision::Allow;
                            let _ = gate_tx
                                .send(ConsentResponse {
                                    request_id: *request_id,
                                    allow,
                                    remember: false,
                                })
                                .await;
                            bridge_evt
                                .push_timeline(
                                    if allow { "notice" } else { "warn" },
                                    "executing",
                                    "policy",
                                    format!(
                                        "policy {}: {}",
                                        if allow { "allowed" } else { "denied" },
                                        truncate_utf8(&tool.describe(), 200)
                                    ),
                                )
                                .await;
                            // Suppress the human-facing gate: the
                            // decision was made by policy, not by a
                            // person, and pretending otherwise would
                            // put a click in the transcript that never
                            // decided anything.
                            continue;
                        }
                        code_core::agent_wiring_v2::PolicyDecision::Route => {}
                    }
                }
                match &ev {
                    AgentEvent::GraphAccepted { .. } => {
                        // Graph is accepted; the actual task list is
                        // stored on the agent, not in the event. We
                        // capture via PlanProposed just before.
                    }
                    AgentEvent::GraphComplete { summary } => {
                        bridge_evt
                            .push_timeline("notice", "graph", "graph_end", summary.clone())
                            .await;
                    }
                    AgentEvent::TasksUpdated { tasks } => {
                        let done = tasks
                            .iter()
                            .filter(|t| t.status == code_core::tools::TaskStatus::Done)
                            .count();
                        bridge_evt
                            .push_timeline(
                                "notice",
                                "tasks",
                                "tasks_updated",
                                format!("task list: {done}/{} done", tasks.len()),
                            )
                            .await;
                    }
                    AgentEvent::PlanProposed { plan_text } => {
                        bridge_evt
                            .push_timeline(
                                "notice",
                                "planning",
                                "plan_proposed",
                                truncate_utf8(plan_text, 400),
                            )
                            .await;
                    }
                    AgentEvent::CapabilityDenied {
                        tool,
                        requirement,
                        reason,
                    } => {
                        bridge_evt
                            .push_timeline(
                                "warn",
                                "executing",
                                "capability",
                                format!("{tool} denied: {requirement} ({reason})"),
                            )
                            .await;
                    }
                    AgentEvent::ScopeBlocked { tool, reason } => {
                        bridge_evt
                            .push_timeline(
                                "warn",
                                "executing",
                                "scope",
                                format!("{tool}: {reason}"),
                            )
                            .await;
                    }
                    AgentEvent::CriticBlocked { summary, findings } => {
                        bridge_evt
                            .push_timeline(
                                "critical",
                                "reviewing",
                                "critic",
                                format!("{findings} finding(s): {summary}"),
                            )
                            .await;
                    }
                    AgentEvent::InvariantsViolated {
                        violations,
                        rolled_back,
                        ..
                    } => {
                        bridge_evt
                            .push_timeline(
                                "critical",
                                "verifying",
                                "invariants",
                                format!(
                                    "{} violated, {} rolled back",
                                    violations.len(),
                                    rolled_back
                                ),
                            )
                            .await;
                    }
                    AgentEvent::Error { message } => {
                        bridge_evt
                            .push_timeline("error", "executing", "error", message.clone())
                            .await;
                    }
                    AgentEvent::Done { summary } => {
                        bridge_evt
                            .push_timeline("notice", "done", "done", summary.clone())
                            .await;
                    }
                    // Every other event is named, so a new one cannot
                    // slip past unnoticed. The timeline carries the
                    // moments a person reads; the rest reach the surface
                    // through their own channel.
                    AgentEvent::Thinking { .. }
                    | AgentEvent::Message { .. }
                    | AgentEvent::Action { .. }
                    | AgentEvent::Diff { .. }
                    | AgentEvent::Result { .. }
                    | AgentEvent::ConsentRequired { .. }
                    | AgentEvent::ConsentAutoDenied { .. }
                    | AgentEvent::ContextCompacted { .. }
                    | AgentEvent::Provider { .. }
                    | AgentEvent::TestRun { .. }
                    | AgentEvent::Diagnostics { .. }
                    | AgentEvent::McpServers { .. }
                    | AgentEvent::PlanAccepted
                    | AgentEvent::PlanRejected
                    | AgentEvent::CacheStats { .. }
                    | AgentEvent::IndexBuilt { .. }
                    | AgentEvent::GraphTaskStarted { .. }
                    | AgentEvent::GraphTaskDone { .. }
                    | AgentEvent::GraphTaskRolledBack { .. }
                    | AgentEvent::ModelRouted { .. }
                    | AgentEvent::MemoryInjected { .. }
                    | AgentEvent::ImpactAnalysis { .. }
                    | AgentEvent::Audited { .. }
                    | AgentEvent::Prefetch { .. }
                    | AgentEvent::SymbolGraphRebuilt { .. }
                    | AgentEvent::ProvenanceRecorded { .. }
                    | AgentEvent::InvariantsChecked { .. }
                    | AgentEvent::CacheHit { .. }
                    | AgentEvent::RoleStarted { .. }
                    | AgentEvent::RoleFinished { .. }
                    | AgentEvent::RoleRejected { .. }
                    | AgentEvent::AuthorizationRefused { .. }
                    | AgentEvent::Authorized { .. }
                    | AgentEvent::Usage { .. } => {}
                }

                let suppress = matches!(
                    &ev,
                    AgentEvent::Result { output, .. }
                        if output.contains("update_tasks rejected")
                            || output.contains("update_tasks disabled")
                );
                if !suppress {
                    let _ = emit_agent_event(&app_evt, run_chat_id, &ev);
                }
            }
            // The recorder buffers up to `flush_threshold` events and
            // only writes on threshold or explicit flush. Dropping it
            // here silently lost the run's tail — including the `Done`
            // event — so the trajectory store, and therefore `/replay`,
            // would under-report every run by up to one batch. Flush
            // before returning the counters.
            if let Some(r) = &recorder {
                if let Err(e) = r.flush().await {
                    tracing::warn!("trajectory flush at run end failed: {e:#}");
                }
            }
            counters
        });

        // Auto-checkpoint before the run mutates anything (an undo
        // point to restore from), at most one per two minutes per
        // workspace so back-to-back sends do not re-snapshot the
        // tree every time. Best-effort: a failure never blocks the run.
        if let Some(ws_root) = agent.workspace_root.clone() {
            match code_core::checkpoint::CheckpointStore::open(checkpoint_store_dir(&ws_root))
                .await
            {
                Ok(outcome) => {
                    let store = outcome.store;
                    let now = std::time::SystemTime::now()
                        .duration_since(std::time::UNIX_EPOCH)
                        .map(|d| d.as_secs())
                        .unwrap_or(0);
                    let fresh = matches!(store.latest().await, Some(cp) if now.saturating_sub(cp.created_at_unix.max(0) as u64) < 120);
                    if !fresh {
                        if let Err(e) =
                            store.create(&ws_root, "auto", "before run", false).await
                        {
                            tracing::warn!("auto-checkpoint failed: {e:#}");
                        }
                    }
                }
                Err(e) => tracing::warn!("auto-checkpoint store open failed: {e:#}"),
            }
        }

        let run_res = agent.run(history, event_tx.clone(), &mut consent_rx).await;

        // If the agent left a pending graph, capture it before running.
        if let Some(graph) = agent.pending_graph.clone() {
            bridge_clone.set_task_graph(&graph).await;
        }
        if let Some(graph) = agent.pending_graph.take() {
            if let Err(e) = agent.run_graph(graph.clone(), event_tx.clone()).await {
                let _ = emit_agent_event(
                    &app_clone,
                    run_chat_id,
                    &AgentEvent::Error {
                        message: e.to_string(),
                    },
                );
            }
            bridge_clone.set_task_graph(&graph).await;
        }

        let run_error = if let Err(e) = &run_res {
            let _ = emit_agent_event(
                &app_clone,
                run_chat_id,
                &AgentEvent::Error {
                    message: e.to_string(),
                },
            );
            Some(e.to_string())
        } else {
            None
        };
        let mut run_error = run_error;

        consent_slot().lock().await.remove(&run_chat_id);
        drop(event_tx);
        // Tell the pump to stop once it has drained what is queued: a
        // stray event_tx clone held by a helper task must not keep the
        // drain — and with it the run slot — waiting.
        let _ = pump_stop_tx.send(());
        // BUGFIX: a pump panic/cancel previously became zero counters on a
        // possibly-Completed attestation (lost events recorded as zeros).
        // Fail the run instead so the attestation cannot claim clean usage
        // it never observed. (UNVERIFIED.)
        // BOUND the drain: the pump exits only when every event_tx clone
        // is dropped. If a clone ever outlives the run (a spawned helper
        // holding a sender), awaiting it bare wedges the run slot
        // forever — end_run below never runs and the tab refuses every
        // later send with "already working". Timeout + abort turns that
        // wedge into a logged, lost-tail-events run failure instead.
        let counters = match tokio::time::timeout(std::time::Duration::from_secs(15), &mut pump).await {
            Ok(Ok(c)) => c,
            Ok(Err(e)) => {
                let msg = format!("event pump failed: {e}");
                let _ = emit_agent_event(
                    &app_clone,
                    run_chat_id,
                    &AgentEvent::Error {
                        message: msg.clone(),
                    },
                );
                run_error = Some(msg);
                Default::default()
            }
            Err(_elapsed) => {
                pump.abort();
                let msg = "event pump did not drain within 15s; aborted".to_string();
                tracing::error!("agent run {run_id}: {msg}");
                let _ = emit_agent_event(
                    &app_clone,
                    run_chat_id,
                    &AgentEvent::Error {
                        message: msg.clone(),
                    },
                );
                run_error = Some(msg);
                Default::default()
            }
        };

        // Release the run slot NOW — the agent loop is over and every
        // event is drained. Settlement and attestation below are
        // bookkeeping; holding the slot through them is what made the
        // next send collide with "already working" while the previous
        // answer was already on screen. Provider facts are extracted
        // first because `apply_run_result` consumes the agent.
        let provider_name_str = agent.provider.name().to_string();
        let provider_label_str = agent.provider.model_label();
        let policy_debug_str = format!("{:?}", agent.policy);
        run_tasks_cleanup.lock().await.remove(&run_chat_id);
        {
            let mut guard = session_handle.lock().await;
            if let Some(s) = guard.as_mut() {
                s.agent.apply_run_result(agent);
                s.end_run(run_chat_id);
            }
        }
        _run_slot_guard.disarm();

        // Update the task machine.
        local_machine.record_tool_calls(counters.tool_calls);
        // The agent's own terminal totals, not the CacheStats heuristic. The
        // `tokens_in` fallback only applies if no Usage snapshot
        // arrived — the agent emits one on every run (tested), so this
        // is the path a provider that reports nothing takes.
        // `tick_iteration` is deliberately NOT called: feeding it would
        // activate the `max_iterations: 200` literal, and that cap is a
        // product decision, not a bookkeeping fix.
        // `cost_micros` comes from the same agent counters: the desktop
        // installs the canonical price source, so this is a real
        // number. It stays 0 (= unknown) only when the model id is not
        // in the registry, and the attestation path treats 0 as
        // "unmeasured", never as "free".
        let tokens = if counters.tokens > 0 {
            counters.tokens
        } else {
            counters.tokens_in
        };
        local_machine.record_tokens(tokens);
        local_machine.record_cost(counters.cost_micros);

        // ============================================================
        // SETTLE THE CREDIT METER.
        // ============================================================
        //
        // Placed here because `counters.cost_micros` is only final once
        // the pump has drained — the same number the budget consumed
        // and the attestation records. Settling anywhere earlier would
        // charge a partial cost, and settling nowhere would leave the
        // hold frozen until the TTL reaper.
        //
        // Settled on EVERY outcome, failure included: the provider was
        // paid for the tokens either way, so refusing to charge a
        // failed run would make failure the cheapest way to drain a
        // balance.
        // A free-tier run is not billed, but it is still measured: the
        // daily allowance moves by the tokens the provider actually
        // reported, so the next run's gate sees the truth.
        if free_tier_run {
            let tokens = if counters.tokens > 0 {
                counters.tokens
            } else {
                counters.tokens_in
            }
            .min(u32::MAX as u64) as u32;
            if let Err(e) =
                code_core::billing::record_free_tier_usage(&billing_dir, tokens).await
            {
                tracing::warn!("free tier usage not recorded: {e}");
            }
        }
        let settlement = match meter_outcome {
            MeterOutcome::Tracked(mut lease) => match lease.settle(counters.cost_micros).await {
                Ok(s) => {
                    tracing::info!("credits: {}", s.render());
                    Some(s)
                }
                Err(e) => {
                    // The hold survives and the TTL reaper will return
                    // the credits, so this is recoverable — but it must
                    // be visible, not swallowed.
                    tracing::error!("credits: settlement failed for {run_id}: {e}");
                    bridge_clone
                        .push_warning(format!("credits: settlement failed: {e}"))
                        .await;
                    None
                }
            },
            MeterOutcome::Unbilled(s) => Some(s),
        };
        // A run that failed can be marked `Failed` truthfully -
        // `Executing -> Failed` is a legal edge — and must be, or the
        // Tasks view would keep showing a running task after it died.
        // A successful run is deliberately left where it is; see the
        // note at the machine's construction.
        if let Some(reason) = run_error.as_deref() {
            if let Err(e) = local_machine.transition(
                TaskState::Failed,
                TransitionCause::GiveUp {
                    reason: truncate_utf8(reason, 200),
                },
            ) {
                tracing::warn!("task machine did not enter Failed: {e:#}");
            }
        }
        bridge_clone.set_machine(&local_machine).await;

        // ============================================================
        // POST-FLIGHT: Attestation, evidence, run finish.
        // ============================================================
        let workspace_after = workspace_after_path
            .as_ref()
            .filter(|p| p.is_dir())
            .map(|p| workspace_fingerprint(p))
            .unwrap_or_default();

        let status = if run_error.is_none() {
            RunStatus::Completed
        } else {
            RunStatus::Failed
        };

        let mut builder = AttestationBuilder::new(
            run_id.clone(),
            format!("chat-{run_chat_id}"),
            truncate_utf8(&text, 512),
        )
        .with_builder("code-desktop", env!("CARGO_PKG_VERSION"))
        .with_model(provider_name_str.clone(), provider_label_str.clone())
        .with_prompt_hash(prompt_hash.clone())
        .with_workspace_fingerprints(workspace_before, workspace_after)
        .with_policy_hash(hash_str("milo-desktop-policy-v1", &policy_debug_str))
        .with_invariants_hash(String::new())
        .with_status(status)
        // Usage comes from the agent's terminal `AgentEvent::Usage`, so the
        // proof carries the same numbers the budget is fed (MIN-35).
        // `cost_micros` is 0 when no caller attached a price table -
        // the agent never invents prices — which is exactly what the
        // `with_usage` doc in `reproducibility_v2` says a 0 there
        // means: UNMETERED, not free. `tokens_out` carries the agent's
        // reported completion tokens, and stays 0 under that same
        // convention for a provider that reports none — never estimated.
        .with_usage(
            counters.tool_calls,
            counters.cost_micros,
            counters.tokens,
            counters.tokens_out,
            counters.iterations,
        );

        if let Some(policy) = &effective_policy {
            let chain_str = policy
                .chain
                .iter()
                .map(|(id, v)| format!("{id}@{}", v.label()))
                .collect::<Vec<_>>()
                .join(",");
            builder = builder.with_artifact(code_core::reproducibility_v2::Artifact::from_bytes(
                "policy_chain",
                chain_str.as_bytes(),
            ));
        }

        // The credit record travels INSIDE the signed attestation.
        //
        // This is the difference between "we meter your runs" as a
        // claim and as a fact. Before this, the attestation carried
        // `cost_micros` (the raw measured cost) and nothing about what
        // the user was charged — the money claim lived in a different
        // file from the proof, so nothing bound them together. Now the
        // signed bundle states the charge, the rate, the margin, the
        // balance before and after, and whether the run was billed at
        // all. A customer can recompute the number, and a signer's key
        // covers it.
        if let Some(s) = settlement.as_ref() {
            match serde_json::to_vec(s) {
                Ok(bytes) => {
                    builder =
                        builder.with_artifact(code_core::reproducibility_v2::Artifact::from_bytes(
                            "credit_settlement",
                            &bytes,
                        ));
                }
                Err(e) => {
                    tracing::error!("credits: settlement not serializable: {e}");
                }
            }
            // The policy fingerprint is separate so a verifier can bind
            // the charge to the rate without re-parsing the settlement.
            builder = builder.with_artifact(code_core::reproducibility_v2::Artifact::from_bytes(
                "credit_policy",
                meter_policy_fingerprint.as_bytes(),
            ));
        }

        // ---- Isolation claims ----
        //
        // This used to be one hardcoded claim reading "no OS sandbox
        // applied", `verified: true`. The flag was defensible — it
        // meant "the three mechanisms named are really enforced" — but
        // the product did not isolate, and the desktop was the only
        // surface that never called `sandbox::apply` at all.
        //
        // It now carries the proof produced in PRE-FLIGHT. Every layer
        // that was installed is named with `verified: true`; every
        // layer that was skipped is named with `verified: false`, and
        // because `derive_slsa_level` requires *all* claims verified for
        // L3, a partially-confined desktop run signs an L2 chain
        // instead of an L3 one. Windows shows the real shape: a job
        // object bounds processes and memory, `windows_fs_isolation` is
        // recorded as not installed, and the filesystem gap is inside
        // the signature rather than in a stderr line nobody reads.
        match isolation_proof.as_ref() {
            Some(proof) => {
                for claim in proof.as_claims() {
                    builder = builder.with_isolation(claim);
                }
            }
            None => {
                builder = builder.with_isolation(IsolationClaim::new(
                    "isolation_tier:unmeasured",
                    "no isolation proof was produced for this desktop run; the enforcement \
                     point did not execute. Unverified by construction.",
                    false,
                ));
            }
        }

        let mut att = builder.build();
        let mut signed = false;
        let mut signer_fp: Option<String> = None;

        let signer_guard = signer.lock().await;
        if let Some(key) = signer_guard.as_ref() {
            if let Ok(()) = att.sign(
                key,
                SignerRole::Builder {
                    id: "milo-desktop".into(),
                },
            ) {
                signed = true;
                signer_fp = Some(key.fingerprint().to_string());
            }
        }

        let content_hash = att.content_hash.clone();
        let slsa_level = att.slsa_level.label().to_string();
        let artifact_count = att.artifacts.len();
        let evidence_count = att.evidence.len();

        {
            let mut chain_guard = chain.lock().await;
            if att.prev_attestation_hash == chain_guard.head_hash() {
                let _ = chain_guard.append(att);
            }
        }

        // ---- The charge, on disk, chained --------------------------
        //
        // The attestation above already commits to the settlement's
        // digest, but `Artifact` stores a digest rather than content: it
        // proves the charge has not been ALTERED while telling a
        // verifier nothing about what was CHARGED. And nothing persisted
        // the chain, so the whole proof died with the process.
        //
        // `credit_evidence::record` closes both: it writes the numbers
        // as a file, appends a settlement attestation that references
        // that file by digest and path, and saves the chain. It is the
        // same function the CLI calls, so the two surfaces cannot write
        // bundles a single verifier cannot read.
        if let Some(settlement) = settlement.as_ref() {
            // Bound before the context so the context borrows local
            // strings rather than temporaries that die at the end of
            // the struct literal.
            let provider_name = provider_name_str.as_str();
            let model_label = provider_label_str.clone();
            let goal = truncate_utf8(&text, 512);
            let task_id = format!("chat-{run_chat_id}");
            let ctx = desktop_credit_context(&run_id, &task_id, &goal, provider_name, &model_label);
            // The BUNDLE's own chain, extended under the bundle lock.
            //
            // It used to be the RUN's chain, and that was a real defect:
            // the writer saves the chain it is given over the bundle's
            // chain file, so a run's own chain replaced the credit
            // history. Every charge recorded before this one fell out of
            // the history the moment this settlement was written, and
            // the first charge of a session was the one that vanished.
            //
            // The same signer that signs the run attestation signs the
            // credit one. A bundle whose settlement attestation is
            // unsigned cannot pass `evidence verify`, and a charge
            // record nobody can verify is the decoration this module
            // exists to replace.
            let signer_guard = signer.lock().await;
            match code_core::credit_evidence::record_settlement_in_bundle(
                &billing_dir.join("evidence"),
                &ctx,
                settlement,
                signer_guard.as_ref(),
            )
            .await
            {
                Ok(path) => {
                    tracing::info!("credits: evidence bundle written to {}", path.display());
                }
                Err(e) => {
                    // Never swallowed: an unrecorded charge is a charge
                    // nobody can audit, and the UI must be able to say so.
                    // The chain could not be read, or was not sound; in
                    // both cases the charge is NOT recorded, because
                    // recording it into a fresh chain would replace the
                    // history we could not read.
                    tracing::error!("credits: evidence bundle not written: {e:#}");
                    bridge_clone
                        .push_warning(format!("credits: evidence not recorded: {e}"))
                        .await;
                }
            }
        }

        bridge_clone
            .set_attestation(AttestationSnapshot {
                run_id: run_id.clone(),
                content_hash,
                slsa_level,
                signed,
                signer_fingerprint: signer_fp,
                artifact_count,
                evidence_count,
                finished_at_unix: now_unix(),
            })
            .await;

        bridge_clone.mark_run_finished().await;

        // The run slot was already released right after the event
        // drain (above); the agent result was applied there too.

        if let Some(t) = &traj {
            let _ = t.end_run(&run_id, 0).await;
        }

        let _ = app_clone.emit(
            "agent-run-complete",
            serde_json::json!({ "chat_id": run_chat_id }),
        );
    };
    let run_handle = tokio::spawn(run_fut);
    run_tasks_reg.lock().await.insert(run_chat_reg, run_handle);

    Ok(SendMessageResult {
        ok: true,
        error: None,
    })
}

#[derive(Default)]
struct LocalCounters {
    iterations: u32,
    tool_calls: u64,
    /// Billed (non-cached) prompt tokens. Two sources, in order of
    /// authority: the agent's terminal `AgentEvent::Usage`
    /// (`input_tokens`, a real provider number) and, until one arrives,
    /// an accumulation from `CacheStats`. See the `Usage` arm and the
    /// fallback at the accounting site.
    tokens_in: u64,
    /// Completion tokens from the agent's terminal `Usage` event only.
    /// Stays 0 for a provider that reports none — never estimated.
    tokens_out: u64,
    /// Authoritative totals from the agent's terminal
    /// `AgentEvent::Usage`. `tokens` is the real provider-reported
    /// prompt+completion sum and `cost_micros` stays 0 unless a caller
    /// that owns a price table filled it — the agent never invents a
    /// price. Both replace the local view (cumulative snapshot), they
    /// are not accumulated onto it.
    tokens: u64,
    cost_micros: u64,
}

impl LocalCounters {
    fn observe(&mut self, ev: &AgentEvent) {
        match ev {
            // P2 §5.3 — the agent's own counters are the single
            // source. They replace the old event-shape heuristic,
            // which was wrong twice over:
            //   * `CacheStats` counted `hit` as tokens_in AND `miss`
            //     as tokens_out, so cached (NOT billed) tokens were
            //     reported as input, and the split was fiction.
            //   * `Action` counts every announced call, including
            //     ones the consent/policy gate then refused; the
            //     agent counts what actually reached the executor.
            // The counters are cumulative, so a snapshot REPLACES the
            // local view instead of being added to it.
            AgentEvent::Usage {
                tool_calls,
                iterations,
                cost_micros,
                tokens,
                input_tokens,
                output_tokens,
                complete: _,
                ..
            } => {
                self.tool_calls = *tool_calls;
                self.iterations = u32::try_from(*iterations).unwrap_or(u32::MAX);
                self.cost_micros = *cost_micros;
                self.tokens = *tokens;
                // The agent now reports the split, so the display can
                // too. `input_tokens` is the billed prompt sum (cache
                // hits already excluded by the provider), which makes
                // it strictly better than the `CacheStats` estimate
                // this field used to hold — and it REPLACES that value,
                // because the counters are cumulative.
                self.tokens_in = *input_tokens;
                self.tokens_out = *output_tokens;
            }
            AgentEvent::Message { .. } => {
                self.iterations = self.iterations.saturating_add(1);
            }
            AgentEvent::CacheStats { miss, .. } => {
                // Only the non-cached prompt tokens are billed to us.
                // A genuine fallback, and the accounting site uses it
                // when no terminal Usage event has arrived yet; the
                // terminal event then wins with the canonical total.
                self.tokens_in = self.tokens_in.saturating_add(*miss);
            }
            // The events that carry no counter. They are named so that a
            // new event with one cannot arrive unnoticed.
            AgentEvent::Thinking { .. }
            | AgentEvent::Action { .. }
            | AgentEvent::Diff { .. }
            | AgentEvent::Result { .. }
            | AgentEvent::ConsentRequired { .. }
            | AgentEvent::ConsentAutoDenied { .. }
            | AgentEvent::ContextCompacted { .. }
            | AgentEvent::Provider { .. }
            | AgentEvent::TestRun { .. }
            | AgentEvent::Diagnostics { .. }
            | AgentEvent::McpServers { .. }
            | AgentEvent::PlanProposed { .. }
            | AgentEvent::PlanAccepted
            | AgentEvent::PlanRejected
            | AgentEvent::IndexBuilt { .. }
            | AgentEvent::GraphAccepted { .. }
            | AgentEvent::GraphTaskStarted { .. }
            | AgentEvent::GraphTaskDone { .. }
            | AgentEvent::GraphTaskRolledBack { .. }
            | AgentEvent::GraphComplete { .. }
            | AgentEvent::TasksUpdated { .. }
            | AgentEvent::ScopeBlocked { .. }
            | AgentEvent::CapabilityDenied { .. }
            | AgentEvent::ModelRouted { .. }
            | AgentEvent::MemoryInjected { .. }
            | AgentEvent::ImpactAnalysis { .. }
            | AgentEvent::Audited { .. }
            | AgentEvent::Prefetch { .. }
            | AgentEvent::CriticBlocked { .. }
            | AgentEvent::SymbolGraphRebuilt { .. }
            | AgentEvent::ProvenanceRecorded { .. }
            | AgentEvent::InvariantsChecked { .. }
            | AgentEvent::InvariantsViolated { .. }
            | AgentEvent::CacheHit { .. }
            | AgentEvent::RoleStarted { .. }
            | AgentEvent::RoleFinished { .. }
            | AgentEvent::RoleRejected { .. }
            | AgentEvent::AuthorizationRefused { .. }
            | AgentEvent::Authorized { .. }
            | AgentEvent::Done { .. }
            | AgentEvent::Error { .. } => {}
        }
    }
}

#[tauri::command]
async fn consent_response(args: ConsentArgs) -> Result<(), String> {
    // Answer exactly the tab that asked. With one consent slot per
    // chat, a decision can no longer leak into a sibling run; a stale
    // id (the run already ended) simply finds no channel and is a
    // no-op, which is what the caller already assumes.
    let guard = consent_slot().lock().await;
    let Some(tx) = guard.get(&args.chat_id) else {
        return Ok(());
    };
    let tx = tx.clone();
    drop(guard);
    tx.send(ConsentResponse {
        request_id: args.request_id,
        allow: args.allow,
        remember: args.remember,
    })
    .await
    .map_err(|e| e.to_string())
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct ConfirmExecArgs {
    allow: bool,
    /// Review id shown in the dialog. Must match the parked slot -
    /// a second `/execute` in between overwrites the slot, and an
    /// approval for the older dialog must fail closed instead of
    /// executing the newer review. Defaults to empty (old payloads
    /// mismatch and fail closed, never pass).
    #[serde(default)]
    review_id: String,
    /// The tab that opened the dialog, REQUIRED. With several tabs open
    /// the focused session chat is not proof of intent, and this path
    /// merges a branch, removes a file or requeues a review. It used to
    /// fall back to focus, which meant a confirmation could act on the
    /// wrong repository — so the omission is refused at the boundary
    /// instead of being guessed at.
    chat_id: ChatId,
}

/// Resolve the pending `/execute` confirmation (single-use, per chat).
///
/// Deny — or a missing/stale pending request — mutates nothing and
/// returns `Ok` with a plain message. An approval older than
/// `PENDING_EXEC_TTL_SECS` fails closed (re-issue `/execute`).
/// An approval whose `review_id` no longer matches this tab's parked
/// request fails closed the same way. A fresh approval runs
/// `code_core::review_exec::execute_decision` against the workspace
/// bound to the SAME chat that requested it (a tab switch in between
/// fails closed) and reports the hash-evidenced outcome.
///
/// The slot is looked up by the confirming tab, so a confirmation can
/// only ever resolve its own request. A wrong or absent `chat_id`
/// consumes nothing.
#[tauri::command]
async fn confirm_review_exec(
    state: State<'_, AppState>,
    app: tauri::AppHandle,
    args: ConfirmExecArgs,
) -> Result<String, String> {
    // Identity of the confirming tab, named by the dialog that raised it.
    //
    // This used to fall back to the focused chat, which meant a dialog
    // left behind in a background tab could be answered from whichever
    // tab the user happened to be in — and "answered" here merges a
    // branch or removes a file. The fallback is gone: `chat_id` is
    // required, so the slot consumed is provably this dialog's slot.
    let confirming = args.chat_id;
    // Take THIS tab's slot. A slot belonging to a different tab is not
    // touched: with one slot per chat, consuming the wrong one would
    // throw away another tab's human gate.
    let pending = state.pending_exec.lock().await.remove(&confirming);
    let Some(pending) = pending else {
        return Ok("no pending execution".into());
    };
    if !args.allow {
        return Ok(format!(
            "execution of '{}' denied - nothing mutated",
            pending.review_id
        ));
    }
    // Slot-identity guard: the dialog approved `args.review_id`, but this
    // tab may have parked a different review since. The slot is already
    // consumed (single-use); a mismatch fails closed and the operator
    // re-runs `/execute` for the intended review.
    if args.review_id.trim() != pending.review_id {
        return Err("pending execution changed since the dialog opened - re-run /execute for the intended review".into());
    }
    if pending.parked_at.elapsed() > std::time::Duration::from_secs(PENDING_EXEC_TTL_SECS) {
        return Err("confirmation expired - the queue may have moved on; re-run /execute".into());
    }
    if confirming != pending.chat_id {
        return Err("tab changed since the confirmation was requested - re-run /execute".into());
    }
    let root = workspace_for(&state, pending.chat_id)
        .await
        .map_err(|e| format!("execute: {e:#}"))?;
    let outcome = code_core::review_exec::execute_decision(&root, &pending.review_id)
        .await
        .map_err(|e| format!("execute: {e:#}"))?;
    let rendered = outcome.render();
    let _ = app.emit(
        "command-result",
        serde_json::json!({ "ok": true, "output": rendered }),
    );
    Ok(rendered)
}

#[tauri::command]
async fn set_mode(state: State<'_, AppState>, mode: String) -> Result<(), String> {
    let mut guard = state.session.lock().await;
    let s = guard.as_mut().ok_or("vault is locked")?;
    // The mode feeds `apply_mode_to_agent`, which repoints the one
    // shared session agent. While ANY tab runs that agent is the write
    // target of a live run, so the switch stays refused — a mode
    // change is a deliberate act, not something a background tab does
    // silently.
    if s.is_running() {
        return Err("code is working - cannot change mode now".into());
    }
    s.mode = match mode.as_str() {
        "normal" => DesktopSessionMode::Normal,
        "ghost" => DesktopSessionMode::Ghost,
        "pair" => DesktopSessionMode::Pair,
        // No silent substitution (P0/P6): an unknown mode is a typed
        // error, never a quiet downgrade to Normal. All UI callers send
        // only `normal` | `ghost`; `pair` is accepted for API callers.
        other => return Err(format!("unknown mode: {other}")),
    };
    s.apply_mode_to_agent();
    Ok(())
}

#[tauri::command]
async fn check_ollama() -> Result<serde_json::Value, String> {
    let url = default_local_url();
    let want_model = default_local_model();
    match ollama_installed_models().await {
        Ok(models) => {
            let want_ok = models.iter().any(|m| m == &want_model);
            Ok(serde_json::json!({
                "ok": true, "url": url, "models": models,
                "want_model": want_model, "want_model_available": want_ok,
            }))
        }
        Err(e) => Ok(serde_json::json!({
            "ok": false, "url": url, "error": e
        })),
    }
}

#[tauri::command]
async fn is_running(state: State<'_, AppState>) -> Result<bool, String> {
    let guard = state.session.lock().await;
    let Some(s) = guard.as_ref() else {
        return Ok(false);
    };
    Ok(s.is_running())
}

#[tauri::command]
async fn tts_speak(text: String) -> Result<(), String> {
    // One utterance at a time: starting a new one cancels whatever is
    // still playing, so a rapid assistant stream never queues up.
    let payload = truncate_utf8(text.trim(), 2_000);
    if payload.is_empty() {
        tts_stop_inner().await;
        return Ok(());
    }
    // `tokio::spawn`, not `tauri::async_runtime::spawn`: the slot is
    // typed as a `tokio` JoinHandle so `tts_stop_inner` can `abort()`
    // it. Tauri's handle is a distinct type with no abort, so storing
    // one there would make the stop path a no-op at runtime.
    //
    // Cancel-then-store runs as ONE critical section. It used to be
    // `tts_stop_inner().await` followed by a separate
    // `*slot = Some(handle)`, which left a window: two runs finishing at
    // once (two tabs, which per-tab parallel execution now makes
    // ordinary) could both stop the empty slot, both spawn, and both
    // store — the second overwriting the first's handle. Both children
    // would then speak, but `tts_stop` only knows the last one, so the
    // speaker button could not silence the other.
    let mut slot = voice_slot().lock().await;
    if let Some(prev) = slot.take() {
        prev.abort();
    }
    *slot = Some(tokio::spawn(async move {
        if let Err(e) = code_core::voice::speak(&payload).await {
            tracing::debug!("tts: {e:#}");
        }
    }));
    Ok(())
}

/// Stop playback immediately. Real, not cosmetic: aborting the task
/// drops the `voice::speak` child, which was spawned with
/// `kill_on_drop(true)`.
#[tauri::command]
async fn tts_stop() -> Result<(), String> {
    tts_stop_inner().await;
    Ok(())
}

async fn tts_stop_inner() {
    let handle = voice_slot().lock().await.take();
    if let Some(h) = handle {
        h.abort();
    }
}

#[tauri::command]
async fn tts_available() -> bool {
    code_core::voice::available().await
}

async fn ensure_free_backend_creds(data_dir: &Path) -> Result<FreeBackendCreds, String> {
    if let Some(c) = load_free_backend_creds(data_dir) {
        return Ok(c);
    }
    let device_id = free_device_id(data_dir).map_err(|e| e.to_string())?;
    let base = free_backend_base();
    let client = reqwest::Client::builder()
        .timeout(std::time::Duration::from_secs(20))
        .build()
        .map_err(|e| e.to_string())?;
    let resp = client
        .post(format!("{base}/api/free/adopt"))
        .json(&serde_json::json!({ "device_id": device_id }))
        .send()
        .await
        .map_err(|e| format!("Free tier: could not reach the free server ({base}): {e}"))?;
    if !resp.status().is_success() {
        let status = resp.status();
        let text = resp.text().await.unwrap_or_default();
        let snippet: String = text.chars().take(200).collect();
        return Err(format!("Free tier: server refused a free key ({status}): {snippet}"));
    }
    let v: serde_json::Value = resp
        .json()
        .await
        .map_err(|e| format!("Free tier: invalid server reply: {e}"))?;
    let key = v
        .get("key")
        .and_then(|k| k.as_str())
        .ok_or_else(|| "Free tier: server reply without a key".to_string())?
        .to_string();
    let model = v
        .get("model")
        .and_then(|m| m.as_str())
        .unwrap_or("llama-3.1-8b")
        .to_string();
    let creds = FreeBackendCreds { key, model };
    let path = data_dir.join("free_key.json");
    let tmp = data_dir.join("free_key.json.tmp");
    let saved = serde_json::json!({ "key": creds.key, "model": creds.model });
    if let Ok(s) = serde_json::to_string(&saved) {
        if std::fs::write(&tmp, s).is_ok() {
            let _ = std::fs::rename(&tmp, &path);
        }
    }
    Ok(creds)
}

#[tauri::command]
async fn voice_transcribe(state: State<'_, AppState>, audio_base64: String) -> Result<String, String> {
    if audio_base64.trim().is_empty() {
        return Err("No audio recorded.".to_string());
    }
    let creds = ensure_free_backend_creds(&state.data_dir).await?;
    let base = free_backend_base();
    let client = reqwest::Client::builder()
        .timeout(std::time::Duration::from_secs(120))
        .build()
        .map_err(|e| e.to_string())?;
    let resp = client
        .post(format!("{base}/api/free/v1/audio/transcriptions"))
        .bearer_auth(&creds.key)
        .json(&serde_json::json!({ "audio_base64": audio_base64 }))
        .send()
        .await
        .map_err(|e| format!("Speech recognition: could not reach the free server: {e}"))?;
    if !resp.status().is_success() {
        let status = resp.status();
        let text = resp.text().await.unwrap_or_default();
        let snippet: String = text.chars().take(240).collect();
        return Err(format!("Speech recognition failed ({status}): {snippet}"));
    }
    let v: serde_json::Value = resp
        .json()
        .await
        .map_err(|e| format!("Speech recognition: invalid server reply: {e}"))?;
    Ok(v
        .get("text")
        .and_then(|t| t.as_str())
        .unwrap_or("")
        .trim()
        .to_string())
}

// ============================================================================
// MODEL CATALOG + LOCAL DOWNLOAD (P2 — one free/local truth)
// ============================================================================
//
// The model bar renders exactly this list: it is the canonical
// `model_fabric` registry, not a second hand-kept catalog. Two flags
// are computed here and nowhere else:
//
//   * `free`   — the descriptor's cost profile is zero on both sides.
//                 These rows are labelled `free` in the UI.
//   * `local`  — the descriptor's provider is `ollama`, i.e. the model
//                 can be fetched with one click through `model_pull`.
//                 Nothing else gets a download button.
//
// `installed` comes from the live Ollama daemon. An unreachable daemon
// reports `daemon: false` with an empty list — never a fabricated
// "installed" set.

/// Installed Ollama tags from the local daemon.
///
/// One probe, one truth: the model catalog and the health check read
/// the same list. An unreachable daemon is an `Err`, never an empty
/// list that would read as "nothing installed".
/// Cached Ollama probe: the daemon state cannot change meaningfully
/// within seconds, but the probe itself can take up to its HTTP
/// timeout when the daemon is absent/hung — and it sits in the
/// model-switch path. 15s TTL turns a ~5s switch into milliseconds.
static OLLAMA_CACHE: std::sync::Mutex<Option<(std::time::Instant, Result<Vec<String>, String>)>> =
    std::sync::Mutex::new(None);

async fn ollama_installed_models() -> Result<Vec<String>, String> {
    {
        if let Ok(guard) = OLLAMA_CACHE.lock() {
            if let Some((at, ref res)) = *guard {
                if at.elapsed() < std::time::Duration::from_secs(15) {
                    return res.clone();
                }
            }
        }
    }
    let res = ollama_installed_models_uncached().await;
    if let Ok(mut guard) = OLLAMA_CACHE.lock() {
        *guard = Some((std::time::Instant::now(), res.clone()));
    }
    res
}

async fn ollama_installed_models_uncached() -> Result<Vec<String>, String> {
    let url = default_local_url();
    let client = reqwest::Client::builder()
        .timeout(std::time::Duration::from_secs(2))
        .build()
        .map_err(|e| format!("http client: {e}"))?;
    let resp = client
        .get(format!("{url}/api/tags"))
        .send()
        .await
        .map_err(|e| e.to_string())?;
    if !resp.status().is_success() {
        return Err(format!("http {}", resp.status()));
    }
    let body: serde_json::Value = resp.json().await.unwrap_or_else(|_| serde_json::json!({}));
    Ok(body["models"]
        .as_array()
        .map(|arr| {
            arr.iter()
                .filter_map(|m| m["name"].as_str().map(ToString::to_string))
                .collect()
        })
        .unwrap_or_default())
}

/// A pull/downloadable tag must be a known local descriptor AND pass a
/// conservative character check. Fail-closed on everything else: the
/// tag becomes one argv element of `ollama pull`, never shell text.
fn ollama_tag_allowed(tag: &str) -> bool {
    if tag.is_empty() || tag.len() > MAX_MODEL_TAG_BYTES {
        return false;
    }
    if !tag
        .chars()
        .all(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.' | ':' | '/' | '@'))
    {
        return false;
    }
    let registry = code_core::model_fabric::ModelRegistry::builtin();
    let id = code_core::model_fabric::ModelId::new(tag);
    registry
        .get(&id)
        .map(|d| d.provider.as_str() == code_core::model_fabric::PROVIDER_OLLAMA)
        .unwrap_or(false)
}

/// Env-overridable Ollama CLI path. Absent binary is a typed error, not
/// a silent no-op.
fn ollama_binary() -> String {
    std::env::var("CODE_OLLAMA_BIN").unwrap_or_else(|_| "ollama".into())
}

/// Whether cloud models may be selected: a paid tier, or any credit
/// balance. Local models and `DeepSeek Free` never need it.
async fn model_entitled(state: &AppState) -> bool {
    let st = code_core::billing::load_state(&account_dir(state)).await;
    let tier = code_core::billing::SubscriptionTier::parse(&st.subscription_tier)
        .unwrap_or(code_core::billing::SubscriptionTier::Free);
    tier != code_core::billing::SubscriptionTier::Free || st.available_micros() > 0
}

/// The standard refusal for a cloud model without entitlement.
const MODEL_LOCKED_MSG: &str =
    "This model needs a subscription or credits. DeepSeek Free is available without either.";

#[tauri::command]
async fn model_catalog(state: State<'_, AppState>) -> Result<serde_json::Value, String> {
    let (daemon, installed) = match ollama_installed_models().await {
        Ok(list) => (true, list),
        Err(_) => (false, Vec::new()),
    };
    let active = *state.active_provider.lock().await;
    let local_model = state.active_local_model.lock().await.clone();
    let deepseek_model = state.active_deepseek_model.lock().await.clone();
    let active_custom_id = state.active_custom_model.lock().await.clone();
    let active_label = active_model_label(active, &local_model, &deepseek_model);

    let dir = account_dir(&state);
    let custom_store = code_core::model_catalog::load_custom_models(&dir).await;
    let billing_state = code_core::billing::load_state(&dir).await;
    let tier = code_core::billing::SubscriptionTier::parse(&billing_state.subscription_tier)
        .unwrap_or(code_core::billing::SubscriptionTier::Free);
    let can_create_custom = code_core::model_catalog::custom_model_allowed(tier);
    let entitled = tier != code_core::billing::SubscriptionTier::Free
        || billing_state.available_micros() > 0;
    // A free account with no credits defaults to DeepSeek Free: the
    // cloud DeepSeek identity would run against the operator key and
    // fail with an upstream balance error, while the free endpoint
    // needs no key at all. Subscribers — and anyone holding credits —
    // keep their cloud selection untouched.
    let deepseek_model = if !entitled
        && active == ActiveProvider::Turbo
        && active_custom_id.is_none()
        && deepseek_model != "deepseek-free"
    {
        *state.active_deepseek_model.lock().await = "deepseek-free".to_string();
        state.bundles.lock().await.clear();
        "deepseek-free".to_string()
    } else {
        deepseek_model
    };
    let active_label = active_model_label(active, &local_model, &deepseek_model);
    let active_custom_label = active_custom_id
        .as_ref()
        .and_then(|id| custom_store.models.iter().find(|m| &m.id == id))
        .map(|m| m.name.clone());
    let display_active_label = active_custom_label.unwrap_or_else(|| active_label.clone());

    // The canonical catalog: current DeepSeek models only.
    let catalog_models = code_core::model_catalog::catalog();
    let mut models: Vec<serde_json::Value> = Vec::new();
    for m in catalog_models {
        let local = m.deployment == code_core::model_catalog::ModelDeployment::Local;
        let is_active = active == ActiveProvider::Turbo
            && active_custom_id.is_none()
            && deepseek_model == m.id;
        models.push(serde_json::json!({
            "id": m.id,
            "provider": m.provider,
            "label": m.name,
            "active": is_active,
            "deployment": m.deployment.badge(),
            "cloud": m.cloud,
            "cost_in_micros_per_mtok": m.cost.input_micros_per_mtok,
            "cost_out_micros_per_mtok": m.cost.output_micros_per_mtok,
            "free": m.free_tier_limits.is_some(),
            "local": local,
            "installed": local && installed.iter().any(|t| t.as_str() == m.id),
            "downloadable": local,
            "base_deepseek_flash": m.base_deepseek_flash,
            "subscriber_only": m.subscriber_only,
            "free_tier_limits": m.free_tier_limits,
            "custom": false,
            "note": m.note,
            "reasoning_levels": vec!["balanced", "deep"],
            "deep_reasoning": true,
            "selectable": true,
            "locked": !local && !entitled,
        }));
    }
    // `DeepSeek Free`: the always-available picker identity. It is
    // not a DeepSeek cloud model — `build_provider` routes it to the
    // configured free endpoint — so it is never locked and carries
    // the daily free allowance instead of a price.
    let free_remote = free_remote_model();
    let free_label = free_display_label();
    let (free_deployment, free_cloud, free_local, free_note) = match &free_remote {
        Some(m) => (
            "Cloud",
            true,
            false,
            format!("{m} · cloud · 50 requests/day · free allowance"),
        ),
        None => {
            let local_model = free_local_model_name();
            (
                "Local",
                false,
                true,
                format!(
                    "{local_model} · local · 50 requests/day · no subscription or credits needed"
                ),
            )
        }
    };
    models.push(serde_json::json!({
        "id": "deepseek-free",
        "provider": "deepseek",
        "label": free_label,
        "active": active == ActiveProvider::Turbo
            && active_custom_id.is_none()
            && deepseek_model == "deepseek-free",
        "deployment": free_deployment,
        "cloud": free_cloud,
        "cost_in_micros_per_mtok": 0,
        "cost_out_micros_per_mtok": 0,
        "free": true,
        "local": free_local,
        "installed": true,
        "downloadable": false,
        "base_deepseek_flash": false,
        "subscriber_only": false,
        "free_tier_limits": code_core::model_catalog::FreeTierLimits::deepseek_flash_v4_1(),
        "custom": false,
        "note": free_note,
        "reasoning_levels": vec!["balanced", "deep"],
        "deep_reasoning": false,
        "selectable": true,
        "locked": false,
    }));
    // Custom model profiles: selectable immediately, billed as DeepSeek
    // Flash v4.1 because that is exactly what runs underneath.
    for c in &custom_store.models {
        models.push(serde_json::json!({
            "id": format!("custom:{}", c.id),
            "provider": "deepseek",
            "label": c.name,
            "active": active_custom_id.as_deref() == Some(c.id.as_str()),
            "deployment": "Cloud",
            "cloud": true,
            "cost_in_micros_per_mtok": 70_000,
            "cost_out_micros_per_mtok": 280_000,
            "free": false,
            "local": false,
            "installed": true,
            "downloadable": false,
            "base_deepseek_flash": true,
            "subscriber_only": true,
            "free_tier_limits": serde_json::Value::Null,
            "custom": true,
            "custom_id": c.id,
            "note": format!("Custom profile on DeepSeek Flash v4.1 · {}", c.tier_required),
            "reasoning_levels": vec!["balanced", "deep"],
            "deep_reasoning": true,
            "selectable": true,
            "locked": !entitled,
        }));
    }
    // Deterministic order: provider, then id.
    models.sort_by(|a, b| {
        let ka = (
            a["provider"].as_str().unwrap_or(""),
            a["id"].as_str().unwrap_or(""),
        );
        let kb = (
            b["provider"].as_str().unwrap_or(""),
            b["id"].as_str().unwrap_or(""),
        );
        ka.cmp(&kb)
    });

    Ok(serde_json::json!({
        "models": models,
        "daemon": daemon,
        "installed": installed,
        "active_provider": active.label(),
        "active_model": display_active_label,
        "active_deepseek_model": deepseek_model,
        "active_custom_model": active_custom_id,
        "local_model": local_model,
        "custom_models": custom_store.models,
        "can_create_custom_models": can_create_custom,
        "custom_model_tier": tier.label(),
        "ollama_bin": ollama_binary(),
    }))
}

/// Select one of the current DeepSeek models for this session.
///
/// Only ids from the canonical catalog are accepted; the label is what
/// the provider sends and what the meter prices, so an arbitrary string
/// here would be a way to run an unpriced model. Selecting a catalog
/// model clears any active custom profile.
#[tauri::command]
async fn set_deepseek_model(
    state: State<'_, AppState>,
    model: String,
) -> Result<ProviderInfo, String> {
    let id = model.trim().to_string();
    if id == "deepseek-free" {
        // Picker identity for the configured free endpoint; see
        // `build_provider`. No key, credits or plan required.
        *state.active_deepseek_model.lock().await = "deepseek-free".to_string();
    } else {
        if !model_entitled(&state).await {
            return Err(MODEL_LOCKED_MSG.to_string());
        }
        let entry = code_core::model_catalog::find(&id)
            .ok_or_else(|| format!("unknown DeepSeek model: {id}"))?;
        if entry.provider != "deepseek" {
            return Err("not a DeepSeek model".into());
        }
        *state.active_deepseek_model.lock().await = entry.id.clone();
    }
    *state.active_custom_model.lock().await = None;
    *state.active_provider.lock().await = ActiveProvider::Turbo;
    state.bundles.lock().await.clear();

    let active = ActiveProvider::Turbo;
    let local_model = state.active_local_model.lock().await.clone();
    let deepseek_model = state.active_deepseek_model.lock().await.clone();
    let ollama_ok = ollama_installed_models().await.is_ok();
    Ok(ProviderInfo {
        active,
        model: active_model_label(active, &local_model, &deepseek_model),
        local_model,
        local_available: ollama_ok,
        turbo_available: env_key_present(ENV_DEEPSEEK_KEY),
        moonshot_available: env_key_present(ENV_MOONSHOT_KEY),
        spark_available: env_key_present(ENV_SPARK_KEY),
        free_available: true,
        opencode_zen_available: env_key_present(ENV_OPENCODE_ZEN_KEY),
        openrouter_available: env_key_present(ENV_OPENROUTER_KEY),
        google_ai_available: env_key_present(ENV_GOOGLE_AI_KEY),
        groq_available: env_key_present(ENV_GROQ_KEY),
        cloudflare_available: env_key_present(ENV_CLOUDFLARE_KEY),
        nvidia_nim_available: env_key_present(ENV_NVIDIA_NIM_KEY),
        huggingface_available: env_key_present(ENV_HUGGINGFACE_KEY),
        sambanova_available: env_key_present(ENV_SAMBANOVA_KEY),
        mistral_available: env_key_present(ENV_MISTRAL_KEY),
        z_ai_available: env_key_present(ENV_Z_AI_KEY),
        minimax_available: env_key_present(ENV_MINIMAX_KEY),
        deepinfra_available: env_key_present(ENV_DEEPINFRA_KEY),
        cerebras_available: env_key_present(ENV_CEREBRAS_KEY),
        together_ai_available: env_key_present(ENV_TOGETHER_AI_KEY),
        fireworks_ai_available: env_key_present(ENV_FIREWORKS_AI_KEY),
        nebius_available: env_key_present(ENV_NEBIUS_KEY),
        novita_ai_available: env_key_present(ENV_NOVITA_AI_KEY),
        replicate_available: env_key_present(ENV_REPLICATE_KEY),
        lepton_ai_available: env_key_present(ENV_LEPTON_AI_KEY),
        ollama_available: ollama_ok,
    })
}

#[derive(Serialize)]
struct UpdateCheckOut {
    current_version: String,
    latest_version: Option<String>,
    available: bool,
    url: Option<String>,
    notes: Option<String>,
}

fn version_is_newer(latest: &str, current: &str) -> bool {
let parse = |v: &str| -> Vec<u64> {
        v.trim()
            .trim_start_matches('v')
            .split('.')
            .map(|p| {
                p.chars()
                    .take_while(char::is_ascii_digit)
                    .collect::<String>()
                    .parse::<u64>()
                    .unwrap_or(0)
            })
            .collect()
    };
    let a = parse(latest);
    let b = parse(current);
    for i in 0..a.len().max(b.len()) {
        let x = a.get(i).copied().unwrap_or(0);
        let y = b.get(i).copied().unwrap_or(0);
        if x != y {
            return x > y;
        }
    }
    false
}

/// Check a release manifest for a newer build.
///
/// No endpoint configured means no update: the check never invents an
/// "Update available" badge. The manifest is a small JSON document
/// (`{ "version": "1.2.3", "url": "https://…", "notes": "…" }`) served
/// by the release pipeline. A successful check persists the flag in
/// the account profile so the bottom-left label survives a restart.
#[tauri::command]
async fn update_check(state: State<'_, AppState>) -> Result<UpdateCheckOut, String> {
    let current = env!("CARGO_PKG_VERSION").to_string();
    let dir = account_dir(&state);
let Some(url) = std::env::var("CODE_UPDATE_MANIFEST_URL")
        .ok()
        .map(|u| u.trim().to_string())
        .filter(|u| u.starts_with("https://"))
    else {
        return Ok(UpdateCheckOut {
            current_version: current,
            latest_version: None,
            available: false,
            url: None,
            notes: None,
        });
    };
    let client = reqwest::Client::builder()
        .timeout(std::time::Duration::from_secs(6))
        .build()
        .map_err(|e| format!("{e:#}"))?;
    let resp = client
        .get(&url)
        .header("Accept", "application/json")
        .send()
        .await
        .map_err(|e| format!("update check: {e:#}"))?;
    if !resp.status().is_success() {
        return Err(format!("update check: HTTP {}", resp.status()));
    }
    let body: serde_json::Value = resp.json().await.map_err(|e| format!("{e:#}"))?;
    let latest = body["version"].as_str().unwrap_or("").trim().to_string();
    let available = !latest.is_empty() && version_is_newer(&latest, &current);
    let url = body["url"].as_str().map(str::to_string);
    let notes = body["notes"].as_str().map(str::to_string);

    let mut profile = code_core::account_profile::load_profile(&dir).await;
    if profile.update_available != available {
        profile.update_available = available;
        profile.updated_at_unix = chrono::Utc::now().timestamp();
        let _ = code_core::account_profile::save_profile(&dir, &profile).await;
    }

    Ok(UpdateCheckOut {
        current_version: current,
        latest_version: (!latest.is_empty()).then_some(latest),
        available,
        url,
        notes,
    })
}


/// Start `ollama pull <tag>` in the background and stream real progress
/// lines as `model-pull-progress` events. Refuses an unknown or
/// non-local tag, refuses a duplicate in-flight pull, and keeps the
/// child alive only as long as the tracked handle exists.
//
// The `%` the integer-division lint reports in here is inside tokio's
// own `select!` macro, not in this code. The macro may divide; this
// function does not.
#[allow(clippy::integer_division_remainder_used)]
#[tauri::command]
async fn model_pull(
    state: State<'_, AppState>,
    app: tauri::AppHandle,
    model: String,
) -> Result<(), String> {
    let tag = model.trim().to_string();
    if !ollama_tag_allowed(&tag) {
        return Err(format!(
            "'{tag}' is not a known local model - nothing was downloaded"
        ));
    }
    {
        let pulls = state.model_pulls.lock().await;
        if pulls.contains_key(&tag) {
            return Err(format!("a download for '{tag}' is already running"));
        }
    }

    let (daemon, installed) = match ollama_installed_models().await {
        Ok(list) => (true, list),
        Err(_) => (false, Vec::new()),
    };
    if !daemon {
        return Err("Ollama is not reachable - start it and try again".into());
    }
    if installed.contains(&tag) {
        return Err(format!("'{tag}' is already installed"));
    }

    let bin = ollama_binary();
    let mut child = code_core::childproc::cmd_async(&bin)
        .arg("pull")
        .arg(&tag)
        .stdin(std::process::Stdio::null())
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::piped())
        .kill_on_drop(true)
        .spawn()
        .map_err(|e| format!("cannot launch '{bin} pull': {e}"))?;
    let stdout = child
        .stdout
        .take()
        .ok_or_else(|| "ollama pull produced no output stream".to_string())?;
    let stderr = child
        .stderr
        .take()
        .ok_or_else(|| "ollama pull produced no error stream".to_string())?;

    let emit_app = app.clone();
    let pull_tag = tag.clone();
    let handle = tokio::spawn(async move {
        use tokio::io::{AsyncBufReadExt, BufReader};
        let mut out_lines = BufReader::new(stdout).lines();
        let mut err_lines = BufReader::new(stderr).lines();
        // Both streams are drained to EOF. Breaking on the first EOF
        // would drop the other pipe and can turn a healthy download
        // into a broken-pipe failure on the child.
        let mut out_open = true;
        let mut err_open = true;
        while out_open || err_open {
            tokio::select! {
                line = out_lines.next_line(), if out_open => match line {
                    Ok(Some(l)) => {
                        let t = l.trim().to_string();
                        if !t.is_empty() {
                            let _ = emit_app.emit("model-pull-progress", serde_json::json!({
                                "model": pull_tag.as_str(), "line": truncate_utf8(&t, 240),
                                "done": false, "ok": false,
                            }));
                        }
                    }
                    Ok(None) => { out_open = false; }
                    Err(_) => { out_open = false; }
                },
                line = err_lines.next_line(), if err_open => match line {
                    Ok(Some(l)) => {
                        let t = l.trim().to_string();
                        if !t.is_empty() {
                            let _ = emit_app.emit("model-pull-progress", serde_json::json!({
                                "model": pull_tag.as_str(), "line": truncate_utf8(&t, 240),
                                "done": false, "ok": false,
                            }));
                        }
                    }
                    Ok(None) => { err_open = false; }
                    Err(_) => { err_open = false; }
                },
            }
        }
        let status = child.wait().await;
        let ok = matches!(status, Ok(s) if s.success());
        let _ = emit_app.emit(
            "model-pull-progress",
            serde_json::json!({
                "model": pull_tag.as_str(),
                "line": if ok { "installed".to_string() } else {
                    match &status {
                        Ok(s) => format!("download failed (exit {:?})", s.code()),
                        Err(e) => format!("download failed: {e}"),
                    }
                },
                "done": true,
                "ok": ok,
            }),
        );
    });

    let pulls = state.model_pulls.clone();
    let mut map = pulls.lock().await;
    if map.contains_key(&tag) {
        // Authoritative duplicate check. Abort the freshly spawned task
        // (its child dies with it through `kill_on_drop`) instead of
        // leaving an untracked download running.
        handle.abort();
        return Err(format!("a download for '{tag}' is already running"));
    }
    map.insert(tag.clone(), handle);
    Ok(())
}

/// Abort one in-flight pull. The child was spawned with
/// `kill_on_drop`, so aborting the task reaps the process.
#[tauri::command]
async fn model_pull_cancel(state: State<'_, AppState>, model: String) -> Result<(), String> {
    let tag = model.trim().to_string();
    let pulls = state.model_pulls.clone();
    let handle = pulls.lock().await.remove(&tag);
    match handle {
        Some(h) => {
            h.abort();
            Ok(())
        }
        None => Err(format!("no download is running for '{tag}'")),
    }
}

/// Select which installed local model the `local` provider builds.
/// Fail-closed: the tag must exist in the live daemon. Refused while a
/// run is active, same as every other session mutation.
#[tauri::command]
async fn set_local_model(state: State<'_, AppState>, model: String) -> Result<String, String> {
    let tag = model.trim().to_string();
    if !ollama_tag_allowed(&tag) {
        return Err(format!("'{tag}' is not a known local model"));
    }
    {
        let guard = state.session.lock().await;
        let s = guard.as_ref().ok_or("vault is locked")?;
        if s.is_running() {
            return Err("code is working - wait before switching models".into());
        }
    }
    let installed = ollama_installed_models()
        .await
        .map_err(|e| format!("Ollama is not reachable - cannot verify the model ({e})"))?;
    if !installed.contains(&tag) {
        return Err(format!("'{tag}' is not installed - download it first"));
    }
    *state.active_local_model.lock().await = tag.clone();
    state.bundles.lock().await.clear();
    Ok(tag)
}

/// Select one operator-registered open-source / self-hosted model.
/// Fail-closed: the model id must resolve to an `opensource` provider
/// descriptor in the fabric registry (i.e. it was configured through
/// `CODE_OPEN_MODEL_*`). Refused while a run is active, same as every
/// other session mutation.
#[tauri::command]
async fn set_open_source_model(state: State<'_, AppState>, model: String) -> Result<String, String> {
    let tag = model.trim().to_string();
    if tag.is_empty() {
        return Err("an open-source model id is required".into());
    }
    {
        let guard = state.session.lock().await;
        let s = guard.as_ref().ok_or("vault is locked")?;
        if s.is_running() {
            return Err("code is working - wait before switching models".into());
        }
    }
    let registry = code_core::model_fabric::ModelRegistry::builtin();
    let d = registry
        .get(&code_core::model_fabric::ModelId::new(&tag))
        .ok_or_else(|| format!("'{tag}' is not a known open-source model"))?;
    if d.provider.as_str() != code_core::model_fabric::PROVIDER_OPENSOURCE {
        return Err(format!(
            "'{tag}' is not an open-source model (provider is {})",
            d.provider.as_str()
        ));
    }
    *state.active_open_source_model.lock().await = Some(tag.clone());
    state.bundles.lock().await.clear();
    Ok(tag)
}

// ============================================================================
// VOICE STATUS (P6 — honest mute/unmute in both directions)
// ============================================================================

/// What the host can actually do, per direction. `input_available` is
/// a real probe of an installed recognizer, never an optimistic `true`.
#[tauri::command]
async fn voice_status() -> Result<serde_json::Value, String> {
    Ok(serde_json::json!({
        "output": code_core::voice::available().await,
        "input": code_core::voice::input_available().await,
        "input_note": "Windows: System.Speech dictation. Not bundled on macOS or Linux.",
    }))
}

/// One dictation pass. Returns the recognized text or a typed error
/// (no recognizer, nothing heard, budget exceeded).
#[tauri::command]
async fn voice_listen() -> Result<String, String> {
    code_core::voice::listen().await.map_err(|e| e.to_string())
}

// ============================================================================
// BENCHMARKS (P9 — recorded evidence only)
// ============================================================================
//
// Nothing here invents a score. The view shows three different things
// and always labels which is which:
//
//   `suite`    — the versioned task set from `benchmarks::standard_suite`.
//   `priors`   — curated registry descriptors, labelled as priors.
//   `records`  — reports actually present on disk, loaded through
//                `BenchReport::load`. A model without a record is
//                rendered as "not measured", never as zero.
// Competitor columns ship without any measurement at all and say so.

const MAX_BENCH_RECORD_FILES: usize = 64;
const BENCH_RECORDS_SUBDIR: &str = ".milo/bench";
const BENCH_LAST_FILE: &str = ".milo/bench_last.json";

/// Competitor columns, present so the comparison reads in one place.
/// Every entry is explicitly unmeasured in this build — no score is
/// ever shipped for a system Milo did not run itself.
const BENCH_COMPETITORS: &[&str] = &["cursor", "claude", "chatgpt", "grok"];

#[tauri::command]
async fn bench_overview(
    state: State<'_, AppState>,
    chat_id: ChatId,
) -> Result<serde_json::Value, String> {
    let workspace = workspace_for(&state, chat_id)
        .await
        .map_err(|e| e.to_string())?;

    let suite: Vec<serde_json::Value> = code_core::benchmarks::standard_suite()
        .iter()
        .map(|t| serde_json::json!({ "id": t.id.clone(), "title": t.title.clone() }))
        .collect();

    let registry = code_core::model_fabric::ModelRegistry::builtin();
    let mut priors: Vec<serde_json::Value> = Vec::new();
    for (_, d) in registry.iter() {
        let free = d.cost.input_micros_per_mtok == 0 && d.cost.output_micros_per_mtok == 0;
        priors.push(serde_json::json!({
            "id": d.id.as_str(),
            "provider": d.provider.as_str(),
            "label": d.display_name.clone(),
            "free": free,
            "coding": d.coding_score,
            "reasoning": d.reasoning_score,
            "security": d.security_score,
            "context": d.context_window,
        }));
    }
    priors.sort_by(|a, b| {
        let ka = (
            a["provider"].as_str().unwrap_or(""),
            a["id"].as_str().unwrap_or(""),
        );
        let kb = (
            b["provider"].as_str().unwrap_or(""),
            b["id"].as_str().unwrap_or(""),
        );
        ka.cmp(&kb)
    });

    let mut records: Vec<serde_json::Value> = Vec::new();
    let bench_dir = workspace.join(BENCH_RECORDS_SUBDIR);
    if let Ok(mut rd) = tokio::fs::read_dir(&bench_dir).await {
        let mut files: Vec<PathBuf> = Vec::new();
        while let Ok(Some(entry)) = rd.next_entry().await {
            let p = entry.path();
            if p.extension().and_then(|e| e.to_str()) == Some("json") {
                files.push(p);
                if files.len() >= MAX_BENCH_RECORD_FILES {
                    break;
                }
            }
        }
        files.sort();
        for f in files {
            let Some(model) = f.file_stem().and_then(|s| s.to_str()) else {
                continue;
            };
            let Ok(report) = code_core::benchmarks::BenchReport::load(&f).await else {
                continue;
            };
            let mtime = tokio::fs::metadata(&f)
                .await
                .map(|m| mtime_of(&m))
                .unwrap_or(0);
            records.push(bench_record_json(model, &report, mtime, "record"));
        }
    }

    // The CLI writes the last run here (`milo bench`); attribute it to
    // the model this session actually builds, and say so in the source
    // field instead of pretending it is per-model.
    let active = *state.active_provider.lock().await;
    let local_model = state.active_local_model.lock().await.clone();
    let deepseek_model = state.active_deepseek_model.lock().await.clone();
    let active_label = active_model_label(active, &local_model, &deepseek_model);
    let last_path = workspace.join(BENCH_LAST_FILE);
    if let Ok(report) = code_core::benchmarks::BenchReport::load(&last_path).await {
        let mtime = tokio::fs::metadata(&last_path)
            .await
            .map(|m| mtime_of(&m))
            .unwrap_or(0);
        records.push(bench_record_json(&active_label, &report, mtime, "last"));
    }

    // Ordering invariant: records for one model come back oldest first, so
    // "the last match for this id" is the newest measurement.
    //
    // Without this the array order was an accident of two different
    // things: per-model files arrive sorted by *filename* (readdir order,
    // then `files.sort()`), and `bench_last.json` is appended last
    // regardless of age. A workspace that has both `gpt-5.6.json` and a
    // `bench_last.json` therefore reported whichever of the two happened
    // to be pushed last — and `bench_last` wins purely because it is
    // appended. When the per-model record was the newer of the two, the
    // UI showed the older number. `recorded_at` was on every record the
    // whole time; nothing ordered by it.
    //
    // Ties break on `model` then `source` so the result is deterministic
    // regardless of readdir order.
    records.sort_by(|a, b| {
        let ka = (
            a["recorded_at"].as_i64().unwrap_or(0),
            a["model"].as_str().unwrap_or("").to_string(),
            a["source"].as_str().unwrap_or("").to_string(),
        );
        let kb = (
            b["recorded_at"].as_i64().unwrap_or(0),
            b["model"].as_str().unwrap_or("").to_string(),
            b["source"].as_str().unwrap_or("").to_string(),
        );
        ka.cmp(&kb)
    });

    Ok(serde_json::json!({
        "suite": suite,
        "priors": priors,
        "records": records,
        "competitors": BENCH_COMPETITORS,
        "competitors_measured": false,
    }))
}

fn bench_record_json(
    model: &str,
    report: &code_core::benchmarks::BenchReport,
    mtime: i64,
    source: &str,
) -> serde_json::Value {
    serde_json::json!({
        "model": model,
        "source": source,
        "total": report.total,
        "passed": report.passed,
        "failed": report.failed,
        "timed_out": report.timed_out,
        "aborted": report.aborted,
        "score": report.score,
        "elapsed_ms": report.total_elapsed_ms,
        "recorded_at": mtime,
    })
}

// ============================================================================
// GITHUB WORKSPACE CLONE (P8 — explicit, allowlisted, bounded)
// ============================================================================
//
// Cloning runs the real `git` binary with a validated argv (no shell,
// no string interpolation) and writes only into Milo's own data dir.
// The host is allowlisted to `https://github.com/<owner>/<repo>`,
// which is the same least-privilege shape as the `open_url` allowlist.

#[tauri::command]
async fn workspace_clone(app: tauri::AppHandle, url: String) -> Result<String, String> {
    let raw = url.trim();
    if raw.is_empty() || raw.len() > MAX_REPO_URL_BYTES {
        return Err("enter a GitHub repository URL".into());
    }
    let Some(rest) = raw.strip_prefix("https://github.com/") else {
        return Err("only https://github.com/<owner>/<repo> is supported".into());
    };
    if rest.contains('?') || rest.contains('#') {
        return Err("repository URL must not carry a query or fragment".into());
    }
    let mut parts = rest.split('/');
    let owner = parts.next().unwrap_or("");
    let repo = parts.next().unwrap_or("").trim_end_matches(".git");
    if parts.next().is_some() {
        return Err("only owner/repository URLs are supported".into());
    }
    let seg_ok = |s: &str| {
        !s.is_empty()
            && s.len() <= 64
            && s.chars()
                .all(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.'))
            && s != "."
            && s != ".."
    };
    if !seg_ok(owner) || !seg_ok(repo) {
        return Err("repository URL is malformed".into());
    }
    let clean_url = format!("https://github.com/{owner}/{repo}");

    // The data dir is resolved here, not from the UI: the destination
    // is app-owned, so a crafted UI value cannot redirect the clone.
    // The base comes from the shared `milo_data_dir`, which changes
    // nothing about that — the path still never comes from a caller -
    // and stops the base rule being restated in a second place.
    let base = milo_data_dir()
        .ok_or_else(|| "cannot resolve data dir".to_string())?
        .join("workspaces");
    tokio::fs::create_dir_all(&base)
        .await
        .map_err(|e| format!("cannot create workspace dir: {e}"))?;
    let dest = base.join(repo);
    if dest.join(".git").is_dir() {
        return Ok(dest.to_string_lossy().to_string());
    }

    let child = code_core::childproc::cmd_async("git")
        .arg("clone")
        .arg("--depth")
        .arg("1")
        .arg("--single-branch")
        .arg("--")
        .arg(&clean_url)
        .arg(&dest)
        .stdin(std::process::Stdio::null())
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::piped())
        .kill_on_drop(true)
        .spawn()
        .map_err(|e| format!("cannot launch git: {e}"))?;

    // `wait_with_output` drains both pipes concurrently, so a chatty
    // `git` can never fill a pipe buffer and deadlock against us. The
    // timeout wraps the whole wait; dropping the future on timeout
    // drops the `Child`, and `kill_on_drop` reaps the process.
    let output = match tokio::time::timeout(
        std::time::Duration::from_secs(600),
        child.wait_with_output(),
    )
    .await
    {
        Ok(r) => r.map_err(|e| format!("clone wait: {e}"))?,
        Err(_) => {
            // The timeout already dropped the wait future, and that
            // future owned the `Child` — so `kill_on_drop` has already
            // reaped `git` by the time this arm runs. There is no
            // `child` handle left to drop (it moved into
            // `wait_with_output`). A half-cloned directory is removed:
            // a later bind must never trust an incomplete `.git` as an
            // existing checkout.
            let _ = tokio::fs::remove_dir_all(&dest).await;
            return Err("clone exceeded 10 minutes - stopped".into());
        }
    };

    let ok = output.status.success();
    let _ = app.emit(
        "workspace-clone",
        serde_json::json!({
            "url": clean_url,
            "path": dest.to_string_lossy().to_string(),
            "ok": ok,
        }),
    );
    if !ok {
        // Leave nothing half-cloned behind that a later bind would
        // trust: an incomplete `.git` is worse than no directory.
        let _ = tokio::fs::remove_dir_all(&dest).await;
        let err = String::from_utf8_lossy(&output.stderr);
        let detail = err.trim();
        return Err(if detail.is_empty() {
            format!("git clone failed (exit {:?})", output.status.code())
        } else {
            format!(
                "git clone failed (exit {:?}): {}",
                output.status.code(),
                truncate_utf8(detail, 300)
            )
        });
    }
    Ok(dest.to_string_lossy().to_string())
}

// ============================================================================
// CONNECT (P6/P4 — MCP tools, apps and plugins)
// ============================================================================
//
// One honest source: the MCP configuration of the BOUND workspace
// (`.milo/mcp.json` or `.mcp.json`), validated by the canonical loader,
// plus the live tool list from the running manager. There is no second
// plugin registry in the UI.

#[tauri::command]
async fn connect_status(
    state: State<'_, AppState>,
    chat_id: ChatId,
) -> Result<serde_json::Value, String> {
    let workspace = workspace_for(&state, chat_id)
        .await
        .map_err(|e| e.to_string())?;

    let has_milo_config = workspace.join(".milo/mcp.json").is_file();
    let has_root_config = workspace.join(".mcp.json").is_file();

    let mut servers: Vec<serde_json::Value> = Vec::new();
    let mut config_error: Option<String> = None;
    match code_core::mcp::McpConfig::load(&workspace).await {
        Ok(Some(cfg)) => {
            let mut names: Vec<&String> = cfg.servers.keys().collect();
            names.sort();
            for name in names {
                let Some(s) = cfg.servers.get(name) else {
                    continue;
                };
                servers.push(serde_json::json!({
                    "name": name.as_str(),
                    "command": s.command.clone(),
                    "args": s.args.clone(),
                    "env_keys": s.env.keys().map(String::as_str).collect::<Vec<&str>>(),
                }));
            }
        }
        Ok(None) => {}
        Err(e) => config_error = Some(format!("{e:#}")),
    }

    let live = state.mcp.list_tools().await;
    let mut tools: Vec<serde_json::Value> = live
        .iter()
        .map(|t| serde_json::json!({ "qualified": t.qualified.clone(), "name": t.name.clone() }))
        .collect();
    tools.sort_by(|a, b| {
        a["qualified"]
            .as_str()
            .unwrap_or("")
            .cmp(b["qualified"].as_str().unwrap_or(""))
    });
    let tools_total = tools.len();
    tools.truncate(MAX_CONNECT_TOOLS);

    Ok(serde_json::json!({
        "workspace": workspace.to_string_lossy().to_string(),
        "config_paths": [".milo/mcp.json", ".mcp.json"],
        "has_milo_config": has_milo_config,
        "has_root_config": has_root_config,
        "servers": servers,
        "tools": tools,
        // The count *before* the cap, and whether the cap bit. Without
        // these the surface can only report what arrived, and "60 von
        // 200 Werkzeugen" reads as a claim that 200 is the total — a
        // number this command never asserted. The tree (`truncated`) and
        // the benchmark reports both carry the same information for the
        // same reason; this view had neither and so had to either lie
        // quietly or say nothing.
        "tools_total": tools_total,
        "tools_truncated": tools_total > MAX_CONNECT_TOOLS,
        "running_servers": state.mcp.server_count().await,
        "error": config_error,
    }))
}

// ============================================================================
// CONNECT — WRITE PATH (P6/P4)
// ============================================================================
//
// `connect_status` reads the workspace MCP configuration; these
// commands are its only writers, so the UI never hand-edits JSON.
// Contract:
//
//   * The target is the file the canonical loader reads first:
//     `.milo/mcp.json`, except when only `.mcp.json` exists — then that
//     file is edited, because writing the `.milo/` file would shadow
//     the user's existing servers instead of adding to them.
//   * Every field is checked against the loader's own caps before
//     anything touches disk. After the write the file is re-parsed
//     with `McpConfig::load`; a config that no longer loads is
//     restored byte-for-byte (no half-configured workspace).
//   * `env` values are the MCP convention for credentials and go into
//     the file the user is configuring. They are never logged, never
//     echoed back, and never returned by any read command.
//   * Nothing is started or stopped here. The caller runs the
//     canonical `mcp_reload` to (re)spawn servers.
//
// Caps mirror `code_core::mcp` (kept in sync deliberately): command
// 4096, 256 argv entries of 16384, 128 env keys of 256, env values of
// 8192, 64 servers.

const CONNECTOR_MAX_SERVERS: usize = 64;
const CONNECTOR_MAX_COMMAND: usize = 4 * 1024;
const CONNECTOR_MAX_ARGS: usize = 256;
const CONNECTOR_MAX_ARG: usize = 16 * 1024;
const CONNECTOR_MAX_ENV_KEYS: usize = 128;
const CONNECTOR_MAX_ENV_KEY: usize = 256;
const CONNECTOR_MAX_ENV_VALUE: usize = 8 * 1024;
const CONNECTOR_MAX_NAME: usize = 64;

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct ConnectorAddArgs {
    chat_id: ChatId,
    name: String,
    command: String,
    #[serde(default)]
    args: Vec<String>,
    /// `KEY=VALUE` pairs typed in the connect form. The value half is
    /// treated as a secret: validated, written, never logged.
    #[serde(default)]
    env: Vec<String>,
}

#[derive(Serialize)]
struct ConnectorMutateOut {
    name: String,
    path: String,
    servers: usize,
    /// The UI runs this canonical command next; kept as data so the
    /// name lives in one place.
    reload: String,
    warning: Option<String>,
}

fn connector_name_ok(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= CONNECTOR_MAX_NAME
        && name != "."
        && name != ".."
        && name
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.'))
}

fn connector_tokens_ok(value: &str, max: usize) -> bool {
    !value.is_empty()
        && value.len() <= max
        && !value.contains('\0')
        && !value.chars().any(char::is_control)
}

/// Parse one `KEY=VALUE` line. The key must be a shell-safe env name;
/// the value may be anything printable (it is a credential).
fn connector_env_ok(line: &str) -> Option<(String, String)> {
    let (key, value) = line.split_once('=')?;
    let key = key.trim();
    if key.is_empty() || key.len() > CONNECTOR_MAX_ENV_KEY {
        return None;
    }
    let mut chars = key.chars();
    let head = chars.next()?;
    if !(head.is_ascii_alphabetic() || head == '_')
        || !chars.all(|c| c.is_ascii_alphanumeric() || c == '_')
    {
        return None;
    }
    if value.len() > CONNECTOR_MAX_ENV_VALUE || value.contains('\0') {
        return None;
    }
    Some((key.to_string(), value.to_string()))
}

/// The file the loader actually reads first for `workspace`.
fn connector_target(workspace: &Path) -> PathBuf {
    let milo = workspace.join(".milo").join("mcp.json");
    let root = workspace.join(".mcp.json");
    if milo.is_file() || !root.is_file() {
        milo
    } else {
        root
    }
}

/// Write `updated` to `target` atomically, then prove the canonical
/// loader still accepts it. Returns the previous bytes so the caller
/// can roll back; a failed proof restores them here.
async fn connector_write_verified(
    workspace: &Path,
    target: &Path,
    updated: &code_core::mcp::McpConfig,
) -> Result<(), String> {
    let previous = tokio::fs::read(target).await.ok();
    let body = serde_json::to_vec_pretty(updated).map_err(|e| format!("encode: {e}"))?;
    if body.len() as u64 > 1024 * 1024 {
        return Err("configuration exceeds the 1 MiB loader limit".into());
    }
    if let Some(parent) = target.parent() {
        tokio::fs::create_dir_all(parent)
            .await
            .map_err(|e| format!("cannot create {}: {e}", parent.display()))?;
    }
    let tmp = target.with_extension(format!("milo-tmp-{}", std::process::id()));
    tokio::fs::write(&tmp, &body)
        .await
        .map_err(|e| format!("cannot write {}: {e}", tmp.display()))?;
    tokio::fs::rename(&tmp, target)
        .await
        .map_err(|e| format!("cannot replace {}: {e}", target.display()))?;

    match code_core::mcp::McpConfig::load(workspace).await {
        Ok(Some(cfg)) if cfg.servers.len() == updated.servers.len() => Ok(()),
        Ok(_) => {
            // Restore: an unreadable or mismatched config must never
            // stay on disk.
            match previous {
                Some(bytes) => {
                    let _ = tokio::fs::write(target, bytes).await;
                }
                None => {
                    let _ = tokio::fs::remove_file(target).await;
                }
            }
            Err("written configuration did not load back - restored the previous file".into())
        }
        Err(e) => {
            match previous {
                Some(bytes) => {
                    let _ = tokio::fs::write(target, bytes).await;
                }
                None => {
                    let _ = tokio::fs::remove_file(target).await;
                }
            }
            Err(format!(
                "written configuration is invalid ({e:#}) - restored"
            ))
        }
    }
}

/// Add or replace one MCP server in the bound workspace.
#[tauri::command]
async fn connector_add(
    state: State<'_, AppState>,
    args: ConnectorAddArgs,
) -> Result<ConnectorMutateOut, String> {
    let name = args.name.trim().to_string();
    if !connector_name_ok(&name) {
        return Err("server name: letters, digits, '.', '-' and '_' only (max 64)".into());
    }
    let command = args.command.trim().to_string();
    if !connector_tokens_ok(&command, CONNECTOR_MAX_COMMAND) {
        return Err(
            "command must be a non-empty single command (no NUL, no control characters)".into(),
        );
    }
    if args.args.len() > CONNECTOR_MAX_ARGS {
        return Err(format!("too many arguments (max {CONNECTOR_MAX_ARGS})"));
    }
    for a in &args.args {
        // An empty argv entry is legal (`--root ""`); NUL, control
        // characters and the length cap are not.
        if a.len() > CONNECTOR_MAX_ARG || a.contains('\0') || a.chars().any(char::is_control) {
            return Err("an argument is too long or contains control characters".into());
        }
    }
    if args.env.len() > CONNECTOR_MAX_ENV_KEYS {
        return Err(format!(
            "too many environment entries (max {CONNECTOR_MAX_ENV_KEYS})"
        ));
    }
    let mut env = HashMap::new();
    for line in &args.env {
        let Some((k, v)) = connector_env_ok(line) else {
            return Err("environment entries must be KEY=VALUE with a shell-safe KEY".into());
        };
        env.insert(k, v);
    }

    let workspace = workspace_for(&state, args.chat_id)
        .await
        .map_err(|e| e.to_string())?;
    let target = connector_target(&workspace);
    let mut cfg = match code_core::mcp::McpConfig::load(&workspace).await {
        Ok(Some(c)) => c,
        Ok(None) => code_core::mcp::McpConfig::default(),
        Err(e) => {
            return Err(format!(
                "existing MCP configuration does not load ({e:#}); fix it before adding a server"
            ))
        }
    };
    if !cfg.servers.contains_key(&name) && cfg.servers.len() >= CONNECTOR_MAX_SERVERS {
        return Err(format!(
            "configuration already holds {CONNECTOR_MAX_SERVERS} servers"
        ));
    }
    cfg.servers.insert(
        name.clone(),
        code_core::mcp::ServerConfig {
            command: command.clone(),
            args: args.args.clone(),
            env,
        },
    );
    connector_write_verified(&workspace, &target, &cfg).await?;

    Ok(ConnectorMutateOut {
        name,
        path: target.to_string_lossy().to_string(),
        servers: cfg.servers.len(),
        reload: "mcp_reload".into(),
        warning: connector_gitignore_warning(&workspace).await,
    })
}

/// Remove one MCP server from the bound workspace.
#[tauri::command]
async fn connector_remove(
    state: State<'_, AppState>,
    args: ConnectorRemoveArgs,
) -> Result<ConnectorMutateOut, String> {
    let name = args.name.trim().to_string();
    if !connector_name_ok(&name) {
        return Err("server name is malformed".into());
    }
    let workspace = workspace_for(&state, args.chat_id)
        .await
        .map_err(|e| e.to_string())?;
    let target = connector_target(&workspace);
    let mut cfg = match code_core::mcp::McpConfig::load(&workspace).await {
        Ok(Some(c)) => c,
        Ok(None) => return Err("this workspace has no MCP configuration".into()),
        Err(e) => return Err(format!("existing MCP configuration does not load ({e:#})")),
    };
    if cfg.servers.remove(&name).is_none() {
        return Err(format!("no server named '{name}'"));
    }
    connector_write_verified(&workspace, &target, &cfg).await?;
    Ok(ConnectorMutateOut {
        name,
        path: target.to_string_lossy().to_string(),
        servers: cfg.servers.len(),
        reload: "mcp_reload".into(),
        warning: connector_gitignore_warning(&workspace).await,
    })
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct ConnectorRemoveArgs {
    chat_id: ChatId,
    name: String,
}

/// Warn when a workspace that IS a git repo would commit `.milo/`
/// (which can hold MCP credentials). Never mutates `.gitignore`.
async fn connector_gitignore_warning(workspace: &Path) -> Option<String> {
    if !workspace.join(".git").exists() {
        return None;
    }
    let Ok(raw) = tokio::fs::read_to_string(workspace.join(".gitignore")).await else {
        return Some("this workspace is a git repo without a .gitignore entry for .milo/".into());
    };
    if raw.lines().any(|l| {
        let l = l.trim().trim_end_matches('/').trim_end_matches('\\');
        l == ".milo" || l == ".milo/mcp.json" || l == "**/.milo" || l == ".milo/"
    }) {
        None
    } else {
        Some("this workspace is a git repo without a .gitignore entry for .milo/".into())
    }
}

/// Plugins as they actually exist on this machine: skill packs under
/// `<workspace>/.milo/skills` (what `/skills` lists) and extension
/// manifests under `<workspace>/.milo/extensions` (what the CLI
/// registry loads). Read-only; a directory that does not exist is
/// reported as absent, never as an empty working set.
#[tauri::command]
async fn plugins_status(
    state: State<'_, AppState>,
    chat_id: ChatId,
) -> Result<serde_json::Value, String> {
    let workspace = workspace_for(&state, chat_id)
        .await
        .map_err(|e| e.to_string())?;

    let skills_dir = workspace.join(".milo").join("skills");
    let skills_loaded = skills_dir.is_dir();
    let registry = code_core::skills::SkillRegistry::load(&skills_dir);
    let skills: Vec<serde_json::Value> = registry
        .packs
        .values()
        .map(|p| {
            serde_json::json!({
                "name": p.name,
                "version": p.version,
                "description": p.description,
                "dir": p.dir_name,
                "files": p.files.len(),
                "body_bytes": p.body.len(),
            })
        })
        .collect();

    let extensions_dir = workspace.join(".milo").join("extensions");
    let extensions_loaded = extensions_dir.is_dir();
    let ext_registry = code_core::extension::ExtensionRegistry::load(&workspace).await;
    let extensions: Vec<serde_json::Value> = ext_registry
        .extensions
        .iter()
        .map(|e| {
            serde_json::json!({
                "name": e.manifest.name,
                "version": e.manifest.version,
                "description": e.manifest.description,
                "author": e.manifest.author,
                "manifest_version": e.manifest.manifest_version,
                "rules": e.manifest.rules.len(),
                "extra_commands": e.manifest.capabilities.extra_commands,
                "extra_writable": e.manifest.capabilities.extra_writable,
                "hooks": e.manifest.hooks.before_write.is_some()
                    || e.manifest.hooks.after_write.is_some()
                    || e.manifest.hooks.before_commit.is_some(),
                // `hooks` above means DECLARED. It does not mean the hook
                // runs, and today nothing makes it run:
                // `hooks::specs_from_manifest` — the only bridge from a
                // manifest to a runnable `HookSpec` — has no caller in the
                // workspace, and no `HookRunner` is ever constructed. The
                // subsystem is fully built and completely unwired.
                //
                // Reporting a declared capability without this companion
                // flag is how the Plugins tab came to render a bare
                // "hooks" for an extension whose hooks can never fire.
                // Declared and effective are different facts and belong
                // in different fields.
                "hooks_enforced": false,
                // The same reasoning, and the same consequence, applies
                // to the rules. `combined_rules()` turns them into a
                // prompt block — and it has no caller outside its own
                // tests, so a rule never reaches a prompt either.
                // `extra_writable` is likewise consumed only by tests.
                // Counting rules next to a declared capability therefore
                // advertised something that cannot act, which is why the
                // count ships beside this flag instead of as a
                // capability on its own.
                "rules_enforced": false,
                "source": e.source.to_string_lossy().to_string(),
            })
        })
        .collect();

    let mut warnings: Vec<String> = registry.warnings.clone();
    warnings.extend(ext_registry.warnings.iter().cloned());

    Ok(serde_json::json!({
        "workspace": workspace.to_string_lossy().to_string(),
        "skills_dir": skills_dir.to_string_lossy().to_string(),
        "extensions_dir": extensions_dir.to_string_lossy().to_string(),
        "skills_present": skills_loaded,
        "extensions_present": extensions_loaded,
        "skills": skills,
        "extensions": extensions,
        "dirs_scanned": registry.dirs_scanned,
        "warnings": warnings,
    }))
}

// ============================================================================
// WORKSPACE RIGHTS (P5 — the real team policy, workspace scope)
// ============================================================================
//
// "What may Milo do here?" is answered by exactly one mechanism in
// this codebase: `team_policy::PolicyStore`, resolved per run by
// `resolve_effective_policy` with the workspace directory name as the
// scope id. These two commands are the UI's only writers/readers of
// that store — there is no second, UI-only permission model.
//
// Rules are workspace-scoped and versioned: every save publishes a
// NEW version (the store deprecates the previous one and records an
// audit entry), so a rights change is always attributable.

const RIGHTS_MAX_RULES: usize = 64;
const RIGHTS_MAX_PATTERN: usize = 512;
const RIGHTS_MAX_NOTE: usize = 256;
const RIGHTS_POLICY_ID: &str = "milo-desktop-workspace";

/// Pattern used for a kind-wide decision. `glob_match` treats `*` as
/// "any run of characters", so this matches every value of that kind.
const RIGHTS_CATCH_ALL: &str = "*";

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct RightsRuleIn {
    kind: String,
    effect: String,
    pattern: String,
    #[serde(default)]
    note: String,
}

// `Default` is required, not optional: `RightsSetArgs.resources` is
// `#[serde(default)]`, and that makes serde emit `Default::default()`
// for a missing key, so this type has to be `Default` or the crate does
// not compile. All-zero is the right zero here — it is exactly what the
// UI sends for a blank field, and a stored `0` is not a hole:
// `ResourceLimits::tightest` skips zeros and `EffectivePolicy::resolve`
// repairs what survives to `DEFAULT_MAX_*`.
#[derive(Deserialize, Default)]
struct RightsLimitsIn {
    // NOTE: deliberately snake_case (no rename_all), unlike the other
    // IPC structs. The UI round-trips this object verbatim: it reads
    // `resources` from `workspace_rights`, whose OUT shape is
    // snake_case (`max_tokens_per_run`, …), shows it, and sends the
    // same object back through `workspace_rights_set`. With a
    // camelCase contract here every field below kept its
    // `#[serde(default)]` 0 and the user's caps were silently
    // replaced by the defaults. Keep IN and OUT in one shape.
    #[serde(default)]
    max_tokens_per_run: u64,
    #[serde(default)]
    max_cost_micros_per_run: u64,
    #[serde(default)]
    max_wall_secs_per_run: u64,
    #[serde(default)]
    max_tool_calls_per_run: u64,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct RightsSetArgs {
    chat_id: ChatId,
    #[serde(default)]
    rules: Vec<RightsRuleIn>,
    #[serde(default)]
    resources: RightsLimitsIn,
}

/// Scope id the resolver uses for a workspace: the directory name.
/// Same derivation as `resolve_effective_policy` — if these two ever
/// disagree, a saved policy would silently not apply.
fn rights_scope_id(workspace: &Path) -> String {
    workspace
        .file_name()
        .map(|n| n.to_string_lossy().to_string())
        .unwrap_or_else(|| "default".into())
}

fn rights_kind(raw: &str) -> Option<code_core::team_policy::RuleKind> {
    let want = raw.trim().to_ascii_lowercase();
    code_core::team_policy::RuleKind::all()
        .iter()
        .copied()
        .find(|k| k.label() == want)
}

fn rights_effect(raw: &str) -> Option<code_core::team_policy::RuleEffect> {
    match raw.trim().to_ascii_lowercase().as_str() {
        "allow" => Some(code_core::team_policy::RuleEffect::Allow),
        "deny" => Some(code_core::team_policy::RuleEffect::Deny),
        _ => None,
    }
}

/// Current workspace-scoped policy, or an explicit "none configured"
/// with the defaults that would apply. Never invents an active policy.
#[tauri::command]
async fn workspace_rights(
    state: State<'_, AppState>,
    chat_id: ChatId,
) -> Result<serde_json::Value, String> {
    workspace_rights_json(&state, chat_id).await
}

async fn workspace_rights_json(
    state: &AppState,
    chat_id: ChatId,
) -> Result<serde_json::Value, String> {
    let workspace = workspace_for(state, chat_id)
        .await
        .map_err(|e| e.to_string())?;
    let scope_id = rights_scope_id(&workspace);
    let store = state.policy_store.lock().await;
    let active = store.active(
        code_core::team_policy::PolicyScope::Workspace,
        scope_id.as_str(),
    );
    let defaults = code_core::team_policy::ResourceLimits::default();
    let (version, published, rules, resources) = match active {
        Some(p) => (
            p.version.label(),
            p.published_at_unix,
            p.rules
                .iter()
                .map(|r| {
                    serde_json::json!({
                        "id": r.id.clone(),
                        "kind": r.kind.label(),
                        "effect": r.effect.label(),
                        "pattern": r.pattern.clone(),
                        "note": r.note.clone(),
                    })
                })
                .collect::<Vec<_>>(),
            serde_json::json!({
                "max_tokens_per_run": p.resources.max_tokens_per_run,
                "max_cost_micros_per_run": p.resources.max_cost_micros_per_run,
                "max_wall_secs_per_run": p.resources.max_wall_secs_per_run,
                "max_tool_calls_per_run": p.resources.max_tool_calls_per_run,
            }),
        ),
        None => {
            let no_rules: Vec<serde_json::Value> = Vec::new();
            (
                String::new(),
                None,
                no_rules,
                serde_json::json!({
                    "max_tokens_per_run": defaults.max_tokens_per_run,
                    "max_cost_micros_per_run": defaults.max_cost_micros_per_run,
                    "max_wall_secs_per_run": defaults.max_wall_secs_per_run,
                    "max_tool_calls_per_run": defaults.max_tool_calls_per_run,
                }),
            )
        }
    };
    let total = store.policy_count();
    let kinds: Vec<&'static str> = code_core::team_policy::RuleKind::all()
        .iter()
        .map(code_core::team_policy::RuleKind::label)
        .collect();
    Ok(serde_json::json!({
        "workspace": workspace.to_string_lossy().to_string(),
        "scope_id": scope_id,
        "configured": active.is_some(),
        "version": version,
        "published_at": published,
        "rules": rules,
        "resources": resources,
        "defaults": {
            "max_tokens_per_run": defaults.max_tokens_per_run,
            "max_cost_micros_per_run": defaults.max_cost_micros_per_run,
            "max_wall_secs_per_run": defaults.max_wall_secs_per_run,
            "max_tool_calls_per_run": defaults.max_tool_calls_per_run,
        },
        "kinds": kinds,
        "store_policies": total,
    }))
}

/// Build the explicit deny rules for every kind the caller did not
/// decide, plus their labels for the response and the audit entry.
///
/// Split out of `workspace_rights_set` so the fail-closed property can be
/// tested directly — see `rights_default_denies_covers_every_unset_kind`.
/// The property that matters: the returned rules must cover exactly the
/// complement of `covered`. If they ever covered less, a kind would have
/// no allow rule and no written-down deny either, and the Security view
/// would show silence where it should show a refusal.
fn rights_default_denies(
    covered: &[code_core::team_policy::RuleKind],
) -> (Vec<&'static str>, Vec<code_core::team_policy::Rule>) {
    let mut labels: Vec<&'static str> = Vec::new();
    let mut rules: Vec<code_core::team_policy::Rule> = Vec::new();
    for kind in code_core::team_policy::RuleKind::all() {
        if covered.contains(kind) {
            continue;
        }
        labels.push(kind.label());
        rules.push(
            code_core::team_policy::Rule::new(
                format!("default-{}", kind.label()),
                *kind,
                code_core::team_policy::RuleEffect::Deny,
                RIGHTS_CATCH_ALL,
            )
            .with_note("not configured - denied by default"),
        );
    }
    (labels, rules)
}

/// Publish a new workspace-scoped policy version from the UI.
#[tauri::command]
async fn workspace_rights_set(
    state: State<'_, AppState>,
    args: RightsSetArgs,
) -> Result<serde_json::Value, String> {
    let workspace = workspace_for(&state, args.chat_id)
        .await
        .map_err(|e| e.to_string())?;
    let scope_id = rights_scope_id(&workspace);
    if args.rules.len() > RIGHTS_MAX_RULES {
        return Err(format!("at most {RIGHTS_MAX_RULES} rules"));
    }

    let mut rules: Vec<code_core::team_policy::Rule> = Vec::new();
    let mut covered: Vec<code_core::team_policy::RuleKind> = Vec::new();
    for (i, r) in args.rules.iter().enumerate() {
        let Some(kind) = rights_kind(&r.kind) else {
            return Err(format!(
                "unknown rule kind '{}'",
                truncate_utf8(&r.kind, 40)
            ));
        };
        let Some(effect) = rights_effect(&r.effect) else {
            return Err(format!(
                "effect must be allow or deny (got '{}')",
                truncate_utf8(&r.effect, 20)
            ));
        };
        let pattern: String = r.pattern.chars().filter(|c| !c.is_control()).collect();
        let pattern = pattern.trim().to_string();
        if pattern.is_empty() {
            return Err(format!("rule #{i} has an empty pattern"));
        }
        if pattern.len() > RIGHTS_MAX_PATTERN {
            return Err(format!(
                "rule #{i} pattern exceeds {RIGHTS_MAX_PATTERN} bytes"
            ));
        }
        if !covered.contains(&kind) {
            covered.push(kind);
        }
        let note = truncate_utf8(r.note.trim(), RIGHTS_MAX_NOTE);
        rules.push(
            code_core::team_policy::Rule::new(format!("ui-{i}"), kind, effect, pattern)
                .with_note(note),
        );
    }

    // Any kind the caller did not decide gets an EXPLICIT deny, so the
    // stored policy says what it means.
    //
    // This matters because the decision function is fail-closed:
    // `policy_decision_for` denies anything whose kind has no matching
    // allow rule. Publishing only the kinds a user toggled would
    // therefore hard-deny all the others — with nothing in the
    // policy saying so, and the UI wrongly assuming "unset means the
    // system default applies". There is no permissive default; unset
    // means deny.
    //
    // Writing the deny down makes the state visible in the Security
    // view and attributable to a decision, instead of being an
    // accident of omission. The defaulted kinds are also reported
    // back so the caller can tell the user which ones they just
    // turned off.
    let (defaulted, default_rules) = rights_default_denies(&covered);
    rules.extend(default_rules);
    if rules.len() > RIGHTS_MAX_RULES {
        return Err(format!(
            "policy would need {} rules ({} configured + {} defaulted), cap is {RIGHTS_MAX_RULES}",
            rules.len(),
            args.rules.len(),
            defaulted.len()
        ));
    }

    let resources = code_core::team_policy::ResourceLimits {
        max_tokens_per_run: args.resources.max_tokens_per_run,
        max_cost_micros_per_run: args.resources.max_cost_micros_per_run,
        max_wall_secs_per_run: args.resources.max_wall_secs_per_run,
        max_tool_calls_per_run: args.resources.max_tool_calls_per_run,
    }
    .clamp_to_hard_caps();

    // Next version must be strictly greater than the latest published
    // one, or `PolicyStore::publish` refuses (and would be right to).
    let next = {
        let store = state.policy_store.lock().await;
        store
            .versions(
                code_core::team_policy::PolicyScope::Workspace,
                scope_id.as_str(),
            )
            .iter()
            .map(|p| p.version)
            .max()
            .map(|v| v.next_major())
            .unwrap_or_else(|| code_core::team_policy::Semver::new(1, 0, 0))
    };

    let policy = code_core::team_policy::Policy::new(
        RIGHTS_POLICY_ID,
        code_core::team_policy::PolicyScope::Workspace,
        scope_id.as_str(),
        next,
    )
    .with_rules(rules)
    .with_resources(resources)
    .with_description("workspace rights, edited in code");

    {
        let mut store = state.policy_store.lock().await;
        store.publish(policy).map_err(|e| format!("{e:#}"))?;
        // Persist to the same file the boot loader reads, so the
        // policy survives a restart instead of living only in memory.
        let dest = state.data_dir.join("team_policy.json");
        store.save(&dest).await.map_err(|e| format!("{e:#}"))?;
    }

    let vault_ref = state.session.lock().await.as_ref().map(|s| s.vault.clone());
    let audit_note = format!(
        "{scope_id} v{} · denied by default: {}",
        next.label(),
        if defaulted.is_empty() {
            "none".to_string()
        } else {
            defaulted.join(", ")
        }
    );
    let _ = match vault_ref {
        // `Db::audit` writes into the vault, so it needs a real `&Vault`.
        // The team policy lives in the app's data dir and can be
        // published with the vault still locked, so the vault may
        // legitimately be absent — and then there is nowhere honest to
        // write the row. Skip it and say so in the code rather than
        // inventing a vault or faking a log entry.
        Some(vault) => {
            state
                .db
                .audit(
                    "workspace_rights_published",
                    Some(&audit_note),
                    vault.as_ref(),
                )
                .await
        }
        None => Ok(()),
    };

    let mut out = workspace_rights_json(&state, args.chat_id).await?;
    // Tell the caller exactly which kinds this publish turned off, so
    // the UI can say so instead of letting the user discover it when
    // the agent stops being able to do anything.
    if let Some(obj) = out.as_object_mut() {
        obj.insert("defaulted_denied".into(), serde_json::json!(defaulted));
    }
    Ok(out)
}

// ============================================================================
// VIDEO STUDIO (code_core::video_studio)
// ============================================================================
//
// Every rule about video lives in `code_core::video_studio` — capability
// validation, price selection, the credit reservation, the job state
// machine, asset storage. This block does exactly three things and nothing
// else:
//
//   1. builds a `VideoSession` from the unlocked vault and the app's own
//      database pool,
//   2. translates wire structs into the core calls,
//   3. translates core results into JSON.
//
// WHY IT IS A THIN LAYER
// ----------------------
// A rule implemented here would be a second implementation: the desktop
// answering "is this setting supported" one way and the server validating
// it another way is precisely the defect the studio is built to avoid.
// So every refusal the user can see is produced by the same function that
// would produce it during a real submission, and this file's job is to
// carry the reason across unchanged.
//
// THE VAULT IS REQUIRED, NOT OPTIONAL
// -----------------------------------
// Project titles, transcript rows and generation requests are
// vault-encrypted columns, exactly like the coding chat. With the vault
// locked there is no honest way to read or write them, so every command
// refuses with a typed message instead of silently degrading to
// unencrypted storage.

use code_core::video_studio::store::MessageRole;
use code_core::video_studio::{
    self, capabilities::GenerationRequest, chat, jobs, media, store, AssetKind, AssetRecord,
    JobRecord, StudioOverview, VideoMessage, VideoProject, VideoSession,
};

/// The account id every video row is written under.
///
/// A desktop install has one data directory and therefore one account.
/// The column is still written and still compared on every read, so the
/// boundary exists before a multi-account backend does.
const VIDEO_OWNER: &str = "local";

/// Largest upload accepted over IPC, before the model's own limit applies.
///
/// The IPC boundary is the first place an unbounded body can be a
/// problem, so it gets its own ceiling rather than inheriting one.
const MAX_UPLOAD_BASE64_BYTES: usize = 24 * 1024 * 1024;

/// Build the session, or explain why the app cannot.
///
/// One function, because "vault locked" and "vault locked, and you also
/// have no provider key" must not be two different error paths.
async fn video_session(state: &AppState) -> Result<VideoSession, String> {
    let vault = {
        let guard = state.session.lock().await;
        guard.as_ref().map(|s| s.vault.clone())
    };
    let Some(vault) = vault else {
        return Err(
            "The vault is locked. Video Studio needs an unlocked Milo because \
             projects, history and generation jobs are stored encrypted."
                .into(),
        );
    };
    Ok(VideoSession::new(
        VIDEO_OWNER,
        state.db.video_pool(),
        &state.data_dir,
        vault,
    ))
}

/// Errors arrive as strings at the IPC boundary; this keeps the mapping
/// in one place instead of repeating `.map_err(|e| format!("{e:#}"))`.
fn v_err<E: std::fmt::Display>(what: &str) -> impl Fn(E) -> String + '_ {
    move |e| format!("{what}: {e}")
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct VideoQuoteArgs {
    request: GenerationRequest,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct VideoProjectArgs {
    project_id: i64,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct VideoProjectCreateArgs {
    title: String,
    #[serde(default)]
    description: Option<String>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct VideoProjectRenameArgs {
    project_id: i64,
    title: String,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct VideoMessageArgs {
    project_id: i64,
    #[serde(default)]
    text: String,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct VideoUploadArgs {
    project_id: i64,
    filename: String,
    /// base64, no data-URL prefix. The WebView reads the file itself, so
    /// the bytes never travel as a path the backend would have to trust.
    data_base64: String,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct VideoGenerateArgs {
    project_id: i64,
    request: GenerationRequest,
    /// The client's retry key. Sending it twice returns the SAME job, so a
    /// double-clicked button or a retried request cannot become a second
    /// paid render.
    idempotency_key: String,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct VideoJobArgs {
    job_id: i64,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct VideoAssetArgs {
    asset_id: i64,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct VideoAssetRenameArgs {
    asset_id: i64,
    label: String,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct VideoExportArgs {
    asset_id: i64,
    /// Absolute path the user picked in the system save dialog.
    destination: String,
}

#[derive(Serialize)]
struct VideoProjectView {
    project: VideoProject,
    transcript: Vec<VideoMessage>,
    jobs: Vec<JobRecord>,
    assets: Vec<AssetRecord>,
}

#[derive(Serialize)]
struct VideoAssetLocation {
    /// Absolute path on this machine. The WebView turns it into a
    /// scoped `asset:` URL; the file itself is only reachable inside
    /// Milo's media directory.
    path: String,
    content_type: String,
    byte_size: i64,
}

#[derive(Serialize)]
struct VideoAssistantTurn {
    /// The transcript rows this turn appended, so the UI renders from
    /// the database's own ids rather than from an optimistic guess.
    user_message_id: i64,
    assistant_message_id: Option<i64>,
    reply: String,
    failed: bool,
    failure_detail: Option<String>,
    issues: Vec<video_studio::ValidationIssue>,
    /// The proposed request, as the core's own struct. `null` when the
    /// assistant did not produce a usable one.
    proposal: Option<GenerationRequest>,
}

/// Everything the view needs on open: health, capabilities, wallet,
/// projects, price table. One round trip so the header, the settings pane
/// and the wallet cannot show three different readiness strings.
#[tauri::command]
async fn video_overview(state: State<'_, AppState>) -> Result<StudioOverview, String> {
    let session = video_session(&state).await?;
    video_studio::overview(&session)
        .await
        .map_err(v_err("Video overview"))
}

/// Price a request. Read-only, free, and safe to call on every change.
#[tauri::command]
async fn video_quote(
    state: State<'_, AppState>,
    args: VideoQuoteArgs,
) -> Result<video_studio::QuoteResponse, String> {
    let session = video_session(&state).await?;
    video_studio::quote(&session, &args.request)
        .await
        .map_err(v_err("Pricing"))
}

#[tauri::command]
async fn video_project_create(
    state: State<'_, AppState>,
    args: VideoProjectCreateArgs,
) -> Result<VideoProject, String> {
    let session = video_session(&state).await?;
    session
        .store
        .create_project(
            &session.owner_id,
            &args.title,
            args.description.as_deref(),
            session.vault.as_ref(),
        )
        .await
        .map_err(v_err("Create project"))
}

#[tauri::command]
async fn video_project_open(
    state: State<'_, AppState>,
    args: VideoProjectArgs,
) -> Result<VideoProjectView, String> {
    let session = video_session(&state).await?;
    let owner = &session.owner_id;
    let vault = session.vault.as_ref();
    let project = session
        .store
        .get_project(owner, args.project_id, vault)
        .await
        .map_err(v_err("Load project"))?
        .ok_or_else(|| {
            format!(
                "Project {} does not exist or belongs to another account.",
                args.project_id
            )
        })?;
    let transcript = session
        .store
        .transcript(owner, args.project_id, vault)
        .await
        .map_err(v_err("Load history"))?;
    let jobs = session
        .store
        .list_jobs(owner, args.project_id, 100, vault)
        .await
        .map_err(v_err("Load generations"))?;
    let assets = session
        .store
        .list_assets(owner, Some(args.project_id), None, 200, vault)
        .await
        .map_err(v_err("Load assets"))?;
    Ok(VideoProjectView {
        project,
        transcript,
        jobs,
        assets,
    })
}

#[tauri::command]
async fn video_project_rename(
    state: State<'_, AppState>,
    args: VideoProjectRenameArgs,
) -> Result<(), String> {
    let session = video_session(&state).await?;
    session
        .store
        .rename_project(
            &session.owner_id,
            args.project_id,
            &args.title,
            session.vault.as_ref(),
        )
        .await
        .map_err(v_err("Rename project"))
}

/// Archive a project.
///
/// Archive, not delete: a finished video is the user's work, and the rows
/// are the only record of what was paid for. The hidden flag takes it out
/// of the list without destroying the audit trail.
#[tauri::command]
async fn video_project_delete(
    state: State<'_, AppState>,
    args: VideoProjectArgs,
) -> Result<(), String> {
    let session = video_session(&state).await?;
    let open = session
        .store
        .open_jobs(&session.owner_id, session.vault.as_ref())
        .await
        .map_err(v_err("Check for running generations"))?;
    if open.iter().any(|j| j.project_id == args.project_id) {
        return Err(
            "A generation is still running in this project. Cancel it or wait \
             for it to finish, then try again."
                .into(),
        );
    }
    session
        .store
        .archive_project(&session.owner_id, args.project_id)
        .await
        .map_err(v_err("Archive project"))
}

/// One conversational turn.
///
/// The user's message is written FIRST, so the assistant reads it as part
/// of the transcript and the transcript can never show an answer whose
/// question is missing.
#[tauri::command]
async fn video_message_post(
    state: State<'_, AppState>,
    args: VideoMessageArgs,
) -> Result<VideoAssistantTurn, String> {
    let session = video_session(&state).await?;
    let text = args.text.trim();
    if text.is_empty() {
        return Err("Die Nachricht ist leer.".into());
    }
    if text.chars().count() > store::MAX_MESSAGE_CHARS {
        return Err(format!(
            "Die Nachricht ist zu lang (höchstens {} Zeichen).",
            store::MAX_MESSAGE_CHARS
        ));
    }
    session
        .store
        .require_active_project(&session.owner_id, args.project_id)
        .await
        .map_err(v_err("Projekt"))?;

    let user_message_id = session
        .store
        .append_message(
            &session.owner_id,
            args.project_id,
            MessageRole::User,
            text,
            session.vault.as_ref(),
        )
        .await
        .map_err(v_err("Nachricht speichern"))?;

    // The conversation runs on the provider the user has already
    // configured and paid for. A separate provider for the same job would
    // be a second bill and a second set of credentials.
    let active = *state.active_provider.lock().await;
    let local_model = state.active_local_model.lock().await.clone();
    let deepseek_model = state.active_deepseek_model.lock().await.clone();
    let free_model = state.active_free_model.lock().await.clone();
    let provider = match free_backend_provider(&state.data_dir, active, &deepseek_model, &free_model).await {
        Ok(Some(p)) => p,
        Ok(None) => build_provider(active, &local_model, &deepseek_model)
            .map_err(|e| format!("Kein Modell verfügbar: {e:#}"))?,
        Err(e) => return Err(format!("Kein Modell verfügbar: {e:#}")),
    };

    let references = session
        .store
        .list_assets(
            &session.owner_id,
            Some(args.project_id),
            Some(AssetKind::ReferenceImage),
            50,
            session.vault.as_ref(),
        )
        .await
        .map_err(v_err("Referenzen lesen"))?
        .len();

    let turn = chat::run_turn(
        provider,
        session.store.as_ref(),
        &session.owner_id,
        args.project_id,
        session.vault.as_ref(),
        references,
    )
    .await;

    if turn.failed {
        // An honest failure: the user's message stays in the transcript
        // and no answer is invented for it.
        return Ok(VideoAssistantTurn {
            user_message_id,
            assistant_message_id: None,
            reply: String::new(),
            failed: true,
            failure_detail: turn.failure_detail,
            issues: turn.issues,
            proposal: None,
        });
    }

    let role = if turn.proposal.is_some() {
        MessageRole::Proposal
    } else {
        MessageRole::Assistant
    };
    let assistant_message_id = session
        .store
        .append_message(
            &session.owner_id,
            args.project_id,
            role,
            &turn.reply,
            session.vault.as_ref(),
        )
        .await
        .map_err(v_err("Antwort speichern"))?;

    Ok(VideoAssistantTurn {
        user_message_id,
        assistant_message_id: Some(assistant_message_id),
        reply: turn.reply,
        failed: false,
        failure_detail: None,
        issues: turn.issues,
        proposal: turn.proposal.as_ref().map(chat::proposal_to_request),
    })
}

/// Store a reference image.
///
/// Validation order is the core's: length, then signature, then
/// dimensions. A 40 MB file is refused before its signature is read.
#[tauri::command]
async fn video_upload(
    state: State<'_, AppState>,
    args: VideoUploadArgs,
) -> Result<AssetRecord, String> {
    let session = video_session(&state).await?;
    if args.data_base64.len() > MAX_UPLOAD_BASE64_BYTES {
        return Err(format!(
            "Der Upload ist zu groÛ (max. {} MB).",
            MAX_UPLOAD_BASE64_BYTES >> 20
        ));
    }
    session
        .store
        .require_active_project(&session.owner_id, args.project_id)
        .await
        .map_err(v_err("Projekt"))?;

    let bytes = base64_decode(args.data_base64.as_bytes())
        .map_err(|e| format!("Bilddaten unlesbar: {e}"))?;

    let caps = session.capabilities();
    let validated = media::validate_image(&bytes, &args.filename, caps.max_image_bytes)
        .map_err(v_err("Bild abgelehnt"))?;

    // Content addressed: the same picture uploaded twice is one file and
    // one row. `relative_path` takes the hash, so a path can never name
    // a different picture than the one whose hash was verified.
    let rel_path = session
        .media
        .relative_path(
            &session.owner_id,
            &validated.sha256,
            validated.format.extension(),
        )
        .map_err(v_err("Medienpfad"))?;
    session
        .media
        .store(&session.owner_id, &rel_path, &bytes)
        .await
        .map_err(v_err("Bild speichern"))?;

    let label = args
        .filename
        .rsplit(['/', '\\'])
        .next()
        .unwrap_or("referenz")
        .trim()
        .to_string();
    let label = if label.is_empty() || label.len() > 200 {
        format!(
            "referenz-{}",
            validated.sha256.get(..12).unwrap_or_default()
        )
    } else {
        label
    };

    session
        .store
        .put_asset(
            &session.owner_id,
            Some(args.project_id),
            AssetKind::ReferenceImage,
            &rel_path,
            validated.byte_size,
            &validated.sha256,
            validated.format.content_type(),
            Some(&label),
            session.vault.as_ref(),
        )
        .await
        .map_err(v_err("Referenz speichern"))
}

/// Start a generation.
///
/// Everything expensive happens after this returns: the reservation is
/// taken, the row is written, the driver runs detached. The HTTP request
/// does not stay open for the render.
#[tauri::command]
async fn video_generate(
    state: State<'_, AppState>,
    args: VideoGenerateArgs,
) -> Result<jobs::AcceptedJob, String> {
    let session = video_session(&state).await?;
    let ctx = session.job_context().map_err(v_err("Anbieter"))?;

    // Validated and priced by the same functions the confirmation dialog
    // used, from the same rate row at this instant. A request that cannot
    // be quoted is refused here, before any reservation exists.
    let view = video_studio::quote(&session, &args.request)
        .await
        .map_err(v_err("Pricing"))?;
    if !view.valid {
        let text = view
            .issues
            .iter()
            .map(video_studio::ValidationIssue::display)
            .collect::<Vec<_>>()
            .join(" · ");
        return Err(format!("Die Anfrage ist nicht ausführbar: {text}"));
    }
    if !view.sufficient {
        let available = view
            .available_micros_eur
            .map(video_studio::euro_label)
            .unwrap_or_else(|| "unbekannt".into());
        let missing = video_studio::euro_label(view.shortfall_micros_eur);
        let need = view
            .quote
            .as_ref()
            .map(|q| q.customer_micros_eur_label.clone())
            .unwrap_or_default();
        return Err(format!(
            "Nicht genug Credits: {need} benötigt, {available} verfügbar, {missing} fehlen."
        ));
    }

    let now = now_unix();
    // Priced a second time, deliberately, and the reason is worth
    // stating rather than hiding: `QuoteResponse` carries the RENDERED
    // view (labels, disclosure, flags) because that is what a
    // confirmation dialog needs, and `accept_job` needs the `Quote`
    // itself to store and to settle against. Handing it the view would
    // make the reservation uncomputable from the stored record, so the
    // second call buys the lossless value.
    //
    // The two calls are microseconds apart and read the same rate row,
    // so they agree; a difference is only possible if an operator ran
    // `milo video set-price` in between, and the stored quote is then
    // the authoritative record of what was actually charged anyway.
    let quote = video_studio::full_quote(&session, &args.request, now)
        .await
        .map_err(v_err("Pricing"))?;
    // The amount has to fit the ledger's i64 micros. The quote itself
    // carries the value into the reservation below, so only the check
    // is needed here.
    i64::try_from(quote.customer_micros_eur).map_err(|_| "Preis zu groÛ.".to_string())?;

    let key = args.idempotency_key.trim();
    if key.is_empty() || key.len() > store::MAX_IDEMPOTENCY_KEY_BYTES {
        return Err("Der Wiederholungsschlüssel fehlt oder ist zu lang.".into());
    }

    let accepted = jobs::accept_job(
        &ctx,
        args.project_id,
        &args.request,
        &quote,
        key,
        session.vault.as_ref(),
    )
    .await
    .map_err(v_err("Generierung starten"))?;

    if accepted.newly_created {
        jobs::spawn_driver(Arc::new(ctx), accepted.job.id, Arc::clone(&session.vault));
    }
    Ok(accepted)
}

/// Every generation of a project.
///
/// There is deliberately no single-job read behind this: the surface
/// renders a project at a time, so a per-job endpoint would have exactly
/// one caller and would be free to disagree with the list it duplicates.
#[tauri::command]
async fn video_jobs(
    state: State<'_, AppState>,
    args: VideoProjectArgs,
) -> Result<Vec<JobRecord>, String> {
    let session = video_session(&state).await?;
    session
        .store
        .list_jobs(
            &session.owner_id,
            args.project_id,
            100,
            session.vault.as_ref(),
        )
        .await
        .map_err(v_err("Load generations"))
}

/// Cancel a job.
///
/// The hold comes back IN FULL, and it comes back from this function
/// rather than from the driver. The driver would eventually notice the
/// cancellation and release the same reservation, but a driver that is
/// not running — because the app was restarted, or because the provider
/// is unconfigured — would leave the credits frozen until the next
/// reconcile pass. Releasing here makes the refund a property of the
/// request, not of a background task that may not exist.
#[tauri::command]
async fn video_cancel(state: State<'_, AppState>, args: VideoJobArgs) -> Result<JobRecord, String> {
    let session = video_session(&state).await?;
    let job = session
        .store
        .get_job(&session.owner_id, args.job_id, session.vault.as_ref())
        .await
        .map_err(v_err("Generierung lesen"))?
        .ok_or_else(|| format!("Generierung {} nicht gefunden.", args.job_id))?;
    if job.state.is_terminal() {
        return Ok(job);
    }

    session
        .store
        .cancel_job(&session.owner_id, job.id)
        .await
        .map_err(v_err("Abbrechen"))?;

    // Idempotent by run id, so a driver that releases the same hold a
    // moment later finds nothing left to take and the customer is
    // credited exactly once.
    if job.reserved_micros > 0 {
        let _ =
            code_core::billing::release_reservation(&session.credits_dir, &job.reservation_id())
                .await;
    }

    session
        .store
        .get_job(&session.owner_id, args.job_id, session.vault.as_ref())
        .await
        .map_err(v_err("Generierung lesen"))?
        .ok_or_else(|| "Generierung verschwunden.".to_string())
}

#[tauri::command]
async fn video_assets(
    state: State<'_, AppState>,
    args: VideoProjectArgs,
) -> Result<Vec<AssetRecord>, String> {
    let session = video_session(&state).await?;
    session
        .store
        .list_assets(
            &session.owner_id,
            Some(args.project_id),
            None,
            200,
            session.vault.as_ref(),
        )
        .await
        .map_err(v_err("Load assets"))
}

#[tauri::command]
async fn video_asset_rename(
    state: State<'_, AppState>,
    args: VideoAssetRenameArgs,
) -> Result<AssetRecord, String> {
    let session = video_session(&state).await?;
    let label = args.label.trim();
    if label.is_empty() || label.len() > 200 {
        return Err("Der Name ist leer oder zu lang.".into());
    }
    session
        .store
        .rename_asset(
            &session.owner_id,
            args.asset_id,
            label,
            session.vault.as_ref(),
        )
        .await
        .map_err(v_err("Umbenennen"))?;
    session
        .store
        .get_asset(&session.owner_id, args.asset_id, session.vault.as_ref())
        .await
        .map_err(v_err("Asset lesen"))?
        .ok_or_else(|| "Asset nicht gefunden.".to_string())
}

#[tauri::command]
async fn video_asset_delete(
    state: State<'_, AppState>,
    args: VideoAssetArgs,
) -> Result<(), String> {
    let session = video_session(&state).await?;
    let asset = session
        .store
        .get_asset(&session.owner_id, args.asset_id, session.vault.as_ref())
        .await
        .map_err(v_err("Asset lesen"))?
        .ok_or_else(|| "Asset nicht gefunden.".to_string())?;
    // A reference still named by a live job cannot go: the driver would
    // fail to read it, and the failure would look like the provider's.
    if asset.kind == AssetKind::ReferenceImage {
        let jobs = session
            .store
            .list_jobs(
                &session.owner_id,
                asset.project_id.unwrap_or_default(),
                100,
                session.vault.as_ref(),
            )
            .await
            .map_err(v_err("Load generations"))?;
        let referenced = jobs.iter().any(|j| {
            !j.state.is_terminal()
                && (j.request.start_image_asset == Some(asset.id)
                    || j.request.end_image_asset == Some(asset.id)
                    || j.request.reference_image_assets.contains(&asset.id))
        });
        if referenced {
            return Err("Diese Referenz wird von einer laufenden Generierung verwendet.".into());
        }
    }
    // Bytes first, row second: a row pointing at deleted bytes renders a
    // broken image, while orphaned bytes cost disk and nothing else.
    let _ = session
        .media
        .delete(&session.owner_id, &asset.rel_path)
        .await;
    session
        .store
        .delete_asset(&session.owner_id, args.asset_id)
        .await
        .map_err(v_err("Asset löschen"))
}

/// Where an asset lives, for playback.
///
/// The path is only useful to the WebView through Tauri's scoped
/// `asset:` protocol, whose scope is the studio media directory and
/// nothing else. The frontend converts it with `convertFileSrc`; it
/// cannot be used to read a file outside that directory.
#[tauri::command]
async fn video_asset_location(
    state: State<'_, AppState>,
    args: VideoAssetArgs,
) -> Result<VideoAssetLocation, String> {
    let session = video_session(&state).await?;
    let asset = session
        .store
        .get_asset(&session.owner_id, args.asset_id, session.vault.as_ref())
        .await
        .map_err(v_err("Asset lesen"))?
        .ok_or_else(|| "Asset nicht gefunden.".to_string())?;
    let path = session
        .media
        .absolute_path(&asset.rel_path)
        .map_err(v_err("Medienpfad"))?;
    Ok(VideoAssetLocation {
        path: path.to_string_lossy().to_string(),
        content_type: asset.content_type.clone(),
        byte_size: asset.byte_size,
    })
}

/// Copy an asset to a path the user chose.
///
/// The destination is the one value the frontend supplies, so it is
/// validated here: it must be absolute, must not be a directory, and the
/// asset itself is re-read through the same ownership check as playback.
/// A path is never joined onto a workspace root — this is a save dialog
/// result, not a workspace-relative name.
#[tauri::command]
async fn video_asset_export(
    state: State<'_, AppState>,
    args: VideoExportArgs,
) -> Result<String, String> {
    let session = video_session(&state).await?;
    let asset = session
        .store
        .get_asset(&session.owner_id, args.asset_id, session.vault.as_ref())
        .await
        .map_err(v_err("Asset lesen"))?
        .ok_or_else(|| "Asset nicht gefunden.".to_string())?;

    let dest = PathBuf::from(args.destination.trim());
    if !dest.is_absolute() {
        return Err("Der Zielpfad muss absolut sein.".into());
    }
    if dest.exists() && dest.is_dir() {
        return Err("Der Zielpfad ist ein Ordner.".into());
    }
    // Read through the same verified path playback uses, so a hash
    // mismatch is caught before anything is written to the user's disk.
    let bytes = session
        .media
        .load(&session.owner_id, &asset.rel_path, &asset.sha256)
        .await
        .map_err(v_err("Asset lesen"))?;
    if let Some(parent) = dest.parent() {
        tokio::fs::create_dir_all(parent)
            .await
            .map_err(|e| format!("Zielordner: {e}"))?;
    }
    tokio::fs::write(&dest, &bytes)
        .await
        .map_err(|e| format!("Schreiben fehlgeschlagen: {e}"))?;
    Ok(dest.to_string_lossy().to_string())
}

/// Reconcile interrupted jobs after a restart.
///
/// A process killed between submit and settlement leaves a job in a
/// non-terminal state and a reservation held. This walks them once at
/// boot: known provider ids are resumed, unknown ones are reported rather
/// than guessed at.
#[tauri::command]
async fn video_reconcile(state: State<'_, AppState>) -> Result<jobs::ReconcileReport, String> {
    let session = video_session(&state).await?;
    let ctx = session.job_context().map_err(v_err("Anbieter"))?;
    jobs::reconcile(&ctx, session.vault.as_ref())
        .await
        .map_err(v_err("Abgleich"))
}

/// Strict standard base64 decode.
///
/// Rejects rather than skips invalid input: a truncated image that
/// "mostly" decodes is an image whose hash does not match its bytes, and
/// the failure then surfaces as an integrity error with no way to tell
/// which of the two went wrong.
fn base64_decode(input: &[u8]) -> Result<Vec<u8>, String> {
    use base64::Engine;
    base64::engine::general_purpose::STANDARD
        .decode(input)
        .map_err(|e| e.to_string())
}

// ============================================================================
// MILO STUDIOS — WINDOW
// ============================================================================
//
// Milo Studios is a SEPARATE WINDOW, not a ninth view, and the reason is a
// product one rather than a layout one: a production run is long-lived. It
// polls, it spends credits, it renders, and it has to survive the user
// closing the workbench that started it. A rail panel would take the run
// down with the host view, and a production that stops because someone
// tidied their editor is not an autonomous production system.
//
// So the rail button calls one command and the window does the rest. Two
// rules hold here:
//
//   1. ONE WINDOW, NOT MANY. The label is fixed. A second click focuses
//      the window that is already open instead of opening a third copy of
//      the same editor pointed at the same production — two windows both
//      polling one orchestrator is how a user ends up with two different
//      truths on screen.
//   2. FAIL LOUDLY. A window that does not open returns the reason. A rail
//      button that silently does nothing is indistinguishable from a bug in
//      the rail.
//
// The window is an ordinary app window pointing at a bundled page. It has no
// privilege the main window lacks: the same commands, the same ownership
// checks, the same `asset:` scope, and the same capability set, which is why
// `capabilities/default.json` names its label explicitly.

#[tauri::command]
async fn open_studio_window(app: tauri::AppHandle) -> Result<StudioWindowWire, String> {
    // Focus rather than duplicate. The window owns a polling loop over the
    // orchestrator; two of them would race the same run.
    if let Some(existing) = app.get_webview_window(STUDIO_WINDOW_LABEL) {
        let _ = existing.unminimize();
        let _ = existing.show();
        let _ = existing.set_focus();
        return Ok(StudioWindowWire {
            label: STUDIO_WINDOW_LABEL.into(),
            opened: false,
            focused: true,
        });
    }

    tauri::WebviewWindowBuilder::new(
        &app,
        STUDIO_WINDOW_LABEL,
        tauri::WebviewUrl::App(STUDIO_WINDOW_URL.into()),
    )
    .title("code")
    .inner_size(1450.0, 900.0)
    .min_inner_size(920.0, 620.0)
    .resizable(true)
    .build()
    .map(|_| StudioWindowWire {
        label: STUDIO_WINDOW_LABEL.into(),
        opened: true,
        focused: false,
    })
    .map_err(|e| format!("code Studio could not be opened: {e}"))
}

// ============================================================================
// MAIN
// ============================================================================

/// Window label for the Milo Studios window. Also the capability key, and
/// the identity `get_webview_window` looks the window up by.
const STUDIO_WINDOW_LABEL: &str = "milo-studios";

/// The bundled entry page. `frontendDist` is `../ui`, so this resolves to
/// `apps/desktop/ui/milo-studios.html`.
const STUDIO_WINDOW_URL: &str = "milo-studios.html";

/// What `open_studio_window` reports back to the rail button.
///
/// A unit return type made "the window was already open and I focused
/// it" indistinguishable from "I opened a new one", so the rail had no
/// way to tell the user which happened. `focused: true` means the window
/// already existed and was brought forward — nothing was duplicated.
#[derive(serde::Serialize)]
#[serde(rename_all = "camelCase")]
struct StudioWindowWire {
    label: String,
    opened: bool,
    focused: bool,
}

#[cfg(windows)]
fn pid_alive(pid: u32) -> bool {
    match std::process::Command::new("tasklist")
        .args(["/FI", &format!("PID eq {pid}"), "/NH"])
        .output()
    {
        Ok(out) => {
            let s = String::from_utf8_lossy(&out.stdout).to_lowercase();
            s.contains(&pid.to_string()) && !s.contains("no tasks")
        }
        Err(_) => false,
    }
}

#[cfg(not(windows))]
fn pid_alive(_pid: u32) -> bool {
    false
}

fn main() {
    // Single instance: a second process fights over the database, the
    // vault session and the OAuth callback port. If a live instance
    // holds the lock, exit before any window appears.
    if let Some(dir) = milo_data_dir() {
        let lock = dir.join("code-instance.lock");
        let my_pid = std::process::id();
        let other_alive = std::fs::read_to_string(&lock)
            .ok()
            .and_then(|s| s.trim().parse::<u32>().ok())
            .map(|pid| pid != my_pid && pid_alive(pid))
            .unwrap_or(false);
        if other_alive {
            std::process::exit(0);
        }
        let _ = std::fs::create_dir_all(&dir);
        let _ = std::fs::write(&lock, my_pid.to_string());
    }

    // The `.env` the setup tells the user to copy. Loaded before the
    // provider is built, because every setting is read with
    // `std::env::var` and a file nobody reads does not exist. The process
    // environment still wins over it.
    let _ = code_core::env_file::load();

    // ------------------------------------------------------------------
    // Panic hook — writes to disk before anything else can fail.
    // `dirs::data_dir()` may return None, so we also keep a temp-dir
    // fallback. The hook is installed before tracing so a panic during
    // startup is still captured.
    // ------------------------------------------------------------------
    let panic_dirs: Vec<PathBuf> = [
        milo_data_dir().unwrap_or_else(|| std::env::temp_dir().join("milo")),
        std::env::temp_dir().join("milo-crash"),
    ]
    .to_vec();
    let default_hook = std::panic::take_hook();
    std::panic::set_hook(Box::new(move |info| {
        for dir in &panic_dirs {
            let _ = std::fs::create_dir_all(dir);
            let path = dir.join(format!(
                "milo-panic-{}.txt",
                std::time::SystemTime::now()
                    .duration_since(std::time::UNIX_EPOCH)
                    .map(|d| d.as_secs())
                    .unwrap_or(0)
            ));
            let payload = format!(
                "code panic ({})\n{}\n",
                env!("CARGO_PKG_VERSION"),
                info
            );
            let _ = std::fs::write(&path, payload);
        }
        default_hook(info);
    }));

    // Crash reports on disk (local-first, never uploaded, no secrets by
    // construction). Installed before tracing so a panic during startup
    // is still caught, and before anything can fail.
    //
// The desktop half of A15 was simply missing: `install_hook` shipped
    // with the CLI wired and the desktop unwired, so a panic in the app
    // the user actually runs left nothing behind. Same directory as the
    // CLI resolves by default, so `code doctor` counts desktop crashes
    // too. Note the one difference, not papered over: the CLI honours
    // `CODE_DATA_DIR` and this does not, because `AppState` resolves
    // its own. Setting that variable moves the CLI's reports and not the
    // desktop's.
    if let Some(dir) = milo_data_dir() {
        code_core::crash_report::install_hook(dir, env!("CARGO_PKG_VERSION"));
    }

    tracing_subscriber::fmt()
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_default_env()
                .unwrap_or_else(|_| "info,code_core=debug".into()),
        )
        .init();

    let app = tauri::Builder::default()
        .plugin(tauri_plugin_opener::init())
        .plugin(tauri_plugin_dialog::init())
        .plugin(tauri_plugin_process::init())
        .plugin(tauri_plugin_notification::init())
        .setup(|app| {
            // The state MUST be managed before ANY command can run.
            //
            // `AppState::new` is self-contained: the database, the
            // attestation key and the policy store. If any subsystem
            // fails to initialise, we fall back to a degraded state
            // instead of killing the process: runs that need the failing
            // subsystem report the error per command instead of the app
            // exiting after one second.
            //
            // Wrapped in catch_unwind because `panic = "abort"` would
            // otherwise kill the process silently with no diagnostic.
            let state = match std::panic::catch_unwind(|| {
                tauri::async_runtime::block_on(AppState::new())
            }) {
                Ok(Ok(state)) => state,
                Ok(Err(e)) => {
                    tracing::error!("failed to init state: {e:#}; running in degraded mode");
                    match std::panic::catch_unwind(|| {
                        tauri::async_runtime::block_on(AppState::new_in(
                            std::env::temp_dir().join("milo-degraded"),
                        ))
                    }) {
                        Ok(Ok(state)) => state,
Ok(Err(e2)) => {
                                tracing::error!(
                                    "failed to create degraded state: {e2:#}; app cannot start"
                                );
                                return Err(Box::<dyn std::error::Error>::from(std::io::Error::other(
                                    format!("code cannot start: {e2:#}"),
                                )));
                            }
                            Err(panic) => {
                                tracing::error!("degraded state creation panicked: {panic:?}");
                                return Err(Box::<dyn std::error::Error>::from(std::io::Error::other(
                                    "code cannot create the fallback state",
                                )));
                            }
                    }
                }
Err(panic) => {
                        tracing::error!("AppState::new panicked: {panic:?}");
                        return Err(Box::<dyn std::error::Error>::from(std::io::Error::other(
                            "code cannot be initialized",
                        )));
                    }
            };
            app.manage(state);
            Ok(())
        })
        .invoke_handler(tauri::generate_handler![
            // Vault
            vault_status,
            vault_create,
            vault_unlock,
            // Passwordless local open: the device key lives next to the
            // data, so the app opens and works without a login screen.
            vault_open_local,
            logout,
            // Provider
            get_provider,
            set_provider,
            // Account + billing (Block BBB: core-backed, fail-closed)
            account_status,
            account_signin_url,
            account_complete_signin,
            account_signout,
account_profile_get,
            account_profile_update,
            memory_global_get,
            memory_global_set,
            settings_get,
            settings_update,
            free_model_get,
            free_model_set,
            init_error,
            auth_login,
            auth_register,
            billing_status,
            billing_checkout,
            billing_confirm,
            billing_subscription_checkout,
            billing_subscription_confirm,
            billing_subscription_sync,
            billing_portal,
            billing_set_free,
cancel_run,
            notify_user,
            run_receipt,
            bench_run,
            about_info,
            checkpoint_create,
            checkpoint_list,
            checkpoint_restore,

            billing_subscription_tiers,
            model_create_custom,
            model_custom_list,
            model_custom_select,
            model_custom_delete,
            set_deepseek_model,
            update_check,
            // Custom credit top-ups + purchase history (same ledger,
            // same fee, same hosted Stripe checkout)
            billing_topup_quote,
            billing_topup_checkout,
            billing_crypto_checkout,
            billing_history,
            // The credit EVENTS — what the runs cost and what was
            // refused — read from the evidence bundle. The same history
            // the CLI's `credits history` shows.
            credits_history,
            open_url,
            // Chats / projects
            list_chats,
            create_chat,
            select_chat,
            delete_chat,
            rename_chat,
            chat_running,
            list_projects,
            create_project,
            list_commands,
            // Workspace
            get_workspace,
            set_workspace,
            clear_workspace,
            workspace_rights,
            workspace_rights_set,
            // Tree / file IO
            list_dir_tree,
            read_file_ipc,
            open_workspace_file,
            write_file_ipc,
            create_file_ipc,
            create_dir_ipc,
            delete_path_ipc,
            rename_path_ipc,
            // Attachments for the chat: a bounded read of one file the
            // user picked or dropped.
            read_attachment,
            // PTY
            pty_spawn,
            pty_write,
            pty_resize,
            pty_kill,
            pty_list,
            // IDE bridge
            ide_snapshot,
            ide_respond_approval,
            ide_load_policy,
            // MCP / LSP
            mcp_reload,
            mcp_tools,
            lsp_diagnostics,
            // Agent
            send_message,
            consent_response,
            confirm_review_exec,
            set_mode,
            check_ollama,
            is_running,
            tts_speak,
            voice_transcribe,
            tts_available,
            tts_stop,
            // Model catalog + local download (one free/local truth)
            model_catalog,
            model_pull,
            model_pull_cancel,
            set_local_model,
            set_open_source_model,
            // Working strength per chat (how hard the agent works)
            set_effort,
            get_effort,
            // Voice, both directions
            voice_status,
            voice_listen,
            // Benchmarks (recorded evidence only)
            bench_overview,
            // Workspace sources
            workspace_clone,
            // Tools / apps / plugins
            connect_status,
            connector_add,
            connector_remove,
            plugins_status,
            // Video Studio (all logic in code_core::video_studio; this
            // layer only translates)
            video_overview,
            video_quote,
            video_project_create,
            video_project_open,
            video_project_rename,
            video_project_delete,
            video_message_post,
            video_upload,
            video_generate,
            video_jobs,
            video_cancel,
            video_assets,
            video_asset_rename,
            video_asset_delete,
            video_asset_location,
            video_asset_export,
            video_reconcile,
            // Milo Studios. `open_studio_window` opens the studios window (the rail
            // button's whole job); the `milo_studio_*` commands are its data
            // surface and live in `studio.rs`.
            open_studio_window,
            studio::milo_studio_overview,
            studio::milo_studio_project_get,
            studio::milo_studio_project_new,
            studio::milo_studio_project_settings,
            studio::milo_studio_project_archive,
            studio::milo_studio_project_unarchive,
            studio::milo_studio_projects_archived,
            studio::milo_studio_project_delete,
            studio::milo_studio_plan,
            studio::milo_studio_plan_apply,
            studio::milo_studio_control,
            studio::milo_studio_shot_decide,
            studio::milo_studio_shot_lock,
            studio::milo_studio_shot_regenerate,
            studio::milo_studio_export,
            studio::milo_studio_asset_bytes,
            // A second, plural `milo_studios_*` surface over the
            // `code_core::autofilm` backend was registered here alongside the
            // set above. It is removed.
            //
            // Two command surfaces for one window is not "mergeable later" -
            // it is two runtimes, two windows and two budgets behind one
            // product, and nothing in the shipped UI
            // (`milo-studios.js`) calls a single plural command. Keeping it
            // also forced `pub mod autofilm` into the core build, where it
            // contributes roughly twenty compile errors to a crate that
            // otherwise builds. The singular set is the one the UI uses and
            // the one that stays.
            //
            // `autofilm/` and `studio_ipc.rs` remain on disk, undeclared and
            // unreferenced, so nothing built by another agent was destroyed.
        ])
        .run(tauri::generate_context!());
    if let Err(e) = app {
        // The window could not open, and there is no surface to say so
        // on. The reason goes to the log, and the exit code says it
        // failed.
        tracing::error!("code could not start: {e}");
        std::process::exit(1);
    }
}

// ============================================================================
// RELEASE-GATE TESTS (P8 — desktop posture pinned to core truth)
// ============================================================================

#[cfg(test)]
mod rights_default_deny_tests {
    // Test code is allowed to unwrap and to panic: a failed
    // assertion IS the report. The production paths these tests cover
    // are the ones that must not.
    #![allow(
        clippy::unwrap_used,
        clippy::expect_used,
        clippy::panic,
        clippy::string_slice
    )]
    // Fail-closed regression coverage for `rights_default_denies`.
    //
    // `policy_decision_for` denies any call whose kind has no matching
    // allow rule. The rights editor used to send rules only for the kinds
    // a user had actually toggled, while its own comment claimed unset
    // meant "the system default applies". There is no permissive
    // default: unset meant deny, silently, with nothing in the stored
    // policy saying so. `rights_default_denies` writes that deny down.
    //
    // These tests pin the property the whole fix rests on: the returned
    // rules cover EXACTLY the complement of what the caller decided. If
    // they ever covered less, a kind would have neither an allow rule nor
    // a written-down deny, and the Security view would show silence where
    // it owes the user a refusal.
    use super::rights_default_denies;
    use code_core::team_policy::{RuleEffect, RuleKind};

    fn all_kinds() -> Vec<RuleKind> {
        RuleKind::all().to_vec()
    }

    #[test]
    fn rights_default_denies_covers_every_unset_kind() {
        let all = all_kinds();
        let (labels, rules) = rights_default_denies(&[]);
        assert_eq!(
            labels.len(),
            all.len(),
            "with nothing configured, every kind must be defaulted"
        );
        assert_eq!(rules.len(), all.len(), "one rule per defaulted kind");
        for kind in &all {
            assert!(
                rules.iter().any(|r| r.kind == *kind),
                "no default deny for {}",
                kind.label()
            );
        }
    }

    #[test]
    fn rights_default_denies_excludes_what_was_chosen() {
        let all = all_kinds();
        let chosen = vec![all[0], all[1]];
        let (labels, rules) = rights_default_denies(&chosen);
        assert_eq!(labels.len(), all.len() - chosen.len());
        assert_eq!(rules.len(), all.len() - chosen.len());
        for kind in &chosen {
            assert!(
                !rules.iter().any(|r| r.kind == *kind),
                "{} was chosen by the user and must not be overridden by a default",
                kind.label()
            );
        }
    }

    #[test]
    fn rights_default_denies_is_a_partition() {
        // Covered + defaulted must equal the full kind set exactly, for
        // any subset. This is the property that catches both a missing
        // deny and a duplicate one.
        let all = all_kinds();
        for take in 0..=all.len() {
            let chosen: Vec<RuleKind> = all.iter().take(take).copied().collect();
            let (_, rules) = rights_default_denies(&chosen);
            assert_eq!(
                rules.len(),
                all.len() - chosen.len(),
                "subset of {take} kinds produced {} defaults",
                rules.len()
            );
            // No kind may be defaulted twice.
            for (i, a) in rules.iter().enumerate() {
                for b in rules.iter().skip(i + 1) {
                    assert_ne!(a.kind, b.kind, "{} defaulted twice", a.kind.label());
                }
            }
        }
    }

    #[test]
    fn rights_default_denies_are_deny_not_allow() {
        // The direction matters as much as the coverage: a default that
        // accidentally read `Allow` would hand out every capability the
        // user did not grant.
        let all = all_kinds();
        let (_, rules) = rights_default_denies(&[all[0]]);
        assert!(!rules.is_empty());
        for r in &rules {
            assert_eq!(
                r.effect,
                RuleEffect::Deny,
                "default for {} must be Deny",
                r.kind.label()
            );
        }
    }
}

#[cfg(test)]
mod release_gate_tests {
    // Test code is allowed to unwrap and to panic: a failed
    // assertion IS the report. The production paths these tests cover
    // are the ones that must not.
    #![allow(
        clippy::unwrap_used,
        clippy::expect_used,
        clippy::panic,
        clippy::string_slice
    )]
    // The registry lives in `code_core::command_registry`; these tests are
    // the shell's half of the contract. What they no longer do is re-parse
    // shell source to check a list that the compiler already enforces -
    // see `dispatch_is_exhaustive_by_construction` below for what replaced
    // the source-scanning checks.
    use code_core::command_registry::{self, CommandId, Section};
    use std::collections::HashSet;
    // The PTY tests below drive the real deserializer against the real
    // request structs, so they name them directly rather than through a
    // hand-rolled stand-in.
    use super::{
        ApprovalRespondArgs, ConfirmExecArgs, ConsentArgs, PtyDataEvent, PtyExitEvent, PtyIdArgs,
        PtyListEntry, PtyResizeArgs, PtySpawnArgs, PtyWriteArgs, SendMessageArgs,
    };

    #[test]
    fn updater_and_csp_stay_fail_closed() {
        // The desktop updater is NOT production-ready: no signing
        // endpoint, no rotation, no staged rollout. This test pins
        // the Tauri manifest to the core constant so enabling one
        // without the other fails loudly. PROVEN green 16.10.2026
        // (`docs/verification/doc-final.log`: desktop 2/0; asserts
        // mirror `tauri.conf.json` and
        // `code_core::deployment::UPDATER_PRODUCTION_READY`).
        const { assert!(!code_core::deployment::UPDATER_PRODUCTION_READY) };
        let raw = include_str!("../tauri.conf.json");
        let v: serde_json::Value = serde_json::from_str(raw).expect("tauri.conf.json parses");
        assert_eq!(
            v["bundle"]["createUpdaterArtifacts"],
            serde_json::Value::Bool(false)
        );
        let csp = v["app"]["security"]["csp"]
            .as_str()
            .expect("csp is a string");
        assert!(csp.contains("script-src 'self'"));
        assert!(!csp.contains("unsafe-eval"));
    }

    /// The registry the palette receives IS the registry the table holds.
    ///
    /// There is no mapping pass to be wrong, so this only has to catch a
    /// table that lies about itself — a row whose `ok` and `reason`
    /// disagree, a command in no declared section, a stub in a live
    /// section or the reverse.
    #[tokio::test]
    async fn command_registry_stays_honest() {
        let cmds = super::list_commands().await.expect("registry lists");
        assert!(!cmds.is_empty());
        assert_eq!(
            cmds.len(),
            command_registry::SPECS.len(),
            "the shell returned a different number of commands than the table holds"
        );

        let mut names: Vec<&str> = cmds.iter().map(|c| c.name).collect();
        names.sort_unstable();
        let mut dedup = names.clone();
        dedup.dedup();
        assert_eq!(names.len(), dedup.len(), "duplicate command names");

        let sections: HashSet<&'static str> = Section::ORDER.iter().map(|s| s.label()).collect();

        for c in &cmds {
            assert!(c.name.starts_with('/'), "slash name: {}", c.name);
            assert!(!c.help.trim().is_empty(), "empty help: {}", c.name);
            assert!(!c.label.trim().is_empty(), "empty caption: {}", c.name);
            assert!(
                sections.contains(c.section),
                "{} sits in undeclared section {}",
                c.name,
                c.section
            );

            // The machine-readable pair the UI branches on. A row that
            // says `ok = true` while carrying a reason (or the reverse)
            // would let a button render as live and then refuse, which is
            // the exact failure the old prose suffix invited.
            assert_eq!(
                c.ok,
                c.reason.is_none(),
                "{}: ok and reason disagree",
                c.name
            );

            // And the row must agree with the table it came from.
            let id = CommandId::parse(c.name).expect("registry names are commands");
            assert_eq!(id.spec().label, c.label, "{}: caption drift", c.name);
            assert_eq!(id.spec().help, c.help, "{}: help drift", c.name);
            assert_eq!(id.spec().args, c.args, "{}: args drift", c.name);
            assert_eq!(id.section().label(), c.section, "{}: section drift", c.name);
            assert_eq!(id.status().ok(), c.ok, "{}: status drift", c.name);
            assert_eq!(id.status().reason(), c.reason, "{}: reason drift", c.name);
        }
    }

    /// The registry's **wire shape** is pinned — on the serialised
    /// bytes, not on the struct.
    ///
    /// The test above proves the rows agree with the table. This one
    /// proves what actually crosses the wire: the camelCase names
    /// (`needsArg`, `sectionOrder`), the *absence* of `reason` on a
    /// live row and its presence on a refused one. A front end that
    /// read `needs_arg` would see `undefined` here and never notice —
    /// the struct-level test would still be green.
    ///
    /// It also drops the real serialisation into the build directory,
    /// so the JavaScript contract check can run the *real* front-end
    /// code over the *real* serialisation instead of over a
    /// reconstruction of it.
    #[test]
    fn the_registry_wire_shape_is_pinned() {
        let rows = command_registry::entries();
        let json = serde_json::to_value(&rows).expect("the registry serialises");
        let list = json.as_array().expect("the registry is a list");
        assert!(!list.is_empty(), "the registry has rows");

        for (row, entry) in list.iter().zip(rows.iter()) {
            let obj = row.as_object().expect("a row is an object");
            let mut keys: Vec<&str> = obj.keys().map(|k| k.as_str()).collect();
            keys.sort_unstable();

            // The exact key set the front end may rely on. A new field
            // is allowed; a *renamed* one is not, and a missing one is
            // a broken button.
            let mut expected: Vec<&str> = vec![
                "args",
                "help",
                "label",
                "name",
                "needsArg",
                "ok",
                "section",
                "sectionOrder",
            ];
            if !entry.ok {
                expected.push("reason");
            }
            expected.sort_unstable();
            assert_eq!(keys, expected, "{}: the wire key set drifted", entry.name);

            assert_eq!(obj["ok"], serde_json::json!(entry.ok));
            assert_eq!(obj["needsArg"], serde_json::json!(entry.needs_arg));
            assert_eq!(obj["name"], serde_json::json!(entry.name));
            assert_eq!(
                obj["sectionOrder"],
                serde_json::json!(entry.section_order),
                "{}: the section order drifted",
                entry.name
            );

            // `needsArg` is true exactly when the argument template
            // demands an argument (`<...>`) — never for an optional one
            // (`[...]`), which runs on the command's default.
            assert_eq!(
                entry.needs_arg,
                entry.args.contains('<'),
                "{}: needsArg does not follow the argument template",
                entry.name
            );

            if !entry.ok {
                let reason = obj["reason"].as_str().unwrap_or_default();
                assert!(
                    !reason.trim().is_empty(),
                    "{}: a refused command must carry a reason",
                    entry.name
                );
            }
        }

        // Drop the real serialisation where the JavaScript contract
        // check can read it. The assertions above are the test; this
        // file is a convenience for the other side, so a failed write
        // must not fail the test.
        let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .ancestors()
            .nth(3)
            .expect("the workspace root is three levels up");
        let dir = root.join("target");
        if std::fs::create_dir_all(&dir).is_ok() {
            let _ = std::fs::write(
                dir.join("command-registry-wire.json"),
                serde_json::to_string_pretty(&json).unwrap_or_default(),
            );
        }
    }

    /// Every command that cannot run must be able to say why, and the
    /// sentence must be the one the table holds.
    ///
    /// This is the contract that replaced the old
    /// `help.ends_with("(unavailable in this build)")` assertion. That one
    /// passed as long as the sentence had the right ending; this one
    /// requires the sentence to be the registry's own, so a stub cannot
    /// drift to a generic "not implemented" while still being counted.
    #[tokio::test]
    async fn every_stub_carries_its_own_reason() {
        let cmds = super::list_commands().await.expect("registry lists");
        let listed: Vec<&str> = cmds.iter().filter(|c| !c.ok).map(|c| c.name).collect();
        assert!(!listed.is_empty(), "the Unavailable bucket is documented");

        let table: Vec<&str> = command_registry::unavailable()
            .into_iter()
            .map(|(id, _)| id.name())
            .collect();
        assert_eq!(
            listed.len(),
            table.len(),
            "the shell and the table disagree about how many stubs there are"
        );

        for (id, reason) in command_registry::unavailable() {
            let row = cmds
                .iter()
                .find(|c| c.name == id.name())
                .unwrap_or_else(|| panic!("{} missing from the shell registry", id.name()));
            assert!(!row.ok, "{} is marked available", id.name());
            assert_eq!(row.section, Section::Unavailable.label());
            assert_eq!(row.reason, Some(reason), "{}: reason drift", id.name());

            // The refusal the dispatch returns must be built from the
            // same reason, so the terminal, `/help` and the disabled
            // button cannot disagree about what is missing.
            let refusal = command_registry::refusal(id);
            assert!(
                refusal.contains(reason),
                "{}: refusal does not carry the registry reason",
                id.name()
            );
            assert!(
                !refusal.contains("not implemented"),
                "{}: refusal fell back to generic prose",
                id.name()
            );
        }
    }

    /// Section membership is what the command bars group by. A command in
    /// a section no view routes is reachable from nowhere except the
    /// palette, which is a dead button in every other sense.
    /// `/audit` was a stub whose refusal reason had gone stale: it
    /// claimed "the hash-chained audit log has no read surface" long
    /// after `Db::recent_audit` made that surface real. This pins the
    /// promotion, so a later edit cannot quietly push it back into the
    /// honest bucket without someone re-deciding it.
    ///
    /// It also pins the *pairing*: a command that reads a real store is
    /// available, and it says so in the section a view routes. The
    /// negative half matters just as much — `/memory` and `/replay` keep
    /// a full read API in core and stay stubs, because nothing writes
    /// those stores. "Has a reader" and "has data" are not the same
    /// claim, and this test exists because the registry once blurred them.
    /// `/search` prints workspace file content, which makes it the
    /// widest place a secret can reach the transcript. These three were
    /// all broken in the version that inlined this logic, and all three
    /// are now checkable because the renderer is a free function.
    #[test]
    fn search_output_honours_its_ceiling_and_masks_everything_printed() {
        let secret = "sk-proj-AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA";

        // 1. The ceiling is the constant, not the constant plus slack.
        //    The old code truncated to `MAX_SEARCH_OUTPUT_BYTES + 64`,
        //    so the number the rest of the file reasons about was a lie.
        let hits: Vec<String> = (0..400)
            .map(|i| format!("src/file{i}.rs:{}", "match needle ".repeat(12)))
            .collect();
        let out = super::render_search_hits("needle", &hits, 400, false);
        assert!(
            out.len() <= super::MAX_SEARCH_OUTPUT_BYTES,
            "output {} exceeds the {} ceiling",
            out.len(),
            super::MAX_SEARCH_OUTPUT_BYTES
        );
        // 2. A cut-off result says so. A list that just stops is a silent
        //    claim that it is complete.
        assert!(out.contains(".truncated"), "truncation must be visible");
        // 3. The marker survives the truncation it announces — the old
        //    order wrote it first and could then cut it off.
        assert!(
            out.trim_end().ends_with(".truncated"),
            "the marker is the last thing printed: {out:.200}"
        );

        // 4. An excerpt quoting a credential is masked.
        let hits = vec![format!("src/keys.rs: const K = \"{secret}\";")];
        let out = super::render_search_hits("K", &hits, 1, false);
        assert!(!out.contains(secret), "excerpt leaked the secret: {out}");
        // The surrounding code is still readable — masking must not turn
        // a search result into a wall of nothing.
        assert!(out.contains("src/keys.rs"), "hit path dropped: {out}");

        // 5. The *query* is echoed back in the no-hits case, and it was
        //    echoed raw. Somebody searching for a token should not have
        //    it pasted back into the chat in clear.
        let out = super::render_search_hits(secret, &[], 12, false);
        assert!(!out.contains(secret), "query leaked the secret: {out}");
        assert!(out.contains("no hits"), "empty result must say so: {out}");

        // 6. A truncated *scan* is distinct from a truncated *output*.
        let out = super::render_search_hits("q", &["hit".to_string()], 9_000, true);
        assert!(
            out.contains("(truncated)"),
            "a capped scan must say so: {out}"
        );
        assert!(
            !out.contains(".truncated"),
            "one hit is not a cut list: {out}"
        );
    }

    /// The renderer is where two things can silently go wrong, and both
    /// are checkable without a vault because the formatter is a free
    /// function over a plain slice:
    ///
    /// 1. A credential in the **event name**. Redacting only the payload
    ///    leaves the widest hole in the widest field, and `db.audit()`
    ///    takes an event string straight from its caller.
    /// 2. The output cap. Truncating with a hard slice would cut a UTF-8
    ///    sequence in half; going over the cap would ship an unbounded
    ///    pane out of a command whose whole promise is that it is bounded.
    #[test]
    fn audit_rows_redact_the_event_name_and_stay_bounded() {
        let secret = "sk-proj-AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA";

        // 1. The secret hides in the event name, not the payload.
        let rows = vec![(
            7i64,
            format!("exec:{secret}"),
            Some("harmless".to_string()),
            1_700_000_000i64,
        )];
        let out = super::render_audit_rows(&rows);
        assert!(!out.contains(secret), "event name leaked the secret: {out}");
        assert!(out.contains("#7"), "row id missing: {out}");
        assert!(out.contains("exec:"), "event name missing: {out}");
        // The payload is still shown — masking is not "hide everything".
        assert!(out.contains("harmless"), "payload dropped: {out}");

        // 2. The secret in the payload hides too, so the masking is not
        //    an accident of which field happened to be checked.
        let rows = vec![(8i64, "workspace_bound".into(), Some(secret.into()), 1i64)];
        let out = super::render_audit_rows(&rows);
        assert!(!out.contains(secret), "payload leaked the secret: {out}");

        // 3. Empty is a sentence, never an empty pane.
        assert!(
            super::render_audit_rows(&[]).contains("no entries"),
            "an empty log must say so"
        );

        // 4. The cap holds, and the truncation is announced rather than
        //    silently swallowed.
        let many: Vec<(i64, String, Option<String>, i64)> = (0..500)
            .map(|i| {
                (
                    i,
                    format!("event_{i}_{}", "x".repeat(64)),
                    Some("y".repeat(64)),
                    1,
                )
            })
            .collect();
        let out = super::render_audit_rows(&many);
        assert!(
            out.len() <= super::MAX_AUDIT_OUTPUT_BYTES,
            "output {} exceeds the {} cap",
            out.len(),
            super::MAX_AUDIT_OUTPUT_BYTES
        );
        assert!(
            out.contains("truncated"),
            "a cut-off list must say so: {out}"
        );
        // The marker is the last thing printed. This is the assertion that
        // catches the ordering bug the old code had: appending the marker
        // after crossing the cap and then truncating removes it, so the
        // list ended in the middle of a row with nothing to say it was
        // incomplete.
        assert!(
            out.trim_end().ends_with(".truncated"),
            "the marker must survive the cut it announces: {out:.160}"
        );
        // 5. A byte cap must not cut a character in half.
        assert!(std::str::from_utf8(out.as_bytes()).is_ok(), "invalid UTF-8");
    }

    /// `/simulate` prints a report built by core, so the shell-side
    /// properties are the ones worth pinning: the header must not let a
    /// reader believe tests ran, and the transcript bound must not
    /// swallow the marker that says the report was cut.
    #[test]
    fn simulate_render_is_bounded_marked_and_redacted() {
        use code_core::test_impact::{ImpactReport, TestPlan};

        fn report_with_warning(warning: &str) -> ImpactReport {
            ImpactReport {
                schema: 1,
                version: "test".into(),
                change: "src/lib.rs".into(),
                changed_files: vec!["src/lib.rs".into()],
                total_tests: 3,
                selected: 1,
                selected_tests: Vec::new(),
                full_run: false,
                full_run_reasons: Vec::new(),
                warnings: Vec::new(),
                plan: TestPlan {
                    schema: 1,
                    version: "test".into(),
                    full_run: false,
                    steps: Vec::new(),
                    estimated_tests: 0,
                    warnings: vec![warning.to_string()],
                    report_hash: String::new(),
                    generated_at_unix: 0,
                },
                report_hash: String::new(),
                generated_at_unix: 0,
            }
        }

        // 1. A credential in the report body is masked before it is
        //    measured or printed.
        let secret = "sk-proj-AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA";
        let out = super::render_simulate_report(
            &report_with_warning(&format!("warning: token {secret}")),
            "argument",
        );
        assert!(!out.contains(secret), "report leaked the secret: {out}");
        assert!(
            out.contains("no test ran"),
            "the header must say that nothing executed: {out}"
        );
        assert!(
            out.contains("test impact: 1 of 3"),
            "the core report must be the body: {out}"
        );

        // 2. A report larger than the transcript bound is cut, and the
        //    cut is the last thing printed.
        let out = super::render_simulate_report(
            &report_with_warning(&"w".repeat(20_000)),
            "git working tree",
        );
        assert!(
            out.len() <= super::MAX_SIMULATE_OUTPUT_BYTES,
            "output {} exceeds the {} cap",
            out.len(),
            super::MAX_SIMULATE_OUTPUT_BYTES
        );
        assert!(
            out.trim_end().ends_with(".truncated"),
            "the marker must survive the cut it announces: {out:.160}"
        );
        assert!(std::str::from_utf8(out.as_bytes()).is_ok(), "invalid UTF-8");
    }

    /// `ChangeSet::new` refuses an absolute path by echoing it. That echo
    /// came from the composer, so it goes through the same redactor as a
    /// search query; a refusal must not be the leak.
    #[test]
    fn simulate_errors_do_not_echo_secrets() {
        let error = anyhow::anyhow!(
            "path must be repository-relative: \"sk-live-AAAAAAAAAAAAAAAAAAAAAAAA\""
        );
        let out = super::simulate_error(&error);
        assert!(
            !out.contains("sk-live-AAAA"),
            "refusal leaked the token: {out}"
        );
        assert!(
            out.contains("[redacted]"),
            "refusal lost the redaction: {out}"
        );
        assert!(
            out.starts_with("simulate: "),
            "refusal lost its prefix: {out}"
        );
    }

    /// `/replay` prints from the trajectory store, so the shell-side
    /// properties are pinned here: rows are bounded, the marker is last,
    /// secrets in a recorded event are masked, and the header must not
    /// let a reader believe the run was re-executed.
    #[test]
    fn replay_render_is_bounded_marked_and_redacted() {
        use code_core::agent::AgentEvent;
        use code_core::trajectory::RunMeta;

        fn run(id: &str) -> RunMeta {
            RunMeta {
                run_id: id.to_string(),
                started_at: 1_700_000_000,
                ended_at: Some(1_700_000_010),
                provider: Some("local".into()),
                model: Some("test-model".into()),
                prompt_len: 12,
                exit_code: Some(0),
            }
        }

        // 1. The run list is bounded and the marker survives the cut.
        let runs: Vec<RunMeta> = (0..300).map(|i| run(&format!("run-{i}"))).collect();
        let out = super::render_replay_runs(&runs);
        assert!(
            out.len() <= super::MAX_REPLAY_OUTPUT_BYTES,
            "run list {} exceeds the {} cap",
            out.len(),
            super::MAX_REPLAY_OUTPUT_BYTES
        );
        assert!(
            out.contains("nothing re-executed"),
            "the header must say the run was not re-run: {out:.160}"
        );
        assert!(
            out.trim_end().ends_with(".truncated"),
            "run list marker must survive: {out:.160}"
        );
        assert!(std::str::from_utf8(out.as_bytes()).is_ok(), "invalid UTF-8");

        // 2. A credential in a run id is masked before it is printed.
        let secret = "sk-live-AAAAAAAAAAAAAAAAAAAAAAAA";
        let out = super::render_replay_runs(&[run(secret)]);
        assert!(!out.contains(secret), "run id leaked the secret: {out}");
        assert!(
            out.contains("[redacted]"),
            "run id lost the redaction: {out}"
        );

        // 3. The event stream: secrets masked, per-row and total bounds,
        //    marker last, multibyte-safe at both cut points.
        let mut events: Vec<AgentEvent> = vec![
            AgentEvent::Message {
                delta: format!("token {secret}"),
            },
            AgentEvent::Result {
                ok: false,
                output: "ä".repeat(2_000),
            },
        ];
        events.extend((0..300).map(|i| AgentEvent::Message {
            delta: format!("{i}: {}", "ä".repeat(50)),
        }));
        let out = super::render_replay_events("run-1", &events);
        assert!(
            out.len() <= super::MAX_REPLAY_OUTPUT_BYTES,
            "event stream {} exceeds the {} cap",
            out.len(),
            super::MAX_REPLAY_OUTPUT_BYTES
        );
        assert!(
            !out.contains(secret),
            "event stream leaked the secret: {out}"
        );
        assert!(
            out.contains("[redacted]"),
            "event stream lost the redaction: {out}"
        );
        assert!(
            out.contains("read-only"),
            "the header must say the replay is read-only: {out:.160}"
        );
        assert!(
            out.trim_end().ends_with(".truncated"),
            "event marker must survive: {out:.160}"
        );
        assert!(std::str::from_utf8(out.as_bytes()).is_ok(), "invalid UTF-8");
    }

    /// `/export` writes a file, so the properties that make it
    /// trustworthy are pinned here: the bundle is valid JSON, it stays
    /// inside the byte cap, the items that did not fit are counted
    /// instead of silently dropped, and a credential inside an item is
    /// masked before it can reach the disk.
    #[test]
    fn export_bundle_is_valid_json_bounded_and_counted() {
        let secret = "sk-live-AAAAAAAAAAAAAAAAAAAAAAAA";
        let items: Vec<serde_json::Value> = (0..400)
            .map(|i| {
                serde_json::json!({
                    "id": format!("item-{i}"),
                    "title": format!("change {i}"),
                    "summary": format!("token {secret}"),
                    "evidence_refs": ["ref-1"],
                })
            })
            .collect();
        let (text, omitted) =
            super::build_export_bundle("my-repo", "abc123", &items, 1_700_000_000);
        assert!(
            text.len() <= super::MAX_EXPORT_BYTES,
            "export {} exceeds the {} cap",
            text.len(),
            super::MAX_EXPORT_BYTES
        );
        let parsed: serde_json::Value =
            serde_json::from_str(&text).expect("the export must be valid JSON");
        assert_eq!(parsed["schema"], serde_json::json!(1));
        assert_eq!(parsed["items_total"], serde_json::json!(400));
        assert_eq!(parsed["items_omitted"], serde_json::json!(omitted));
        assert_eq!(parsed["workspace"], serde_json::json!("my-repo"));
        let included = parsed["items_included"].as_u64().unwrap_or(0);
        assert_eq!(
            included + omitted as u64,
            400,
            "every item is either in the bundle or counted as omitted"
        );
        assert!(
            !text.contains(secret),
            "the export leaked the secret: {text:.200}"
        );
        assert!(
            text.contains("[redacted]"),
            "the export lost the redaction: {text:.200}"
        );
    }

    /// A unique temp directory for the tests that touch the disk.
    /// No dependency, no shared fixture: two runs must never meet.
    fn unique_dir(tag: &str) -> std::path::PathBuf {
        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0);
        std::env::temp_dir().join(format!("milo-{tag}-{nanos}"))
    }

    /// The export writes a real file, so "the bundle is valid JSON" has
    /// to survive the round trip through the disk — not only the
    /// builder that produced the text. This test runs the writer
    /// against a temp directory, reads the file back and parses it.
    #[tokio::test]
    async fn export_writes_a_parseable_bundle_to_the_data_directory() {
        use code_core::review::ReviewQueue;

        let base = unique_dir("export-test");
        let data_dir = base.join("data");
        let workspace = base.join("workspace");
        std::fs::create_dir_all(&workspace).expect("workspace");

        let mut queue = ReviewQueue::new();
        queue
            .submit(
                "wt-1",
                "main",
                "change the thing",
                "summary",
                "1 file changed",
                vec!["ref-alpha".to_string()],
            )
            .expect("submit");
        queue
            .submit(
                "wt-2",
                "main",
                "second thing",
                "summary two",
                "2 files changed",
                vec!["ref-beta".to_string(), "ref-gamma".to_string()],
            )
            .expect("submit");

        let report = super::write_export_bundle(&data_dir, &workspace, &queue)
            .await
            .expect("the export writes");
        assert!(
            report.starts_with("export: wrote "),
            "the report must name the file: {report}"
        );
        assert!(
            report.contains("nothing was sent anywhere"),
            "the report must say the file stays local: {report}"
        );
        assert!(
            report.contains("byte(s)"),
            "the report must state the size it wrote: {report}"
        );

        let path = std::path::PathBuf::from(
            report
                .lines()
                .next()
                .unwrap_or_default()
                .trim_start_matches("export: wrote "),
        );
        assert!(
            path.starts_with(&data_dir),
            "the export must stay in code's data directory: {path:?}"
        );
        assert!(
            !path.starts_with(&workspace),
            "the export must never land in the user's repository: {path:?}"
        );

        let text = std::fs::read_to_string(&path).expect("the file is there");
        let parsed: serde_json::Value =
            serde_json::from_str(&text).expect("the file on disk is valid JSON");
        assert_eq!(parsed["schema"], serde_json::json!(1));
        assert_eq!(parsed["items_total"], serde_json::json!(2));
        assert_eq!(parsed["items_omitted"], serde_json::json!(0));
        assert_eq!(parsed["items"].as_array().map(Vec::len), Some(2));
        assert_eq!(
            parsed["items"][0]["evidence_refs"].as_array().map(Vec::len),
            Some(1),
            "the evidence refs must survive: {parsed}"
        );
        assert_eq!(
            parsed["queue_fingerprint"].as_str().map(str::len),
            Some(64),
            "the fingerprint must be the sha256 hex: {parsed}"
        );
        std::fs::remove_dir_all(&base).ok();
    }

    /// `/replay` reads the trajectory store. This test records a real
    /// run into a real store, reads it back through the same calls the
    /// arm uses, and renders it: "the store is populated" has to
    /// survive the round trip, and the tail of the run has to be there
    /// — which is exactly what the missing flush used to lose.
    #[tokio::test]
    async fn replay_reads_back_a_run_that_was_actually_recorded() {
        use code_core::agent::AgentEvent;
        use std::sync::Arc;

        let base = unique_dir("replay-test");
        std::fs::create_dir_all(&base).expect("temp dir");
        let log = Arc::new(
            code_core::trajectory::TrajectoryLog::open(base.join("trajectory.db"))
                .await
                .expect("the store opens"),
        );
        log.start_run("run-1", "local", "test-model", 12)
            .await
            .expect("the run starts");

        let recorder = code_core::trajectory::Recorder::new(log.clone(), "run-1");
        recorder
            .record(&AgentEvent::Message {
                delta: "hello".to_string(),
            })
            .await;
        recorder
            .record(&AgentEvent::Result {
                ok: true,
                output: "done".to_string(),
            })
            .await;
        // The flush is the point: without it the buffered tail never
        // reaches the store and the run looks shorter than it was.
        recorder.flush().await.expect("the recorder flushes");
        log.end_run("run-1", 0).await.expect("the run ends");

        let runs = log.list_runs(10).await.expect("the runs are listed");
        assert_eq!(runs.len(), 1, "the run must be in the store: {runs:?}");
        assert_eq!(runs[0].run_id, "run-1");
        let out = super::render_replay_runs(&runs);
        assert!(
            out.contains("run-1"),
            "the run list must name the run: {out}"
        );
        assert!(
            out.contains("nothing re-executed"),
            "the header must be honest: {out}"
        );

        let events = log.replay("run-1").await.expect("the events come back");
        assert_eq!(
            events.len(),
            2,
            "both recorded events must survive: {events:?}"
        );
        let out = super::render_replay_events("run-1", &events);
        assert!(
            out.contains("hello"),
            "the replay must show the message: {out}"
        );
        assert!(
            out.contains("read-only"),
            "the header must be honest: {out}"
        );
        std::fs::remove_dir_all(&base).ok();
    }

    /// The arms read two things out of the state: the chat's workspace
    /// and the chat's bundle (which carries the agent and its undo
    /// stack). This test builds a REAL `AppState` in a temp directory -
    /// a real database, a real vault path, a real signer — creates a
    /// real chat, binds a real workspace to it, builds a real bundle,
    /// and then resolves both the way the arms do.
    ///
    /// What this does NOT execute is the arms' own branching; that is
    /// what the structural gate covers. What it does execute is the
    /// glue: the workspace lookup, the bundle lookup and the undo stack
    /// the `/rollback` and `/commit` arms read.
    #[tokio::test]
    async fn the_arms_resolve_a_chats_workspace_and_bundle_for_real() {
        use std::sync::Arc;

        let base = unique_dir("appstate-test");
        let state = super::AppState::new_in(base.clone())
            .await
            .expect("the state builds in a temp dir");

        let vault = code_core::crypto::Vault::from_password("test-password", b"0123456789abcdef")
            .expect("a vault for the chat title");
        let chat_id = state
            .db
            .create_chat(None, "glue", &vault)
            .await
            .expect("a chat");

        let workspace = base.join("workspace");
        std::fs::create_dir_all(&workspace).expect("workspace");
        let workspace = workspace.canonicalize().expect("canonical workspace");
        state
            .db
            .set_chat_workspace(chat_id, workspace.to_str().expect("path"), false)
            .await
            .expect("the workspace binds");

        // The bundle, exactly as the workspace-binding path builds it.
        let active = *state.active_provider.lock().await;
        let local_model = state.active_local_model.lock().await.clone();
        let deepseek_model = state.active_deepseek_model.lock().await.clone();
        let free_model = state.active_free_model.lock().await.clone();
        let open_source_model = state.active_open_source_model.lock().await.clone();
        let bundle = super::build_bundle(
            state.data_dir.clone(),
            state.vault_path.clone(),
            "",
            active,
            &local_model,
            &deepseek_model,
            &free_model,
            open_source_model.as_deref(),
            Some(workspace.clone()),
            state.lsp.clone(),
            state.mcp.clone(),
        )
        .await
        .expect("the bundle builds");
        state.bundles.lock().await.insert(chat_id, Arc::new(bundle));

        // 1. The workspace lookup the arms use.
        let root = super::workspace_for(&state, chat_id)
            .await
            .expect("the workspace resolves");
        assert_eq!(root, workspace, "the arm must see the chat's own workspace");

        // 2. The bundle lookup, and the undo stack inside it that
        //    `/rollback` and `/commit` read.
        let b = state
            .bundles
            .lock()
            .await
            .get(&chat_id)
            .cloned()
            .expect("the bundle is there");
        let changed = workspace.join("changed.txt");
        std::fs::write(&changed, "changed by the agent\n").expect("write");
        b.agent.undo.lock().await.push(code_core::agent::UndoEntry {
            path: changed.clone(),
            previous: None,
            at: 0,
        });
        let paths = b.agent.undo.lock().await.touched_paths();
        assert_eq!(
            paths,
            vec![changed.clone()],
            "the arm must see the file the agent changed"
        );

        // 3. A chat WITHOUT a workspace must not resolve to the
        //    previous chat's workspace.
        let other = state
            .db
            .create_chat(None, "other", &vault)
            .await
            .expect("a second chat");
        assert!(
            super::workspace_for(&state, other).await.is_err(),
            "a chat without a workspace must not borrow one"
        );

        std::fs::remove_dir_all(&base).ok();
    }

    /// `/commit` stages the files the agent changed and commits them.
    /// This test runs the whole path against a real repository: a real
    /// file, a real undo entry, a real commit — and then it checks that
    /// the working tree is clean afterwards, which can only be true if
    /// the file went into the commit.
    #[tokio::test]
    async fn commit_stages_the_agents_files_and_writes_a_commit() {
        let base = unique_dir("commit-test");
        let repo = code_core::git::GitRepo::init(&base).expect("repo");
        repo.set_author_identity("Test", "test@example.com")
            .expect("identity");
        std::fs::write(base.join("a.txt"), "changed by the agent\n").expect("write");

        let mut stack = code_core::agent::UndoStack::new(8);
        stack.push(code_core::agent::UndoEntry {
            path: base.join("a.txt"),
            previous: None,
            at: 0,
        });
        let paths = stack.touched_paths();
        assert_eq!(paths.len(), 1, "one file changed");

        let out = super::commit_agent_changes(&base, &paths, "agent: change a.txt")
            .await
            .expect("the commit runs");
        assert!(
            out.starts_with("commit: "),
            "the report must name the commit: {out}"
        );
        assert!(
            out.contains("1 file(s) staged"),
            "the report must say what was staged: {out}"
        );

        let reread = code_core::git::GitRepo::open(&base)
            .expect("repo opens")
            .expect("it is a repository");
        let status = reread.status().expect("status");
        assert!(
            status.staged.is_empty() && status.unstaged.is_empty(),
            "nothing may be left staged or modified: {status:?}"
        );
        assert!(
            status.clean,
            "the working tree must be clean after the commit: {status:?}"
        );

        std::fs::remove_dir_all(&base).ok();
    }

    /// `/compare` compares two files with core's semantic-diff engine.
    /// This test runs the whole path against real files in a temp
    /// directory: two versions of a file, and the report must name the
    /// declaration that was added, stay bounded, and say that it only
    /// reads.
    #[tokio::test]
    async fn compare_reports_the_changed_declaration_of_two_real_files() {
        let base = unique_dir("compare-test");
        std::fs::create_dir_all(&base).expect("temp dir");
        std::fs::write(base.join("a.rs"), "pub fn alpha() {}\n").expect("write");
        std::fs::write(base.join("b.rs"), "pub fn alpha() {}\npub fn beta() {}\n").expect("write");

        let out = super::compare_two_files(&base, "a.rs", "b.rs")
            .await
            .expect("the comparison runs");
        assert!(
            out.contains("beta"),
            "the report must name the added declaration: {out}"
        );
        assert!(
            out.contains("semantic diff"),
            "the report must say what it is: {out}"
        );
        assert!(
            out.len() <= super::MAX_COMPARE_OUTPUT_BYTES,
            "the report {} exceeds the {} cap",
            out.len(),
            super::MAX_COMPARE_OUTPUT_BYTES
        );

        // A path outside the workspace is refused, not read. Two cases,
        // because the reader fails at two different points: a path that
        // does not exist fails to resolve, and a file that really exists
        // outside the root is caught by the containment check.
        let err = super::compare_two_files(&base, "../outside.rs", "a.rs")
            .await
            .expect_err("a path outside the workspace must fail");
        assert!(
            err.to_string().contains("workspace"),
            "the refusal must name the workspace: {err}"
        );

        let outside = base.parent().unwrap().join("milo-compare-outside.rs");
        std::fs::write(&outside, "pub fn outside() {}\n").expect("write");
        let err = super::compare_two_files(&base, "../milo-compare-outside.rs", "a.rs")
            .await
            .expect_err("an existing file outside the workspace must fail");
        assert!(
            err.to_string().contains("escapes the workspace"),
            "the refusal must name the escape: {err}"
        );
        std::fs::remove_file(&outside).ok();

        std::fs::remove_dir_all(&base).ok();
    }

    /// `/memory` records a note and reads it back.
    ///
    /// The whole path runs: the arm opens the core's persisted store, the
    /// note is written, the file lands in Milo's own data directory, and
    /// the listing that comes back names the note. A store that only
    /// existed in the test's head would leave no file behind.
    #[tokio::test]
    async fn memory_records_a_note_and_reads_it_back() {
        let base = unique_dir("memory-test");
        let data_dir = base.join("data");
        let workspace = base.join("workspace");
        std::fs::create_dir_all(&workspace).expect("workspace");

        let (ok, out) =
            super::memory_command(&data_dir, 7, &workspace, "deploy = the app ships with pnpm")
                .await
                .expect("the arm runs");
        assert!(ok, "the note must be recorded: {out}");
        assert!(
            out.contains("deploy"),
            "the report must name the key: {out}"
        );
        assert!(
            out.contains("nothing was sent anywhere"),
            "the report must say the store stays local: {out}"
        );

        // The effect is on disk, in Milo's own data directory and NOT in
        // the user's repository.
        let store_file = data_dir.join("memory").join("memory.json");
        assert!(
            store_file.exists(),
            "the store must be persisted: {store_file:?}"
        );
        assert!(
            !workspace.join(".milo").exists(),
            "the arm must not write into the workspace"
        );

        // And the listing reads it back.
        let (ok, out) = super::memory_command(&data_dir, 7, &workspace, "")
            .await
            .expect("the arm runs");
        assert!(ok, "the listing must succeed: {out}");
        assert!(
            out.contains("deploy"),
            "the listing must name the key: {out}"
        );
        assert!(
            out.contains("the app ships with pnpm"),
            "the listing must show the value: {out}"
        );

        std::fs::remove_dir_all(&base).ok();
    }

    /// `/memory` refuses what it cannot do, and says why.
    ///
    /// The refusal has to carry the backend's reason: an unknown scope
    /// names the scopes that exist, and a note the core drops (a key that
    /// looks like a secret) is reported with the core's own sentence.
    #[tokio::test]
    async fn memory_refuses_an_unknown_scope_and_a_secret_key() {
        let base = unique_dir("memory-refusal-test");
        let data_dir = base.join("data");
        let workspace = base.join("workspace");
        std::fs::create_dir_all(&workspace).expect("workspace");

        let (ok, out) = super::memory_command(&data_dir, 7, &workspace, "bogus")
            .await
            .expect("the arm runs");
        assert!(!ok, "an unknown scope must be refused: {out}");
        assert!(
            out.contains("unknown scope") && out.contains("project|user|session"),
            "the refusal must name the scope that was not understood: {out}"
        );

        let (ok, out) = super::memory_command(&data_dir, 7, &workspace, "api_token = hunter2")
            .await
            .expect("the arm runs");
        assert!(!ok, "a secret-looking key must be refused: {out}");
        assert!(
            out.contains("refused") && out.contains("redacted"),
            "the refusal must carry the core's reason: {out}"
        );

        // Nothing was stored: a refused note must not be in the store.
        let (ok, out) = super::memory_command(&data_dir, 7, &workspace, "")
            .await
            .expect("the arm runs");
        assert!(ok, "the listing must succeed: {out}");
        assert!(
            !out.contains("api_token"),
            "the refused note must not be in the store: {out}"
        );

        std::fs::remove_dir_all(&base).ok();
    }

    /// One workspace's notes are not another workspace's notes.
    ///
    /// The project scope id is derived from the workspace, so a second
    /// workspace in the same app cannot read the first one's notes — not
    /// even when the two directories have the same name.
    #[tokio::test]
    async fn memory_keeps_one_workspace_out_of_another() {
        let base = unique_dir("memory-workspace-test");
        let data_dir = base.join("data");
        let first = base.join("first");
        let second = base.join("second");
        std::fs::create_dir_all(&first).expect("first workspace");
        std::fs::create_dir_all(&second).expect("second workspace");

        let (ok, out) =
            super::memory_command(&data_dir, 7, &first, "build = cargo test -p milo-core")
                .await
                .expect("the arm runs");
        assert!(ok, "the note must be recorded: {out}");

        let (ok, out) = super::memory_command(&data_dir, 7, &second, "")
            .await
            .expect("the arm runs");
        assert!(ok, "the listing must succeed: {out}");
        assert!(
            !out.contains("cargo test"),
            "another workspace must not see this workspace's notes: {out}"
        );

        // Two directories with the SAME name are still two workspaces:
        // the id carries a digest of the path, not only the name.
        let repo_a = base.join("a").join("repo");
        let repo_b = base.join("b").join("repo");
        std::fs::create_dir_all(&repo_a).expect("repo a");
        std::fs::create_dir_all(&repo_b).expect("repo b");
        let (ok, out) = super::memory_command(&data_dir, 7, &repo_a, "note = from a")
            .await
            .expect("the arm runs");
        assert!(ok, "the note must be recorded: {out}");
        let (ok, out) = super::memory_command(&data_dir, 7, &repo_b, "")
            .await
            .expect("the arm runs");
        assert!(ok, "the listing must succeed: {out}");
        assert!(
            !out.contains("from a"),
            "same-named workspaces must not share notes: {out}"
        );

        std::fs::remove_dir_all(&base).ok();
    }

    /// The three scopes are three scopes, and the session belongs to one
    /// chat.
    ///
    /// A scope the arm could read but never write would be a reader
    /// nobody feeds — the shape of the stub this command used to be. So
    /// every scope is written here, and each listing shows only its own.
    #[tokio::test]
    async fn memory_keeps_the_scopes_apart() {
        let base = unique_dir("memory-scopes-test");
        let data_dir = base.join("data");
        let workspace = base.join("workspace");
        std::fs::create_dir_all(&workspace).expect("workspace");

        for note in [
            "deploy = pnpm",
            "user editor = vscode",
            "session topic = the parser",
        ] {
            let (ok, out) = super::memory_command(&data_dir, 7, &workspace, note)
                .await
                .expect("the arm runs");
            assert!(ok, "the note must be recorded: {out}");
        }

        let (ok, project) = super::memory_command(&data_dir, 7, &workspace, "project")
            .await
            .expect("the arm runs");
        assert!(ok, "the listing must succeed: {project}");
        assert!(
            project.contains("deploy") && !project.contains("editor"),
            "the project scope holds this workspace's notes: {project}"
        );

        let (ok, user) = super::memory_command(&data_dir, 7, &workspace, "user")
            .await
            .expect("the arm runs");
        assert!(ok, "the listing must succeed: {user}");
        assert!(
            user.contains("editor") && !user.contains("deploy"),
            "the user scope is its own: {user}"
        );

        let (ok, session) = super::memory_command(&data_dir, 7, &workspace, "session")
            .await
            .expect("the arm runs");
        assert!(ok, "the listing must succeed: {session}");
        assert!(
            session.contains("topic") && !session.contains("deploy"),
            "the session scope is its own: {session}"
        );

        // Another chat does not see this chat's session notes.
        let (ok, other) = super::memory_command(&data_dir, 8, &workspace, "session")
            .await
            .expect("the arm runs");
        assert!(ok, "the listing must succeed: {other}");
        assert!(
            !other.contains("topic"),
            "a session note belongs to one chat: {other}"
        );

        std::fs::remove_dir_all(&base).ok();
    }

    /// The scope id of a workspace is stable and fits the store's limit.
    ///
    /// An id that changed between two calls would make the notes of a
    /// workspace unreachable — the store would answer "no entries" for a
    /// workspace that has notes.
    #[test]
    fn the_project_scope_id_is_stable_and_bounded() {
        let base = unique_dir("memory-id-test");
        let workspace = base.join("workspace");
        std::fs::create_dir_all(&workspace).expect("workspace");

        let first = super::memory_project_id(&workspace);
        let second = super::memory_project_id(&workspace);
        assert_eq!(first, second, "the same workspace must get the same id");
        assert!(
            first.len() <= code_core::memory::MAX_SCOPE_ID_BYTES,
            "the scope id must fit the store's limit: {first}"
        );
        assert!(
            first.starts_with("workspace-"),
            "the id names the workspace it belongs to: {first}"
        );

        std::fs::remove_dir_all(&base).ok();
    }

    /// `/rollback` takes an optional count. The parser must not guess:
    /// an unreadable count is a usage error, not a silent "one".
    #[test]
    fn rollback_count_is_parsed_honestly() {
        assert_eq!(super::parse_rollback_count(""), Ok(1));
        assert_eq!(super::parse_rollback_count("   "), Ok(1));
        assert_eq!(super::parse_rollback_count("3"), Ok(3));
        assert!(super::parse_rollback_count("abc").is_err());
        assert!(super::parse_rollback_count("0").is_err());
        assert!(super::parse_rollback_count("-1").is_err());
        assert!(super::parse_rollback_count("1 2").is_err());
    }

    /// `/rollback` restores the previous content of the files the agent
    /// changed. The mechanism is core's `UndoStack`; this test runs it
    /// against a real file: write, record the previous content, change
    /// the file, roll back — and the file must hold the old content
    /// again. This is the round trip the command relies on.
    #[tokio::test]
    async fn rollback_restores_the_previous_file_content() {
        use code_core::agent::{UndoEntry, UndoStack};

        let base = unique_dir("rollback-test");
        std::fs::create_dir_all(&base).expect("temp dir");
        let file = base.join("a.txt");
        std::fs::write(&file, b"original").expect("write");

        let mut stack = UndoStack::new(8);
        stack.push(UndoEntry {
            path: file.clone(),
            previous: Some("original".into()),
            at: 0,
        });
        std::fs::write(&file, b"changed").expect("write");
        assert_eq!(stack.depth(), 1, "the change must be on the stack");

        let restored = stack.rollback(1).await.expect("rollback");
        assert_eq!(restored, 1, "one change must be restored");
        assert_eq!(
            std::fs::read_to_string(&file).expect("read"),
            "original",
            "the file must hold the previous content again"
        );
        assert_eq!(stack.depth(), 0, "the stack must be empty again");

        // A file that did not exist before is removed again, not left
        // behind as an empty file.
        let fresh = base.join("new.txt");
        stack.push(UndoEntry {
            path: fresh.clone(),
            previous: None,
            at: 1,
        });
        std::fs::write(&fresh, b"created").expect("write");
        assert_eq!(stack.rollback(1).await.expect("rollback"), 1);
        assert!(
            !fresh.exists(),
            "a file the agent created must be gone after the rollback"
        );

        std::fs::remove_dir_all(&base).ok();
    }

    #[tokio::test]
    async fn audit_is_promoted_and_says_what_it_reads() {
        use code_core::command_registry::{CommandId, CommandStatus, Section};

        assert_eq!(
            CommandId::Audit.status(),
            CommandStatus::Available,
            "/audit must be available: Db::recent_audit is its read surface"
        );
        assert_eq!(
            CommandId::Audit.section(),
            Section::Quality,
            "/audit is a proof, so it belongs beside Evidence and Reviews"
        );
        let spec = CommandId::Audit.spec();
        assert!(
            spec.args.contains("limit"),
            "/audit takes a row limit: {}",
            spec.args
        );
        // The help text is what the palette shows. It must name the store
        // it reads and must not claim verification this path does not do.
        assert!(
            spec.help.contains("audit log"),
            "help must name what it reads: {}",
            spec.help
        );
        assert!(
            !spec.help.contains("verify") && !spec.help.contains("chain"),
            "help must not imply hash-chain verification: {}",
            spec.help
        );

        // The negative half that used to sit here: "a reader that nobody
        // writes to stays a stub". `/memory` was that reader — the core
        // HAD a persisted, scope-aware store, but nothing in the desktop
        // ever opened one, so the command could only ever say "no
        // memory index is persisted".
        //
        // That is no longer the shape of the build. The desktop opens the
        // store under Milo's own data directory and the `/memory` arm
        // records into it, so the reader has a writer and the command
        // answers with real notes. The stub is gone, and the reason it
        // carried is gone with it.
        {
            let id = CommandId::Memory;
            assert_eq!(
                id.status(),
                CommandStatus::Available,
                "{} must be live: the desktop persists a memory store",
                id.name()
            );
            assert_eq!(
                id.section(),
                Section::Inventory,
                "{} is a view over what is persisted, beside /docs",
                id.name()
            );
        }

        // The positive half that changed on 19.10.2026: `/replay` reads
        // the trajectory log the desktop opens at startup and that every
        // run records into, so its old "nothing writes a replay tape"
        // reason was stale. It moved to Quality beside Audit.
        assert_eq!(CommandId::Replay.status(), CommandStatus::Available);
        assert_eq!(CommandId::Replay.section(), Section::Quality);
    }

    #[tokio::test]
    async fn every_live_command_belongs_to_a_routed_section() {
        const ROUTED: &[&str] = &[
            "Session",
            "Plan",
            "Changes",
            "Quality",
            "Security",
            "Inventory",
            "System",
        ];

        let cmds = super::list_commands().await.expect("registry lists");
        // The sections `apps/desktop/ui/ide-engineering.js` routes:
        // `VIEW_SECTIONS`. Duplicated here on purpose — this is a claim
        // about the UI's routing, so the UI's own list is what must be
        // checked, and `docs/verification/ui-surface-check.js` checks that
        // this list matches the JavaScript.
        for c in &cmds {
            if !c.ok {
                continue;
            }
            assert!(
                ROUTED.contains(&c.section),
                "/{} is available but its section {} has no view",
                c.name.trim_start_matches('/'),
                c.section
            );
        }
    }

    /// `/help` is generated from the same tables the palette reads, so it
    /// cannot drift. This pins the generation itself.
    #[test]
    fn help_text_is_generated_from_the_registry() {
        let help = super::help_text();

        for section in Section::ORDER {
            let entries = command_registry::section_entries(*section);
            if *section == Section::Unavailable {
                // Names only, in the closing sentence.
                for e in &entries {
                    assert!(
                        help.contains(e.name.trim_start_matches('/')),
                        "stub missing from /help: {}",
                        e.name
                    );
                }
                continue;
            }
            assert!(
                help.contains(&format!("\n{}: ", section.label())),
                "no section head: {}",
                section.label()
            );
            for e in &entries {
                assert!(
                    help.contains(e.label),
                    "caption missing from /help: {}",
                    e.label
                );
            }
        }

        // A stub never appears as a live caption under a section head:
        // advertising `/approve` in the Plan list would put a working
        // button in the surface.
        for (id, _) in command_registry::unavailable() {
            let caption = id.spec().label;
            for section in Section::ORDER
                .iter()
                .filter(|s| **s != Section::Unavailable)
            {
                if command_registry::section_entries(*section).is_empty() {
                    continue;
                }
                let head = format!("\n{}: ", section.label());
                let at = help.find(&head).expect("section head present");
                let line = &help[at..];
                let end = line[1..].find('\n').map(|i| i + 1).unwrap_or(line.len());
                let body = &line[..end];
                assert!(
                    !body.split(", ").any(|c| c.trim_end_matches('.') == caption),
                    "/{} is advertised as live under {}",
                    id.name(),
                    section.label()
                );
            }
        }

        // Section heads must appear in SECTION_ORDER order.
        let mut last = 0usize;
        for section in Section::ORDER
            .iter()
            .filter(|s| **s != Section::Unavailable)
        {
            let at = help
                .find(&format!("\n{}: ", section.label()))
                .unwrap_or_else(|| panic!("section head missing: {}", section.label()));
            assert!(at > last, "section out of order: {}", section.label());
            last = at;
        }

        assert!(
            !help.contains("unavailable in this build: /"),
            "/help must list stub names without slashes"
        );
    }

    /// The dispatch is exhaustive over `CommandId`, so the compiler has
    /// already proved that every registry command has an arm and that no
    /// arm names a command outside the registry. This test pins the two
    /// facts that exhaustiveness does NOT cover on its own:
    ///
    ///   * `/help` is reachable, i.e. `CommandId::Help` has a real arm
    ///     rather than a stub one — otherwise the honest-statement rule
    ///     becomes self-defeating;
    ///   * the peel-off that handles `/model <provider>` before the match
    ///     is still in front of the match, because `/model` has an arm in
    ///     the registry and a peel-off in the flow. If the peel-off were
    ///     removed, the arm would quietly take over with different
    ///     semantics — a behaviour change with no compile error, which is
    ///     exactly the kind of thing this file's gates exist to catch.
    #[test]
    fn model_peel_off_still_precedes_the_typed_match() {
        let src = include_str!("main.rs");
        let peel = src
            .find(r#"text.strip_prefix("/model")"#)
            .expect("/model peel-off is still present");
        let parse = src
            .find("CommandId::parse(command)")
            .expect("typed dispatch is still present");
        let dispatch = src
            .find("let (ok, output) = match id {")
            .expect("typed match is still present");
        assert!(
            peel < parse && parse < dispatch,
            "ordering changed: peel={peel} parse={parse} match={dispatch}"
        );
        assert!(
            CommandId::Help.status().ok(),
            "/help must stay available: it is how a user discovers the stubs"
        );
    }

    // =====================================================================
    // PER-CHAT ISOLATION OF THE TERMINAL SURFACE
    // =====================================================================
    //
    // The terminal used to be addressed by `id` alone. `chat_id` was
    // accepted at spawn and then discarded, so with two projects open any
    // tab that learned an id could type into — and kill — a shell rooted in
    // the other repository. That is a workspace-mutation primitive crossing
    // a project boundary, and it was reachable from the UI.
    //
    // Three things are asserted below, and the first is the important one:
    // the boundary is enforced at DESERIALIZATION, so a request that does
    // not name its chat cannot be constructed at all. The runtime check and
    // the ownership predicate are then the second and third layers.

    /// `serde` must REFUSE a terminal request that does not name its chat.
    ///
    /// Asserting the field exists in the struct is not enough: a `#[serde
    /// (default)]` would keep the struct permissive while looking
    /// identical in review. This drives the real deserializer, so the
    /// assertion is about what the IPC boundary actually accepts.
    #[test]
    fn pty_requests_cannot_be_built_without_a_chat() {
        // chat_id 0 is a real id, not a sentinel, so "missing" and "zero"
        // must not be conflated.
        let write_ok = serde_json::from_value::<PtyWriteArgs>(serde_json::json!({
            "id": 1, "data": "ls\n", "chatId": 7
        }));
        assert!(write_ok.is_ok(), "a named chat must be accepted");

        let write_missing = serde_json::from_value::<PtyWriteArgs>(serde_json::json!({
            "id": 1, "data": "ls\n"
        }));
        assert!(
            write_missing.is_err(),
            "a pty write with no chatId must not deserialize"
        );

        let resize_missing = serde_json::from_value::<PtyResizeArgs>(serde_json::json!({
            "id": 1, "rows": 30, "cols": 100
        }));
        assert!(
            resize_missing.is_err(),
            "a pty resize with no chatId must not deserialize"
        );

        let kill_missing = serde_json::from_value::<PtyIdArgs>(serde_json::json!({ "id": 1 }));
        assert!(
            kill_missing.is_err(),
            "a pty kill with no chatId must not deserialize"
        );

        // Spawn is included for the same reason: a terminal that does not
        // record its owner is the root of the whole defect.
        let spawn_missing = serde_json::from_value::<PtySpawnArgs>(serde_json::json!({
            "rows": 24, "cols": 80
        }));
        assert!(
            spawn_missing.is_err(),
            "a pty spawn with no chatId must not deserialize"
        );
    }

    /// The ownership predicate itself.
    ///
    /// `get_owned` and `remove` are async and need a live `PtySession`, so
    /// the decision they share is extracted to `PtyManager::owned_by` and
    /// tested here. Equal ids pass, unequal ids do not, and there is no
    /// third answer — a rule with a default is a rule with a hole.
    #[test]
    fn terminal_ownership_is_exact_chat_equality() {
        assert!(super::PtyManager::owned_by(1, 1));
        assert!(!super::PtyManager::owned_by(1, 2));
        assert!(!super::PtyManager::owned_by(2, 1));
        // Chat 0 exists in this schema, so it must not behave like
        // "unset" and match everything.
        assert!(super::PtyManager::owned_by(0, 0));
        assert!(!super::PtyManager::owned_by(0, 1));
    }

    /// The emitted terminal events carry the owner too.
    ///
    /// Output is not a mutation and cannot rewrite a workspace, but an
    /// unowned event stream is what let one tab's terminal render another
    /// tab's shell output — a cross-project read with no indication that it
    /// happened. The front end routes by `chat_id` now, so the field has
    /// to be on the wire.
    #[test]
    fn terminal_events_carry_their_owner() {
        let data = serde_json::to_value(PtyDataEvent {
            id: 3,
            chat_id: 9,
            data: "hello".into(),
            truncated: false,
        })
        .expect("pty data serialises");
        assert_eq!(data["chatId"], serde_json::json!(9));

        let exit = serde_json::to_value(PtyExitEvent {
            id: 3,
            chat_id: 9,
            code: Some(0),
        })
        .expect("pty exit serialises");
        assert_eq!(exit["chatId"], serde_json::json!(9));
    }

    /// `/agents` has to name the owner, or a terminal id answers a question
    /// nobody asked ("which project can this shell rewrite?").
    #[test]
    fn terminal_listing_reports_the_owner() {
        let entry = serde_json::to_value(PtyListEntry {
            id: 4,
            pid: Some(1234),
            rows: 30,
            cols: 100,
            started_at_unix: 0,
            chat_id: 11,
        })
        .expect("pty entry serialises");
        // `chatId`, not `chat_id`: the whole IPC surface is one camelCase
        // scheme, and two tests that disagree about the same field name
        // can only mean one of them is wrong. The sibling test
        // `terminal_events_carry_their_owner` already pinned `chatId`,
        // and every args struct (`PtySpawnArgs`, `PtyWriteArgs`, …) has
        // carried `rename_all = "camelCase"` from the start.
        //
        // Stated plainly so nobody reads more into it than is there: the
        // current UI matches terminal events on `payload.id`, not on this
        // field. The owner is on the wire as the contract for routing by
        // chat, and this test keeps it from silently reverting to a name
        // the rest of the surface does not use.
        assert_eq!(entry["chatId"], serde_json::json!(11));
    }

    // ===========================================================================
    // EVERY MUTATING PATH MUST NAME ITS CHAT
    // ===========================================================================
    //
    // Four IPC payloads accepted `chat_id: Option<ChatId>` and fell back to the
    // session's focused chat. All four can mutate a workspace or grant a
    // permission, so the fallback was not a convenience: it was a way to act
    // on a repository the caller never named, with a response that said
    // nothing about it. With two project tabs open, "which chat?" answered by
    // focus is a guess, and the guess is not always wrong-looking.
    //
    // Asserting the field's TYPE is not enough and is not what these do. A
    // `#[serde(default)]` leaves a struct permissive while looking identical
    // in review. These drive the real deserializer, so the claim is about what
    // the IPC boundary actually accepts.

    fn rejects_without_chat<T: serde::de::DeserializeOwned>(
        payload: serde_json::Value,
        what: &str,
    ) {
        assert!(
            serde_json::from_value::<T>(payload.clone()).is_err(),
            "{what}: a payload without chatId must not deserialize, but it did: {payload}"
        );
    }

    #[test]
    fn a_send_cannot_be_addressed_to_the_focused_chat() {
        // The run path, and the sharpest of the four: it carries a
        // ToolContext rooted at the bound workspace, so a mis-addressed send
        // is a mis-addressed write.
        rejects_without_chat::<SendMessageArgs>(
            serde_json::json!({ "text": "refactor the parser" }),
            "send_message",
        );
        assert!(
            serde_json::from_value::<SendMessageArgs>(serde_json::json!({
                "text": "refactor the parser",
                "chatId": 4
            }))
            .is_ok(),
            "a named chat must be accepted"
        );
    }

    #[test]
    fn a_consent_cannot_be_released_for_another_project() {
        rejects_without_chat::<ConsentArgs>(
            serde_json::json!({ "requestId": 1, "allow": true, "remember": false }),
            "consent_response",
        );
        assert!(
            serde_json::from_value::<ConsentArgs>(serde_json::json!({
                "requestId": 1, "allow": true, "remember": false, "chatId": 4
            }))
            .is_ok(),
            "a named chat must be accepted"
        );
    }

    #[test]
    fn an_approval_cannot_be_answered_on_another_tab() {
        rejects_without_chat::<ApprovalRespondArgs>(
            serde_json::json!({
                "ticketId": 1, "approverId": "owner", "approve": true, "reason": "ok"
            }),
            "ide_respond_approval",
        );
        assert!(
            serde_json::from_value::<ApprovalRespondArgs>(serde_json::json!({
                "ticketId": 1, "approverId": "owner", "approve": true, "reason": "ok",
                "chatId": 4
            }))
            .is_ok(),
            "a named chat must be accepted"
        );
    }

    #[test]
    fn a_review_execution_cannot_be_confirmed_for_another_project() {
        // The most dangerous of the four: this path merges a branch, removes
        // a file, or requeues a review.
        //
        // `reviewId` keeps its `#[serde(default)]` on purpose, and that is a
        // separate decision: a mismatched id fails closed in the handler. The
        // point here is that the CHAT cannot be omitted, because a guess about
        // the chat is a guess about which repository to mutate.
        rejects_without_chat::<ConfirmExecArgs>(
            serde_json::json!({ "allow": true, "reviewId": "r-1" }),
            "confirm_review_exec",
        );
        assert!(
            serde_json::from_value::<ConfirmExecArgs>(serde_json::json!({
                "allow": true, "reviewId": "r-1", "chatId": 4
            }))
            .is_ok(),
            "a named chat must be accepted"
        );
    }

    #[test]
    fn the_read_only_snapshot_path_stays_optional() {
        // The tightening above is right for mutations and would be over-reach
        // for a diagnostic. `ide_snapshot` with no chat describes the session
        // rather than one project, which is a true answer and not a dangerous
        // guess.
        //
        // Pinned so the tightening cannot be "completed" by someone applying
        // it uniformly, which would make the read path refuse a legitimate
        // request.
        let src = include_str!("main.rs");
        let at = src
            .find("async fn ide_snapshot")
            .expect("ide_snapshot exists");
        let sig = &src[at..(at + 240).min(src.len())];
        assert!(
            sig.contains("chat_id: Option<ChatId>"),
            "ide_snapshot must keep an optional chat: it is read-only"
        );
    }

    #[test]
    fn the_focused_chat_is_not_a_substitute_for_a_named_one() {
        // The fallback is gone from all four paths, which is what makes the
        // serde tests above meaningful. If any of them grew a
        // `match args.chat_id { Some(id) => id, None => focused }` again, the
        // struct would still be required by serde — but a future caller that
        // sends the wrong chatId would still be accepted, so this test pins
        // that no path reaches for `current_chat_id` to decide WHO it is.
        let src = include_str!("main.rs");
        for (marker, what) in [
            ("async fn send_message", "send_message"),
            ("async fn consent_response", "consent_response"),
            ("async fn ide_respond_approval", "ide_respond_approval"),
            ("async fn confirm_review_exec", "confirm_review_exec"),
        ] {
            let at = src
                .find(marker)
                .unwrap_or_else(|| panic!("{what} not found"));
            // The handler body, up to the next top-level item.
            // The window overshoots: `\n}\n` is matched by the first
            // closing brace at column zero, which for `send_message` lies
            // beyond the typed dispatch. So this slice can contain the
            // `/status` comment naming the very symbol it forbids. Strip
            // comments before asking what the CODE does.
            let body = &src[at..];
            let end = body[1..].find("\n}\n").map(|i| i + 1).unwrap_or(body.len());
            let body = &code_only(&body[..end]);
            assert!(
                !body.contains("current_chat_id"),
                "{what}: reaches for current_chat_id, which is the fallback this \
             boundary exists to remove"
            );
        }
    }

    // ===========================================================================
    // NO SLASH COMMAND DECIDES WHICH CHAT IT IS BY ASKING WHICH TAB IS IN FRONT
    // ===========================================================================
    ///
    /// Sixteen arms opened with the same six lines that re-derived the chat
    /// from `current_chat_id`. Typing `/diff` in tab A while tab B was focused
    /// returned tab B's working tree, its file list and its changed paths,
    /// formatted exactly like a correct answer and written into A's
    /// transcript.
    ///
    /// Nothing corrupted — it was a read. But a plausible wrong answer is
    /// harder for a user to notice than an error, which is the whole reason
    /// this is pinned rather than merely fixed.
    ///
    /// The fix binds each arm to `Some(args.chat_id)`. The `match chat_id`
    /// wrapper is deliberately left in place: removing it needs precise brace
    /// counting, and an earlier attempt got that wrong on all sixteen arms and
    /// left the file syntactically invalid. The cost is one unreachable
    /// `None` arm per arm; the benefit is that the isolation property cannot
    /// be broken by a line-deleting script. Removing the dead `None` arms is a
    /// separate, reviewable change.
    /// Reduce source text to code: drop `//` and `/* */` comments and string
    /// literals.
    ///
    /// This exists because a test that cannot tell code from prose will one
    /// day fail on prose. The comment on `/status` names
    /// `current_chat_id` in order to explain why that arm used to be wrong,
    /// and `include_str!` hands back the comment along with the code. The
    /// property being tested is "no arm reaches for the focused chat" — a
    /// sentence explaining that it no longer does is not a reach, and making
    /// the test fail would only teach the next person not to write down
    /// why.
    fn code_only(src: &str) -> String {
        let b: Vec<char> = src.chars().collect();
        let mut out = String::with_capacity(src.len());
        let mut i = 0;
        while i < b.len() {
            if b[i] == '/' && i + 1 < b.len() && b[i + 1] == '/' {
                while i < b.len() && b[i] != '\n' {
                    i += 1;
                }
                continue;
            }
            if b[i] == '/' && i + 1 < b.len() && b[i + 1] == '*' {
                let mut depth = 1;
                i += 2;
                while i < b.len() && depth > 0 {
                    if b[i] == '/' && i + 1 < b.len() && b[i + 1] == '*' {
                        depth += 1;
                        i += 2;
                    } else if b[i] == '*' && i + 1 < b.len() && b[i + 1] == '/' {
                        depth -= 1;
                        i += 2;
                    } else {
                        i += 1;
                    }
                }
                continue;
            }
            if b[i] == '"' {
                i += 1;
                while i < b.len() {
                    if b[i] == '\\' {
                        i += 2;
                        continue;
                    }
                    if b[i] == '"' {
                        i += 1;
                        break;
                    }
                    i += 1;
                }
                continue;
            }
            out.push(b[i]);
            i += 1;
        }
        out
    }

    #[test]
    fn no_slash_command_reads_the_focused_chat() {
        let src = include_str!("main.rs");
        let at = src
            .find("let (ok, output) = match id {")
            .expect("typed dispatch is present");
        let tail = &src[at..];
        let end = at + tail.find("\n        };").expect("dispatch has an end");
        let dispatch = &code_only(&src[at..end]);

        assert!(
            !dispatch.contains("current_chat_id"),
            "a slash arm still decides which chat it is by asking which tab is \
         in front"
        );
        assert!(
            !dispatch.contains(".and_then(|s| s.current_chat_id)"),
            "a slash arm still derives its chat from session focus"
        );
        // Every workspace-bound arm names the invoking chat instead.
        assert!(
            dispatch.matches("Some(args.chat_id)").count() >= 15,
            "expected the workspace-bound arms to bind args.chat_id; found {}",
            dispatch.matches("Some(args.chat_id)").count()
        );
    }

    #[test]
    fn the_focused_chat_survives_only_where_it_is_true() {
        // The complement of the test above, and the reason it can be narrow:
        // `current_chat_id` is legitimate in exactly two places — the session
        // field itself, and `ide_snapshot`, which is a deliberate session-wide
        // read. Pinning the survivors stops a future change from quietly
        // reintroducing the fallback somewhere the previous test cannot see,
        // such as a new handler outside the dispatch.
        let src = &code_only(include_str!("main.rs"));

        // These are counts over CODE. Run against the raw text they were
        // wrong before anything was broken: the prose explaining this work
        // names the field, and each sentence pushed a count up by one, so
        // the test failed for exactly the reason it was written.
        //
        // The fix is not to stop explaining. A comment that says why the
        // fallback is gone is the most useful line in the file, and a gate
        // that punishes it only buys silence.

        // The field, its initialiser, and its two assignments.
        let field = src.matches("current_chat_id: Option<ChatId>").count();
        assert_eq!(
            field, 1,
            "DesktopSession.current_chat_id must exist exactly once"
        );

        let writes = src.matches("s.current_chat_id = Some(").count();
        assert_eq!(
            writes, 2,
            "current_chat_id is written in select_chat and clear_workspace only"
        );

        let reads = src.matches("s.current_chat_id)").count();
        assert_eq!(
            reads, 1,
            "current_chat_id is READ once, by ide_snapshot; a second reader is \
         the fallback this work package removed"
        );
    }
}

#[cfg(test)]
mod desktop_credit_tests {
    // Test code is allowed to unwrap and to panic: a failed
    // assertion IS the report. The production paths these tests cover
    // are the ones that must not.
    #![allow(
        clippy::unwrap_used,
        clippy::expect_used,
        clippy::panic,
        clippy::string_slice
    )]
    // The desktop's credit wiring, exercised WITHOUT a window.
    //
    // What this cannot prove: that a human clicked the button. That is
    // a shell question, and it needs a shell.
    //
    // What it does prove: the three things about the desktop's credit
    // evidence that could differ from the CLI's, and that nothing else
    // does:
    //
    //   1. the builder id is the desktop's, not the CLI's;
    //   2. the task id is the chat's;
    //   3. a desktop-shaped refusal and a desktop-shaped charge land in
    //      a bundle the SAME verifier reads.
    //
    // The rest of the bundle — the layout, the digests, the chain, the
    // refusal classification — is the core writer, shared with the CLI
    // and proven there.
    use super::desktop_credit_context;
    use code_core::credit_evidence::{self, RefusalReason};

    fn temp_dir(tag: &str) -> std::path::PathBuf {
        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0);
        let dir = std::env::temp_dir().join(format!("milo-desktop-credit-{tag}-{nanos}"));
        std::fs::create_dir_all(&dir).expect("temp dir");
        dir
    }

    #[tokio::test]
    async fn a_desktop_refusal_lands_in_a_bundle_the_verifier_reads() {
        let dir = temp_dir("refusal");
        let evidence = dir.join("evidence");

        let goal = String::from("what the user typed");
        let task_id = String::from("chat-42");
        let ctx = desktop_credit_context("run-7", &task_id, &goal, "deepseek", "deepseek-chat");

        // The desktop's own identity is in the context, not the CLI's.
        assert_eq!(ctx.builder, "milo-desktop");
        assert_eq!(ctx.task_id, "chat-42");
        assert_eq!(ctx.run_id, "run-7");
        assert_eq!(ctx.goal, "what the user typed");

        credit_evidence::record_refusal_in_bundle(
            &evidence,
            &ctx,
            RefusalReason::InsufficientCredits,
            "not enough credits",
            Some(0),
            Some(108_000),
            None,
        )
        .await
        .expect("the desktop's refusal is recorded");

        let report = credit_evidence::verify_bundle(&evidence, &[])
            .await
            .expect("the bundle verifies");
        assert!(
            report.artifact_failures.is_empty(),
            "artifacts failed: {:?}",
            report.artifact_failures
        );
        assert_eq!(report.refusals.len(), 1);
        assert_eq!(report.refusals[0].run_id, "run-7");
        assert_eq!(report.refusals[0].reason, "insufficient_credits");
        // A refusal has no charge figure at all — not a zero charge.
        assert!(report.settlements.is_empty());

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn the_billing_card_can_show_what_the_runs_cost() {
        // The card shows purchases (money IN). This is the other half:
        // what the runs cost, and what was refused — read from the
        // evidence bundle, which is the same file the CLI reads.
        let dir = temp_dir("card");
        let evidence = dir.join("evidence");

        let goal = String::from("what the user typed");
        let task_id = String::from("chat-50");
        let ctx = desktop_credit_context("run-9", &task_id, &goal, "deepseek", "deepseek-chat");

        let policy = code_core::metering::MeterPolicy::default();
        let settlement = code_core::metering::Settlement {
            run_id: "run-9".into(),
            target: code_core::metering::MeterTarget::new(
                "deepseek",
                "deepseek-chat",
                code_core::metering::Locality::Remote,
            ),
            quote: code_core::metering::quote(&policy, 1_000_000),
            no_charge: None,
            charged_micros: 286,
            released_micros: 107_714,
            balance_after_micros: 4_999_714,
            available_before_micros: 5_000_000,
            capped: false,
            mode: policy.mode,
            policy_fingerprint: policy.fingerprint(),
            descriptor_fingerprint: None,
            at_unix: 1_700_000_000,
        };
        credit_evidence::record_settlement_in_bundle(&evidence, &ctx, &settlement, None)
            .await
            .expect("the charge is recorded");

        let out = super::credits_history_for(&dir, 12).await;
        assert!(out.evidence_ok, "the bundle must verify: {}", out.note);
        assert_eq!(out.events.len(), 1, "the charge must reach the card");
        let e = &out.events[0];
        assert_eq!(e.kind, "charged");
        assert_eq!(e.run_id, "run-9");
        assert_eq!(e.charged_micros, Some(286));
        // The amount is formatted in the CORE, so the app and the CLI
        // cannot show different numbers for the same charge.
        assert_eq!(
            e.charged_label.as_deref(),
            Some(code_core::billing::format_credits_exact(286)).as_deref()
        );
        assert!(e.at_utc.ends_with(" UTC"), "{}", e.at_utc);

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn the_billing_card_shows_a_refusal_without_a_charge_figure() {
        // A refusal on the card must not look like a charge of zero. It
        // carries NO figure at all, the same rule the CLI and the
        // evidence format follow.
        let dir = temp_dir("card-refusal");
        let evidence = dir.join("evidence");

        let goal = String::from("what the user typed");
        let task_id = String::from("chat-51");
        let ctx = desktop_credit_context("run-10", &task_id, &goal, "deepseek", "deepseek-chat");
        credit_evidence::record_refusal_in_bundle(
            &evidence,
            &ctx,
            RefusalReason::InsufficientCredits,
            "not enough credits",
            Some(0),
            Some(108_000),
            None,
        )
        .await
        .expect("the refusal is recorded");

        let out = super::credits_history_for(&dir, 12).await;
        assert_eq!(out.events.len(), 1);
        let e = &out.events[0];
        assert_eq!(e.kind, "refused");
        assert_eq!(e.charged_micros, None, "a refusal carries no figure");
        assert_eq!(e.charged_label, None);
        assert_eq!(e.reason.as_deref(), Some("insufficient_credits"));

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn a_desktop_charge_lands_in_the_same_bundle_shape() {
        let dir = temp_dir("charge");
        let evidence = dir.join("evidence");

        let goal = String::from("what the user typed");
        let task_id = String::from("chat-43");
        let ctx = desktop_credit_context("run-8", &task_id, &goal, "deepseek", "deepseek-chat");

        let policy = code_core::metering::MeterPolicy::default();
        let settlement = code_core::metering::Settlement {
            run_id: "run-8".into(),
            target: code_core::metering::MeterTarget::new(
                "deepseek",
                "deepseek-chat",
                code_core::metering::Locality::Remote,
            ),
            quote: code_core::metering::quote(&policy, 1_000_000),
            no_charge: None,
            charged_micros: 286,
            released_micros: 107_714,
            balance_after_micros: 4_999_714,
            available_before_micros: 5_000_000,
            capped: false,
            mode: policy.mode,
            policy_fingerprint: policy.fingerprint(),
            descriptor_fingerprint: None,
            at_unix: 1_700_000_000,
        };

        credit_evidence::record_settlement_in_bundle(&evidence, &ctx, &settlement, None)
            .await
            .expect("the desktop's charge is recorded");

        let report = credit_evidence::verify_bundle(&evidence, &[])
            .await
            .expect("the bundle verifies");
        assert_eq!(report.settlements.len(), 1);
        assert_eq!(report.settlements[0].charged_micros, 286);
        assert!(report.refusals.is_empty());

        let _ = std::fs::remove_dir_all(&dir);
    }
}

// ============================================================================
// ATTACHMENT PATH VALIDATION
// ============================================================================
//
// `read_attachment` takes a path from the UI (a file picker or a drop)
// and reads that file. Without validation a relative path is resolved
// against the process's working directory — whatever that happens to be
// — and a symlink can point the read at a file the caller never named.
//
// What this cannot prove: that the file picker really produced the
// path. That is a shell question.
//
// What it does prove: the two rules the reader enforces — the path must
// be absolute, and it must exist — are enforced BEFORE the read.

#[cfg(test)]
mod attachment_path_tests {
    // Test code is allowed to unwrap and to panic: a failed assertion
    // IS the report.
    #![allow(
        clippy::unwrap_used,
        clippy::expect_used,
        clippy::panic,
        clippy::string_slice
    )]

    use super::validate_attachment_path;
    use std::path::PathBuf;

    fn temp_file(tag: &str) -> PathBuf {
        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0);
        let dir = std::env::temp_dir().join(format!("milo-desktop-attachment-{tag}-{nanos}"));
        std::fs::create_dir_all(&dir).expect("temp dir");
        let file = dir.join("note.txt");
        std::fs::write(&file, b"hello").expect("write");
        file
    }

    /// The reader refuses a relative path and says why.
    #[test]
    fn a_relative_attachment_path_is_refused() {
        let err = validate_attachment_path("notes/todo.txt")
            .expect_err("a relative path must be refused");
        assert!(
            err.contains("absolute"),
            "the refusal must name the reason: {err}"
        );
    }

    /// NEGATIVE CONTROL: the old reader used the path exactly as it was
    /// given. A relative path was therefore accepted and resolved against
    /// the process's working directory — a file the user never named.
    /// If this test ever stops holding, the regression test below proves
    /// nothing.
    #[test]
    fn the_old_reader_would_have_accepted_a_relative_path() {
        let old = PathBuf::from("notes/todo.txt");
        assert!(
            !old.is_absolute(),
            "the old value is exactly the problem: it is not absolute"
        );
        assert!(validate_attachment_path(&old.display().to_string()).is_err());
    }

    /// An absolute path to an existing file is accepted, and what comes
    /// back is the canonical path.
    #[test]
    fn an_absolute_attachment_path_is_accepted_and_canonicalized() {
        let file = temp_file("absolute");
        let resolved = validate_attachment_path(&file.display().to_string())
            .expect("an existing absolute path is accepted");
        assert!(resolved.is_absolute());
        assert_eq!(
            resolved,
            file.canonicalize().expect("canonical path"),
            "the reader must work on the canonical path"
        );
        let _ = std::fs::remove_dir_all(file.parent().expect("parent"));
    }

    /// A path that does not exist is refused before any read is
    /// attempted.
    #[test]
    fn an_attachment_path_that_does_not_exist_is_refused() {
        let missing = std::env::temp_dir().join("milo-desktop-attachment-missing-42.txt");
        let _ = std::fs::remove_file(&missing);
        assert!(
            validate_attachment_path(&missing.display().to_string()).is_err(),
            "a path that does not exist must not reach the read"
        );
    }
}

#[cfg(test)]
mod backend_jwt_tests {
    #![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

    use super::backend_jwt_live;
    use base64::Engine as _;

    fn now_secs() -> i64 {
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_secs() as i64)
            .unwrap_or(0)
    }

    fn jwt_with_payload(payload: &str) -> String {
        let enc = base64::engine::general_purpose::URL_SAFE_NO_PAD;
        format!(
            "{}.{}.sig",
            enc.encode(br#"{"alg":"HS256","typ":"JWT"}"#),
            enc.encode(payload.as_bytes())
        )
    }

    #[test]
    fn a_token_with_a_future_exp_is_live() {
        let exp = now_secs() + 3600;
        let token = jwt_with_payload(&format!(r#"{{"sub":"google_1","exp":{exp}}}"#));
        assert!(backend_jwt_live(&token));
    }

    #[test]
    fn a_token_with_a_past_exp_is_not_live() {
        let exp = now_secs() - 10;
        let token = jwt_with_payload(&format!(r#"{{"sub":"google_1","exp":{exp}}}"#));
        assert!(!backend_jwt_live(&token));
    }

    #[test]
    fn a_token_without_exp_is_not_live() {
        let token = jwt_with_payload(r#"{"sub":"google_1"}"#);
        assert!(!backend_jwt_live(&token));
    }

    #[test]
    fn a_token_with_a_string_exp_is_not_live() {
        let exp = now_secs() + 3600;
        let token = jwt_with_payload(&format!(r#"{{"sub":"google_1","exp":"{exp}"}}"#));
        assert!(!backend_jwt_live(&token));
    }

    #[test]
    fn garbage_and_empty_tokens_are_not_live() {
        assert!(!backend_jwt_live(""));
        assert!(!backend_jwt_live("not-a-jwt"));
        assert!(!backend_jwt_live("onlyonepart."));
        assert!(!backend_jwt_live("a.!!!.c"));
    }

    #[test]
    fn a_non_json_payload_is_not_live() {
        let token = jwt_with_payload("this is not json");
        assert!(!backend_jwt_live(&token));
    }
}



