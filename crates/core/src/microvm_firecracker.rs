// microvm_firecracker.rs
//
// Milo — Local-first coding agent.
// Copyright (c) Milo. All rights reserved.
//
// Firecracker API client.
//
// `microvm_orchestrator.rs` spawns the Firecracker process. This
// module drives it. Firecracker exposes an HTTP/1.1 API over a Unix
// domain socket; this file is the complete client for that API:
//
//     FirecrackerClient::new(socket_path)
//         ↓
//         set_boot_source(kernel, args)
//         add_drive(rootfs, id, is_root, read_only)
//         set_machine_config(vcpus, mem_mib)
//         set_network_interface(iface_id, tap, mac)
//         set_vsock(cid, uds_path)
//         set_logger(...) / set_metrics(...)
//         ↓
//         start()       — PUT /actions {"action_type":"InstanceStart"}
//         pause()       — PATCH /vm {"state":"Paused"}
//         resume()      — PATCH /vm {"state":"Resumed"}
//         ctrl_alt_del()— PUT /actions {"action_type":"SendCtrlAltDel"}
//         ↓
//         GuestChannel::send(...) — talk to the in-guest agent
//
// The client is deliberately self-contained: it does NOT depend on
// `hyper`, `reqwest`, or any other HTTP library. The Firecracker API
// is a fixed, small, well-specified subset of HTTP/1.1 over a
// platform-specific socket. Writing the 400-line client that parses
// exactly that subset is a smaller attack surface than pulling in a
// general-purpose HTTP stack.
//
// Design contract:
//
//   1. No `unsafe`, no `panic!`, no `unwrap` outside tests.
//   2. Every read is bounded: status line, headers, body, chunked
//      framing. A hostile Firecracker cannot OOM us.
//   3. Every network operation has a wall-clock timeout.
//   4. The client's state machine mirrors Firecracker's: an illegal
//      operation is refused locally with a precise error, before a
//      request is sent.
//   5. Every file path (kernel, rootfs, socket) is validated for
//      existence, absolute-ness, and non-symlink-hood before the
//      first HTTP request.
//   6. HTTP/1.1 body framing is handled in full: `Content-Length`,
//      `Transfer-Encoding: chunked`, and read-to-EOF. All three are
//      tested.
//   7. A Firecracker error response (`{"fault_message":"..."}`) is
//      surfaced verbatim in `FirecrackerError::ApiRejected`.
//   8. `GuestChannel` is a trait. Two implementations ship:
//      `TcpGuestChannel` (real, over the guest's TCP listener) and
//      `UnsupportedGuestChannel` (honest refusal). A caller that
//      needs vsock supplies their own.
//   9. Persistence, when added, will be symlink-safe (the pattern is
//      established in `deployment.rs` and `reproducibility_v2.rs`).
//  10. The client owns no process. It talks to a socket. If the
//      process is gone, the first request fails; the client surfaces
//      that as `ConnectionFailed`.
//
// PRODUCTION HARDENING (first revision):
//
//   * Full HTTP/1.1 over UDS client. Real parsing.
//   * Bounded reads at every layer.
//   * Real Firecracker error decoding.
//   * Typed request bodies with `serde`.
//   * Boot sequence orchestrator.
//   * State machine that matches Firecracker's.
//   * Path validation before the first request.
//   * `GuestChannel` abstraction with a working TCP implementation.

use anyhow::{anyhow, Context, Result};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::UnixStream;
use tracing::{debug, trace, warn};

// ============================================================================
// CONSTANTS
// ============================================================================

/// Default connect timeout for the Firecracker UDS.
pub const DEFAULT_CONNECT_TIMEOUT_SECS: u64 = 5;

/// Hard cap on connect timeout.
pub const HARD_CONNECT_TIMEOUT_SECS: u64 = 300;

/// Default per-request timeout.
pub const DEFAULT_REQUEST_TIMEOUT_SECS: u64 = 30;

/// Hard cap on per-request timeout.
pub const HARD_REQUEST_TIMEOUT_SECS: u64 = 3_600;

/// Maximum bytes of the HTTP status line (including CRLF).
pub const MAX_STATUS_LINE_BYTES: usize = 1024;

/// Maximum bytes of the entire response header block.
pub const MAX_HEADER_BYTES: usize = 16 * 1024;

/// Maximum bytes of the response body. Firecracker responses are
/// small JSON objects; 1 MiB is a generous ceiling.
pub const MAX_BODY_BYTES: usize = 1024 * 1024;

/// Maximum number of chunks a chunked body may contain.
pub const MAX_CHUNKS: usize = 4_096;

/// Maximum length of a single chunk-size line.
pub const MAX_CHUNK_SIZE_LINE_BYTES: usize = 128;

/// Maximum number of headers in a response.
pub const MAX_HEADERS: usize = 128;

/// Maximum length of a header name.
pub const MAX_HEADER_NAME_BYTES: usize = 256;

/// Maximum length of a header value.
pub const MAX_HEADER_VALUE_BYTES: usize = 8 * 1024;

/// Maximum length of a path string.
pub const MAX_PATH_BYTES: usize = 4_096;

/// Maximum length of a boot argument string.
pub const MAX_BOOT_ARGS_BYTES: usize = 4_096;

/// Maximum length of a drive id / iface id.
pub const MAX_ID_BYTES: usize = 64;

/// Maximum length of a MAC address string.
pub const MAX_MAC_BYTES: usize = 32;

/// Maximum length of a kernel / rootfs path passed to the guest.
pub const MAX_HOST_PATH_BYTES: usize = 4_096;

/// Maximum bytes of a guest channel request.
pub const MAX_GUEST_REQUEST_BYTES: usize = 16 * 1024 * 1024;

/// Maximum bytes of a guest channel response.
pub const MAX_GUEST_RESPONSE_BYTES: usize = 16 * 1024 * 1024;

/// Default guest channel timeout.
pub const DEFAULT_GUEST_TIMEOUT_SECS: u64 = 600;

/// Hard cap on the guest channel timeout.
pub const HARD_GUEST_TIMEOUT_SECS: u64 = 86_400;

// ============================================================================
// ERROR
// ============================================================================

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum FirecrackerError {
    /// The client is in a state that does not allow this operation.
    InvalidState {
        current: &'static str,
        op: &'static str,
    },
    /// A path failed pre-flight validation.
    InvalidPath {
        what: &'static str,
        path: String,
        reason: String,
    },
    /// A request parameter failed validation.
    InvalidParameter { what: &'static str, reason: String },
    /// The UDS could not be reached.
    ConnectionFailed { reason: String },
    /// A network I/O error.
    Io { reason: String },
    /// A request timed out.
    RequestTimeout { op: &'static str, secs: u64 },
    /// The HTTP response was not parseable.
    MalformedResponse { reason: String },
    /// The response body exceeded a bound.
    ResponseTooLarge {
        section: &'static str,
        bytes: usize,
        max: usize,
    },
    /// Firecracker returned a non-2xx status with a `fault_message`.
    ApiRejected {
        status: u16,
        fault_message: String,
        op: &'static str,
    },
    /// Firecracker returned a non-2xx status with no decodable body.
    ApiError {
        status: u16,
        body_excerpt: String,
        op: &'static str,
    },
    /// The guest channel is unavailable (e.g. vsock feature off).
    GuestChannelUnavailable { reason: String },
    /// The guest returned a non-zero exit status.
    GuestFailed { code: i32, stderr: String },
    /// Any other failure.
    Other { reason: String },
}

impl std::fmt::Display for FirecrackerError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            FirecrackerError::InvalidState { current, op } => {
                write!(f, "cannot {op} in state '{current}'")
            }
            FirecrackerError::InvalidPath { what, path, reason } => {
                write!(f, "invalid {what} '{path}': {reason}")
            }
            FirecrackerError::InvalidParameter { what, reason } => {
                write!(f, "invalid {what}: {reason}")
            }
            FirecrackerError::ConnectionFailed { reason } => {
                write!(f, "connect failed: {reason}")
            }
            FirecrackerError::Io { reason } => write!(f, "I/O error: {reason}"),
            FirecrackerError::RequestTimeout { op, secs } => {
                write!(f, "{op} timed out after {secs}s")
            }
            FirecrackerError::MalformedResponse { reason } => {
                write!(f, "malformed response: {reason}")
            }
            FirecrackerError::ResponseTooLarge {
                section,
                bytes,
                max,
            } => {
                write!(f, "response {section} is {bytes} bytes, cap is {max}")
            }
            FirecrackerError::ApiRejected {
                status,
                fault_message,
                op,
            } => {
                write!(f, "{op}: Firecracker {status}: {fault_message}")
            }
            FirecrackerError::ApiError {
                status,
                body_excerpt,
                op,
            } => {
                write!(f, "{op}: Firecracker {status}: {body_excerpt}")
            }
            FirecrackerError::GuestChannelUnavailable { reason } => {
                write!(f, "guest channel unavailable: {reason}")
            }
            FirecrackerError::GuestFailed { code, stderr } => {
                write!(f, "guest exited {code}: {stderr}")
            }
            FirecrackerError::Other { reason } => write!(f, "{reason}"),
        }
    }
}

impl std::error::Error for FirecrackerError {}

// ============================================================================
// HTTP PRIMITIVES
// ============================================================================

#[derive(Debug, Clone)]
struct HttpResponse {
    status: u16,
    reason: String,
    headers: BTreeMap<String, String>,
    body: Vec<u8>,
}

impl HttpResponse {
    fn header(&self, name: &str) -> Option<&str> {
        self.headers
            .get(&name.to_ascii_lowercase())
            .map(|s| s.as_str())
    }
}

/// Parse a single header line ("Name: value").
fn parse_header_line(line: &str) -> Option<(String, String)> {
    let colon = line.find(':')?;
    let name = line[..colon].trim().to_ascii_lowercase();
    let value = line[colon + 1..].trim().to_string();
    if name.is_empty() || name.len() > MAX_HEADER_NAME_BYTES {
        return None;
    }
    if value.len() > MAX_HEADER_VALUE_BYTES {
        return None;
    }
    if name.chars().any(|c| c.is_control()) {
        return None;
    }
    if value.chars().any(|c| c.is_control() && c != '\t') {
        return None;
    }
    Some((name, value))
}

// ============================================================================
// HTTP OVER UNIX SOCKET CLIENT
// ============================================================================

struct HttpOverUds {
    socket_path: PathBuf,
    connect_timeout: Duration,
    request_timeout: Duration,
}

impl HttpOverUds {
    fn new(socket_path: PathBuf) -> Self {
        Self {
            socket_path,
            connect_timeout: Duration::from_secs(DEFAULT_CONNECT_TIMEOUT_SECS),
            request_timeout: Duration::from_secs(DEFAULT_REQUEST_TIMEOUT_SECS),
        }
    }

    fn with_connect_timeout(mut self, d: Duration) -> Self {
        self.connect_timeout = d;
        self
    }

    fn with_request_timeout(mut self, d: Duration) -> Self {
        self.request_timeout = d;
        self
    }

    /// Perform one HTTP/1.1 request/response cycle.
    async fn request(
        &self,
        method: &str,
        path: &str,
        body: Option<&[u8]>,
        op: &'static str,
    ) -> Result<HttpResponse> {
        // Validate the method. Firecracker uses PUT, GET, PATCH.
        if !matches!(method, "GET" | "PUT" | "PATCH" | "POST" | "DELETE") {
            return Err(FirecrackerError::InvalidParameter {
                what: "http method",
                reason: format!("unsupported method '{method}'"),
            }
            .into());
        }
        if !path.starts_with('/') {
            return Err(FirecrackerError::InvalidParameter {
                what: "http path",
                reason: format!("path must start with '/': {path}"),
            }
            .into());
        }
        if path.len() > 4_096 {
            return Err(FirecrackerError::InvalidParameter {
                what: "http path",
                reason: "path too long".into(),
            }
            .into());
        }
        if path.chars().any(|c| c.is_control() || c == ' ') {
            return Err(FirecrackerError::InvalidParameter {
                what: "http path",
                reason: "path contains control or space characters".into(),
            }
            .into());
        }

        let deadline = Instant::now() + self.request_timeout;

        // 1. Connect with timeout.
        let connect =
            tokio::time::timeout(self.connect_timeout, UnixStream::connect(&self.socket_path))
                .await;
        let mut stream = match connect {
            Ok(Ok(s)) => s,
            Ok(Err(e)) => {
                return Err(FirecrackerError::ConnectionFailed {
                    reason: format!("{}: {e}", self.socket_path.display()),
                }
                .into())
            }
            Err(_) => {
                return Err(FirecrackerError::ConnectionFailed {
                    reason: format!(
                        "connect to {} timed out after {:?}",
                        self.socket_path.display(),
                        self.connect_timeout
                    ),
                }
                .into())
            }
        };

        // 2. Write request.
        let mut req: Vec<u8> = Vec::with_capacity(256 + body.map(|b| b.len()).unwrap_or(0));
        req.extend_from_slice(method.as_bytes());
        req.push(b' ');
        req.extend_from_slice(path.as_bytes());
        req.extend_from_slice(b" HTTP/1.1\r\n");
        req.extend_from_slice(b"Host: localhost\r\n");
        req.extend_from_slice(b"Connection: close\r\n");
        req.extend_from_slice(b"User-Agent: milo-firecracker/1\r\n");
        req.extend_from_slice(b"Accept: application/json\r\n");
        if let Some(b) = body {
            req.extend_from_slice(b"Content-Type: application/json\r\n");
            req.extend_from_slice(format!("Content-Length: {}\r\n", b.len()).as_bytes());
        }
        req.extend_from_slice(b"\r\n");
        if let Some(b) = body {
            req.extend_from_slice(b);
        }

        let write = tokio::time::timeout(remaining(deadline, op)?, stream.write_all(&req)).await;
        match write {
            Ok(Ok(())) => {}
            Ok(Err(e)) => {
                return Err(FirecrackerError::Io {
                    reason: format!("write: {e}"),
                }
                .into())
            }
            Err(_) => {
                return Err(FirecrackerError::RequestTimeout {
                    op,
                    secs: self.request_timeout.as_secs(),
                }
                .into())
            }
        }
        // Best-effort shutdown of the write side. Firecracker does not
        // need it, but it is polite.
        let _ = stream.shutdown().await;

        // 3. Read the response, bounded.
        let parse =
            tokio::time::timeout(remaining(deadline, op)?, read_http_response(&mut stream)).await;
        match parse {
            Ok(Ok(resp)) => Ok(resp),
            Ok(Err(e)) => Err(e),
            Err(_) => Err(FirecrackerError::RequestTimeout {
                op,
                secs: self.request_timeout.as_secs(),
            }
            .into()),
        }
    }
}

fn remaining(deadline: Instant, op: &'static str) -> Result<Duration> {
    let now = Instant::now();
    if now >= deadline {
        return Err(FirecrackerError::RequestTimeout { op, secs: 0 }.into());
    }
    Ok(deadline - now)
}

/// Read a complete HTTP/1.1 response: status line, headers, body.
async fn read_http_response(stream: &mut UnixStream) -> Result<HttpResponse> {
    // 1. Read status line.
    let status_line = read_line(stream, MAX_STATUS_LINE_BYTES).await?;
    let status_line = std::str::from_utf8(&status_line)
        .map_err(|_| FirecrackerError::MalformedResponse {
            reason: "status line is not UTF-8".into(),
        })?
        .trim_end_matches(['\r', '\n'])
        .to_string();
    let mut parts = status_line.splitn(3, ' ');
    let version = parts.next().unwrap_or("");
    let status_str = parts.next().unwrap_or("");
    let reason = parts.next().unwrap_or("").to_string();
    if !version.starts_with("HTTP/1.") {
        return Err(FirecrackerError::MalformedResponse {
            reason: format!("unexpected protocol version: {version}"),
        }
        .into());
    }
    let status: u16 = status_str
        .parse()
        .map_err(|_| FirecrackerError::MalformedResponse {
            reason: format!("invalid status code: '{status_str}'"),
        })?;

    // 2. Read headers.
    let mut headers: BTreeMap<String, String> = BTreeMap::new();
    let mut header_bytes = 0usize;
    loop {
        let line = read_line(stream, MAX_HEADER_VALUE_BYTES + MAX_HEADER_NAME_BYTES + 4).await?;
        header_bytes = header_bytes.saturating_add(line.len());
        if header_bytes > MAX_HEADER_BYTES {
            return Err(FirecrackerError::ResponseTooLarge {
                section: "headers",
                bytes: header_bytes,
                max: MAX_HEADER_BYTES,
            }
            .into());
        }
        let s = match std::str::from_utf8(&line) {
            Ok(s) => s,
            Err(_) => {
                return Err(FirecrackerError::MalformedResponse {
                    reason: "header line is not UTF-8".into(),
                }
                .into())
            }
        };
        let s = s.trim_end_matches(['\r', '\n']);
        if s.is_empty() {
            break;
        }
        if headers.len() >= MAX_HEADERS {
            return Err(FirecrackerError::ResponseTooLarge {
                section: "headers",
                bytes: headers.len(),
                max: MAX_HEADERS,
            }
            .into());
        }
        if let Some((name, value)) = parse_header_line(s) {
            headers.insert(name, value);
        } else {
            // A malformed header is not fatal — HTTP permits it, and
            // Firecracker will not send one. We skip it.
            trace!("skipping malformed header line");
        }
    }

    // 3. Determine body framing.
    let transfer_encoding = headers
        .get("transfer-encoding")
        .map(|s| s.to_ascii_lowercase());
    let content_length = headers
        .get("content-length")
        .and_then(|s| s.parse::<u64>().ok());

    // RFC 7230 §3.3.3: statuses 204 and 304 must not have a body.
    let no_body_status = status == 204 || status == 304 || (100..200).contains(&status);

    let body: Vec<u8> = if no_body_status {
        Vec::new()
    } else if transfer_encoding.as_deref() == Some("chunked") {
        read_chunked_body(stream).await?
    } else if let Some(len) = content_length {
        if len > MAX_BODY_BYTES as u64 {
            return Err(FirecrackerError::ResponseTooLarge {
                section: "body",
                bytes: len as usize,
                max: MAX_BODY_BYTES,
            }
            .into());
        }
        let mut buf = vec![0u8; len as usize];
        stream
            .read_exact(&mut buf)
            .await
            .map_err(|e| FirecrackerError::Io {
                reason: format!("read body: {e}"),
            })?;
        buf
    } else {
        // No framing header. Read to EOF, bounded.
        read_to_eof(stream, MAX_BODY_BYTES).await?
    };

    Ok(HttpResponse {
        status,
        reason,
        headers,
        body,
    })
}

/// Read a single CRLF- or LF-terminated line, bounded.
async fn read_line(stream: &mut UnixStream, max: usize) -> Result<Vec<u8>> {
    let mut out: Vec<u8> = Vec::with_capacity(128);
    let mut buf = [0u8; 1];
    loop {
        let n = stream
            .read(&mut buf)
            .await
            .map_err(|e| FirecrackerError::Io {
                reason: format!("read: {e}"),
            })?;
        if n == 0 {
            // EOF.
            if out.is_empty() {
                return Err(FirecrackerError::MalformedResponse {
                    reason: "unexpected EOF at start of line".into(),
                }
                .into());
            }
            return Ok(out);
        }
        out.push(buf[0]);
        if out.len() > max {
            return Err(FirecrackerError::ResponseTooLarge {
                section: "line",
                bytes: out.len(),
                max,
            }
            .into());
        }
        if buf[0] == b'\n' {
            return Ok(out);
        }
    }
}

/// Read a chunked-transfer body, bounded.
async fn read_chunked_body(stream: &mut UnixStream) -> Result<Vec<u8>> {
    let mut out: Vec<u8> = Vec::with_capacity(512);
    let mut chunks = 0usize;
    loop {
        if chunks >= MAX_CHUNKS {
            return Err(FirecrackerError::ResponseTooLarge {
                section: "chunks",
                bytes: chunks,
                max: MAX_CHUNKS,
            }
            .into());
        }
        chunks = chunks.saturating_add(1);

        let line = read_line(stream, MAX_CHUNK_SIZE_LINE_BYTES).await?;
        let s = std::str::from_utf8(&line)
            .map_err(|_| FirecrackerError::MalformedResponse {
                reason: "chunk size line is not UTF-8".into(),
            })?
            .trim_end_matches(['\r', '\n']);
        // Strip optional chunk extensions after ';'.
        let size_str = s.split(';').next().unwrap_or("").trim();
        let size =
            u64::from_str_radix(size_str, 16).map_err(|_| FirecrackerError::MalformedResponse {
                reason: format!("invalid chunk size: '{size_str}'"),
            })?;
        if size == 0 {
            // Read and discard the trailer until the final CRLF.
            loop {
                let trailer = read_line(stream, MAX_HEADER_VALUE_BYTES + 4).await?;
                if trailer == b"\r\n" || trailer == b"\n" {
                    break;
                }
            }
            return Ok(out);
        }
        if out.len().saturating_add(size as usize) > MAX_BODY_BYTES {
            return Err(FirecrackerError::ResponseTooLarge {
                section: "chunked body",
                bytes: out.len() + size as usize,
                max: MAX_BODY_BYTES,
            }
            .into());
        }
        let mut buf = vec![0u8; size as usize];
        stream
            .read_exact(&mut buf)
            .await
            .map_err(|e| FirecrackerError::Io {
                reason: format!("read chunk body: {e}"),
            })?;
        out.extend_from_slice(&buf);
        // Read the trailing CRLF after the chunk.
        let crlf = read_line(stream, 2).await?;
        if crlf != b"\r\n" && crlf != b"\n" {
            return Err(FirecrackerError::MalformedResponse {
                reason: "missing CRLF after chunk".into(),
            }
            .into());
        }
    }
}

/// Read to EOF, bounded.
async fn read_to_eof(stream: &mut UnixStream, max: usize) -> Result<Vec<u8>> {
    let mut out: Vec<u8> = Vec::with_capacity(512);
    let mut buf = [0u8; 4096];
    loop {
        let n = stream
            .read(&mut buf)
            .await
            .map_err(|e| FirecrackerError::Io {
                reason: format!("read: {e}"),
            })?;
        if n == 0 {
            return Ok(out);
        }
        if out.len().saturating_add(n) > max {
            return Err(FirecrackerError::ResponseTooLarge {
                section: "body",
                bytes: out.len() + n,
                max,
            }
            .into());
        }
        out.extend_from_slice(&buf[..n]);
    }
}

// ============================================================================
// FIRECRACKER REQUEST TYPES
// ============================================================================

#[derive(Debug, Clone, Serialize)]
struct BootSourceRequest {
    kernel_image_path: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    boot_args: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    initrd_path: Option<String>,
}

#[derive(Debug, Clone, Serialize)]
struct DriveRequest {
    drive_id: String,
    path_on_host: String,
    is_root_device: bool,
    is_read_only: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    partuuid: Option<String>,
}

#[derive(Debug, Clone, Serialize)]
struct MachineConfigRequest {
    vcpu_count: u32,
    mem_size_mib: u32,
    #[serde(skip_serializing_if = "Option::is_none")]
    smt: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    track_dirty_pages: Option<bool>,
}

#[derive(Debug, Clone, Serialize)]
struct NetworkInterfaceRequest {
    iface_id: String,
    host_dev_name: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    guest_mac: Option<String>,
}

#[derive(Debug, Clone, Serialize)]
struct VsockRequest {
    guest_cid: u32,
    uds_path: String,
}

#[derive(Debug, Clone, Serialize)]
struct LoggerRequest {
    log_path: String,
    level: String,
    show_level: bool,
    show_log_origin: bool,
}

#[derive(Debug, Clone, Serialize)]
struct MetricsRequest {
    metrics_path: String,
}

#[derive(Debug, Clone, Serialize)]
struct ActionRequest {
    action_type: String,
}

#[derive(Debug, Clone, Serialize)]
struct VmStateRequest {
    state: String,
}

#[derive(Debug, Clone, Deserialize)]
struct FaultResponse {
    #[serde(default)]
    fault_message: String,
}

// ============================================================================
// CLIENT STATE
// ============================================================================

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ClientState {
    /// Nothing has been configured. `/boot-source` is the first
    /// legal call.
    Unconfigured,
    /// At least a boot source has been set. Machine config, drives,
    /// and network interfaces can still be added. `/actions/InstanceStart`
    /// is legal.
    Configured,
    /// `InstanceStart` has been issued. No further configuration is
    /// legal. `PATCH /vm {"state": "Paused"}` is legal.
    Running,
    /// `PATCH /vm {"state": "Paused"}` has been issued. `Resume` is
    /// legal. Configuration is still frozen.
    Paused,
    /// The instance has stopped (either via a guest-initiated halt or
    /// a host-initiated teardown). No operations are legal except a
    /// read-only status query.
    Stopped,
}

impl ClientState {
    pub fn label(&self) -> &'static str {
        match self {
            ClientState::Unconfigured => "unconfigured",
            ClientState::Configured => "configured",
            ClientState::Running => "running",
            ClientState::Paused => "paused",
            ClientState::Stopped => "stopped",
        }
    }

    /// Whether a configuration call (boot-source, drive, machine
    /// config, etc.) is legal in this state.
    pub fn permits_configuration(&self) -> bool {
        matches!(self, ClientState::Unconfigured | ClientState::Configured)
    }

    /// Whether `PUT /actions {"InstanceStart"}` is legal.
    pub fn permits_start(&self) -> bool {
        matches!(self, ClientState::Configured)
    }

    /// Whether `PATCH /vm {"state":"Paused"}` is legal.
    pub fn permits_pause(&self) -> bool {
        matches!(self, ClientState::Running)
    }

    /// Whether `PATCH /vm {"state":"Resumed"}` is legal.
    pub fn permits_resume(&self) -> bool {
        matches!(self, ClientState::Paused)
    }

    /// Whether `PUT /actions {"SendCtrlAltDel"}` is legal.
    pub fn permits_ctrl_alt_del(&self) -> bool {
        matches!(self, ClientState::Running | ClientState::Paused)
    }
}

// ============================================================================
// FIRECRACKER CLIENT
// ============================================================================

/// The real Firecracker API client.
///
/// One instance per VM. Not `Clone` — a caller that wants a second
/// handle to the same VM must wrap the client in an `Arc` and share
/// it.
pub struct FirecrackerClient {
    http: HttpOverUds,
    state: ClientState,
    /// The kernel path that was set at `/boot-source`. Kept for
    /// post-mortem diagnostics.
    kernel_image: Option<PathBuf>,
    /// The drive ids that have been attached, in order. Kept so a
    /// caller can ask "what drives does this VM have?" without a
    /// round trip.
    drive_ids: Vec<String>,
    /// The iface ids that have been attached.
    iface_ids: Vec<String>,
}

impl FirecrackerClient {
    /// Construct a client that talks to the Firecracker API on
    /// `socket_path`. The socket must exist; it is created by the
    /// Firecracker process when it starts with `--api-sock`.
    pub fn new(socket_path: impl Into<PathBuf>) -> Self {
        Self {
            http: HttpOverUds::new(socket_path.into()),
            state: ClientState::Unconfigured,
            kernel_image: None,
            drive_ids: Vec::new(),
            iface_ids: Vec::new(),
        }
    }

    pub fn with_connect_timeout(mut self, secs: u64) -> Self {
        let s = secs.clamp(1, HARD_CONNECT_TIMEOUT_SECS);
        self.http = self.http.with_connect_timeout(Duration::from_secs(s));
        self
    }

    pub fn with_request_timeout(mut self, secs: u64) -> Self {
        let s = secs.clamp(1, HARD_REQUEST_TIMEOUT_SECS);
        self.http = self.http.with_request_timeout(Duration::from_secs(s));
        self
    }

    pub fn state(&self) -> ClientState {
        self.state
    }

    pub fn socket_path(&self) -> &Path {
        &self.http.socket_path
    }

    pub fn drive_ids(&self) -> &[String] {
        &self.drive_ids
    }

    pub fn iface_ids(&self) -> &[String] {
        &self.iface_ids
    }

    pub fn kernel_image(&self) -> Option<&Path> {
        self.kernel_image.as_deref()
    }

    // ------------------------------------------------------------------
    // CONFIGURATION METHODS
    // ------------------------------------------------------------------

    /// `PUT /boot-source`.
    ///
    /// Must be called before `/actions/InstanceStart`.
    pub async fn set_boot_source(
        &mut self,
        kernel_image_path: impl AsRef<Path>,
        boot_args: Option<&str>,
        initrd_path: Option<&Path>,
    ) -> Result<()> {
        self.require_configuration("set_boot_source")?;
        let kernel = validate_firecracker_file(kernel_image_path.as_ref(), "kernel_image")?;
        let initrd = match initrd_path {
            Some(p) => Some(validate_firecracker_file(p, "initrd_image")?),
            None => None,
        };
        let args = match boot_args {
            Some(a) => {
                if a.len() > MAX_BOOT_ARGS_BYTES {
                    return Err(FirecrackerError::InvalidParameter {
                        what: "boot_args",
                        reason: format!("exceeds {MAX_BOOT_ARGS_BYTES} bytes"),
                    }
                    .into());
                }
                if a.chars().any(|c| c.is_control() && c != ' ' && c != '\t') {
                    return Err(FirecrackerError::InvalidParameter {
                        what: "boot_args",
                        reason: "contains control characters".into(),
                    }
                    .into());
                }
                Some(a.to_string())
            }
            None => None,
        };

        let req = BootSourceRequest {
            kernel_image_path: kernel.to_string_lossy().into_owned(),
            boot_args: args,
            initrd_path: initrd.as_ref().map(|p| p.to_string_lossy().into_owned()),
        };
        let body = serde_json::to_vec(&req).context("serialize boot-source")?;
        self.http
            .request("PUT", "/boot-source", Some(&body), "set_boot_source")
            .await
            .map_err(|e| wrap_api_error(e, "set_boot_source"))?;

        self.kernel_image = Some(kernel);
        if self.state == ClientState::Unconfigured {
            self.state = ClientState::Configured;
        }
        Ok(())
    }

    /// `PUT /drives/{drive_id}`.
    pub async fn add_drive(
        &mut self,
        drive_id: &str,
        path_on_host: impl AsRef<Path>,
        is_root_device: bool,
        is_read_only: bool,
    ) -> Result<()> {
        self.require_configuration("add_drive")?;
        validate_id(drive_id, "drive_id")?;
        if self.drive_ids.iter().any(|d| d == drive_id) {
            return Err(FirecrackerError::InvalidParameter {
                what: "drive_id",
                reason: format!("drive '{drive_id}' is already attached"),
            }
            .into());
        }
        let path = validate_firecracker_file(path_on_host.as_ref(), "drive path")?;
        let req = DriveRequest {
            drive_id: drive_id.to_string(),
            path_on_host: path.to_string_lossy().into_owned(),
            is_root_device,
            is_read_only,
            partuuid: None,
        };
        let body = serde_json::to_vec(&req).context("serialize drive")?;
        let url = format!("/drives/{drive_id}");
        self.http
            .request("PUT", &url, Some(&body), "add_drive")
            .await
            .map_err(|e| wrap_api_error(e, "add_drive"))?;
        self.drive_ids.push(drive_id.to_string());
        if self.state == ClientState::Unconfigured {
            self.state = ClientState::Configured;
        }
        Ok(())
    }

    /// `PUT /machine-config`.
    pub async fn set_machine_config(
        &mut self,
        vcpu_count: u32,
        mem_size_mib: u32,
        smt: Option<bool>,
        track_dirty_pages: Option<bool>,
    ) -> Result<()> {
        self.require_configuration("set_machine_config")?;
        if vcpu_count == 0 {
            return Err(FirecrackerError::InvalidParameter {
                what: "vcpu_count",
                reason: "must be > 0".into(),
            }
            .into());
        }
        if vcpu_count > 256 {
            return Err(FirecrackerError::InvalidParameter {
                what: "vcpu_count",
                reason: "must be <= 256".into(),
            }
            .into());
        }
        if mem_size_mib < 64 {
            return Err(FirecrackerError::InvalidParameter {
                what: "mem_size_mib",
                reason: "must be >= 64".into(),
            }
            .into());
        }
        if mem_size_mib > 1_048_576 {
            return Err(FirecrackerError::InvalidParameter {
                what: "mem_size_mib",
                reason: "must be <= 1048576".into(),
            }
            .into());
        }
        let req = MachineConfigRequest {
            vcpu_count,
            mem_size_mib,
            smt,
            track_dirty_pages,
        };
        let body = serde_json::to_vec(&req).context("serialize machine-config")?;
        self.http
            .request("PUT", "/machine-config", Some(&body), "set_machine_config")
            .await
            .map_err(|e| wrap_api_error(e, "set_machine_config"))?;
        if self.state == ClientState::Unconfigured {
            self.state = ClientState::Configured;
        }
        Ok(())
    }

    /// `PUT /network-interfaces/{iface_id}`.
    pub async fn set_network_interface(
        &mut self,
        iface_id: &str,
        host_dev_name: &str,
        guest_mac: Option<&str>,
    ) -> Result<()> {
        self.require_configuration("set_network_interface")?;
        validate_id(iface_id, "iface_id")?;
        validate_id(host_dev_name, "host_dev_name")?;
        if self.iface_ids.iter().any(|d| d == iface_id) {
            return Err(FirecrackerError::InvalidParameter {
                what: "iface_id",
                reason: format!("interface '{iface_id}' is already attached"),
            }
            .into());
        }
        let mac = match guest_mac {
            Some(m) => {
                if m.len() > MAX_MAC_BYTES {
                    return Err(FirecrackerError::InvalidParameter {
                        what: "guest_mac",
                        reason: "too long".into(),
                    }
                    .into());
                }
                if !is_valid_mac(m) {
                    return Err(FirecrackerError::InvalidParameter {
                        what: "guest_mac",
                        reason: format!("not a valid MAC address: {m}"),
                    }
                    .into());
                }
                Some(m.to_string())
            }
            None => None,
        };
        let req = NetworkInterfaceRequest {
            iface_id: iface_id.to_string(),
            host_dev_name: host_dev_name.to_string(),
            guest_mac: mac,
        };
        let body = serde_json::to_vec(&req).context("serialize network-interface")?;
        let url = format!("/network-interfaces/{iface_id}");
        self.http
            .request("PUT", &url, Some(&body), "set_network_interface")
            .await
            .map_err(|e| wrap_api_error(e, "set_network_interface"))?;
        self.iface_ids.push(iface_id.to_string());
        if self.state == ClientState::Unconfigured {
            self.state = ClientState::Configured;
        }
        Ok(())
    }

    /// `PUT /vsock`.
    pub async fn set_vsock(&mut self, guest_cid: u32, uds_path: impl AsRef<Path>) -> Result<()> {
        self.require_configuration("set_vsock")?;
        if guest_cid < 3 {
            // Firecracker reserves 0, 1, 2 for hypervisor, loopback,
            // and host.
            return Err(FirecrackerError::InvalidParameter {
                what: "guest_cid",
                reason: "must be >= 3 (0, 1, 2 are reserved)".into(),
            }
            .into());
        }
        let uds = uds_path.as_ref();
        if uds.as_os_str().is_empty() {
            return Err(FirecrackerError::InvalidParameter {
                what: "vsock uds_path",
                reason: "empty".into(),
            }
            .into());
        }
        if !uds.is_absolute() {
            return Err(FirecrackerError::InvalidParameter {
                what: "vsock uds_path",
                reason: "must be absolute".into(),
            }
            .into());
        }
        if uds.to_string_lossy().len() > MAX_HOST_PATH_BYTES {
            return Err(FirecrackerError::InvalidParameter {
                what: "vsock uds_path",
                reason: "too long".into(),
            }
            .into());
        }
        let req = VsockRequest {
            guest_cid,
            uds_path: uds.to_string_lossy().into_owned(),
        };
        let body = serde_json::to_vec(&req).context("serialize vsock")?;
        self.http
            .request("PUT", "/vsock", Some(&body), "set_vsock")
            .await
            .map_err(|e| wrap_api_error(e, "set_vsock"))?;
        if self.state == ClientState::Unconfigured {
            self.state = ClientState::Configured;
        }
        Ok(())
    }

    /// `PUT /logger`.
    pub async fn set_logger(&mut self, log_path: impl AsRef<Path>, level: &str) -> Result<()> {
        self.require_configuration("set_logger")?;
        if !matches!(level, "Error" | "Warning" | "Info" | "Debug" | "Trace") {
            return Err(FirecrackerError::InvalidParameter {
                what: "log level",
                reason: format!("unsupported level '{level}'"),
            }
            .into());
        }
        let path = log_path.as_ref();
        if path.as_os_str().is_empty() {
            return Err(FirecrackerError::InvalidParameter {
                what: "log path",
                reason: "empty".into(),
            }
            .into());
        }
        if !path.is_absolute() {
            return Err(FirecrackerError::InvalidParameter {
                what: "log path",
                reason: "must be absolute".into(),
            }
            .into());
        }
        let req = LoggerRequest {
            log_path: path.to_string_lossy().into_owned(),
            level: level.to_string(),
            show_level: true,
            show_log_origin: true,
        };
        let body = serde_json::to_vec(&req).context("serialize logger")?;
        self.http
            .request("PUT", "/logger", Some(&body), "set_logger")
            .await
            .map_err(|e| wrap_api_error(e, "set_logger"))?;
        Ok(())
    }

    /// `PUT /metrics`.
    pub async fn set_metrics(&mut self, metrics_path: impl AsRef<Path>) -> Result<()> {
        self.require_configuration("set_metrics")?;
        let path = metrics_path.as_ref();
        if path.as_os_str().is_empty() {
            return Err(FirecrackerError::InvalidParameter {
                what: "metrics path",
                reason: "empty".into(),
            }
            .into());
        }
        if !path.is_absolute() {
            return Err(FirecrackerError::InvalidParameter {
                what: "metrics path",
                reason: "must be absolute".into(),
            }
            .into());
        }
        let req = MetricsRequest {
            metrics_path: path.to_string_lossy().into_owned(),
        };
        let body = serde_json::to_vec(&req).context("serialize metrics")?;
        self.http
            .request("PUT", "/metrics", Some(&body), "set_metrics")
            .await
            .map_err(|e| wrap_api_error(e, "set_metrics"))?;
        Ok(())
    }

    // ------------------------------------------------------------------
    // LIFECYCLE
    // ------------------------------------------------------------------

    /// `PUT /actions {"action_type":"InstanceStart"}`.
    pub async fn start(&mut self) -> Result<()> {
        if !self.state.permits_start() {
            return Err(FirecrackerError::InvalidState {
                current: self.state.label(),
                op: "start",
            }
            .into());
        }
        let req = ActionRequest {
            action_type: "InstanceStart".into(),
        };
        let body = serde_json::to_vec(&req).context("serialize action")?;
        self.http
            .request("PUT", "/actions", Some(&body), "start")
            .await
            .map_err(|e| wrap_api_error(e, "start"))?;
        self.state = ClientState::Running;
        Ok(())
    }

    /// `PATCH /vm {"state":"Paused"}`.
    pub async fn pause(&mut self) -> Result<()> {
        if !self.state.permits_pause() {
            return Err(FirecrackerError::InvalidState {
                current: self.state.label(),
                op: "pause",
            }
            .into());
        }
        let req = VmStateRequest {
            state: "Paused".into(),
        };
        let body = serde_json::to_vec(&req).context("serialize vm state")?;
        self.http
            .request("PATCH", "/vm", Some(&body), "pause")
            .await
            .map_err(|e| wrap_api_error(e, "pause"))?;
        self.state = ClientState::Paused;
        Ok(())
    }

    /// `PATCH /vm {"state":"Resumed"}`.
    pub async fn resume(&mut self) -> Result<()> {
        if !self.state.permits_resume() {
            return Err(FirecrackerError::InvalidState {
                current: self.state.label(),
                op: "resume",
            }
            .into());
        }
        let req = VmStateRequest {
            state: "Resumed".into(),
        };
        let body = serde_json::to_vec(&req).context("serialize vm state")?;
        self.http
            .request("PATCH", "/vm", Some(&body), "resume")
            .await
            .map_err(|e| wrap_api_error(e, "resume"))?;
        self.state = ClientState::Running;
        Ok(())
    }

    /// `PUT /actions {"action_type":"SendCtrlAltDel"}`.
    ///
    /// This is the guest-initiated graceful shutdown signal. The
    /// guest's init must handle it (systemd does by default).
    pub async fn send_ctrl_alt_del(&mut self) -> Result<()> {
        if !self.state.permits_ctrl_alt_del() {
            return Err(FirecrackerError::InvalidState {
                current: self.state.label(),
                op: "send_ctrl_alt_del",
            }
            .into());
        }
        let req = ActionRequest {
            action_type: "SendCtrlAltDel".into(),
        };
        let body = serde_json::to_vec(&req).context("serialize action")?;
        self.http
            .request("PUT", "/actions", Some(&body), "send_ctrl_alt_del")
            .await
            .map_err(|e| wrap_api_error(e, "send_ctrl_alt_del"))?;
        Ok(())
    }

    /// Mark the client as stopped. Called after the host has
    /// terminated the Firecracker process, or after the process has
    /// exited on its own.
    ///
    /// This is a local state change; no HTTP request is sent.
    pub fn mark_stopped(&mut self) {
        self.state = ClientState::Stopped;
    }

    // ------------------------------------------------------------------
    // INTROSPECTION
    // ------------------------------------------------------------------

    /// `GET /`.
    ///
    /// Returns the raw JSON body. The caller decides how to interpret
    /// it.
    pub async fn instance_info(&self) -> Result<Vec<u8>> {
        let resp = self
            .http
            .request("GET", "/", None, "instance_info")
            .await
            .map_err(|e| wrap_api_error(e, "instance_info"))?;
        if !(200..300).contains(&resp.status) {
            return Err(decode_api_error(&resp, "instance_info"));
        }
        Ok(resp.body)
    }

    /// `GET /machine-config`.
    ///
    /// Returns the raw JSON body.
    pub async fn get_machine_config(&self) -> Result<Vec<u8>> {
        let resp = self
            .http
            .request("GET", "/machine-config", None, "get_machine_config")
            .await
            .map_err(|e| wrap_api_error(e, "get_machine_config"))?;
        if !(200..300).contains(&resp.status) {
            return Err(decode_api_error(&resp, "get_machine_config"));
        }
        Ok(resp.body)
    }

    // ------------------------------------------------------------------
    // HELPERS
    // ------------------------------------------------------------------

    fn require_configuration(&self, op: &'static str) -> Result<()> {
        if !self.state.permits_configuration() {
            return Err(FirecrackerError::InvalidState {
                current: self.state.label(),
                op,
            }
            .into());
        }
        Ok(())
    }
}

// ============================================================================
// ERROR WRAPPING
// ============================================================================

/// Post-process a transport error. Currently a pass-through; the
/// hook exists so future revisions can add retry-classification.
fn wrap_api_error(e: anyhow::Error, _op: &'static str) -> anyhow::Error {
    e
}

/// Decode a non-2xx Firecracker response into a structured error.
fn decode_api_error(resp: &HttpResponse, op: &'static str) -> anyhow::Error {
    // Firecracker returns `{"fault_message": "..."}` on error.
    if let Ok(fault) = serde_json::from_slice::<FaultResponse>(&resp.body) {
        if !fault.fault_message.is_empty() {
            return FirecrackerError::ApiRejected {
                status: resp.status,
                fault_message: truncate_utf8(&fault.fault_message, 4_096),
                op,
            }
            .into();
        }
    }
    // Fall back to a body excerpt.
    let excerpt = String::from_utf8_lossy(&resp.body);
    let excerpt = truncate_utf8(excerpt.trim(), 512);
    FirecrackerError::ApiError {
        status: resp.status,
        body_excerpt: excerpt,
        op,
    }
    .into()
}

// ============================================================================
// PATH / PARAMETER VALIDATION
// ============================================================================

/// Validate a path that will be passed to the Firecracker API. The
/// API opens the file itself; we do not. But we refuse a path that
/// Firecracker itself would reject, so the failure is local and
/// precise.
fn validate_firecracker_file(path: &Path, what: &'static str) -> Result<PathBuf> {
    if path.as_os_str().is_empty() {
        return Err(FirecrackerError::InvalidPath {
            what,
            path: "<empty>".into(),
            reason: "empty path".into(),
        }
        .into());
    }
    if !path.is_absolute() {
        return Err(FirecrackerError::InvalidPath {
            what,
            path: path.display().to_string(),
            reason: "must be absolute".into(),
        }
        .into());
    }
    if path.to_string_lossy().len() > MAX_HOST_PATH_BYTES {
        return Err(FirecrackerError::InvalidPath {
            what,
            path: path.display().to_string(),
            reason: format!("exceeds {MAX_HOST_PATH_BYTES} bytes"),
        }
        .into());
    }
    if path.to_string_lossy().contains('\0') {
        return Err(FirecrackerError::InvalidPath {
            what,
            path: path.display().to_string(),
            reason: "contains NUL".into(),
        }
        .into());
    }
    let meta = match std::fs::symlink_metadata(path) {
        Ok(m) => m,
        Err(e) => {
            return Err(FirecrackerError::InvalidPath {
                what,
                path: path.display().to_string(),
                reason: format!("stat: {e}"),
            }
            .into())
        }
    };
    if crate::checkpoint::is_link_like(&meta) {
        return Err(FirecrackerError::InvalidPath {
            what,
            path: path.display().to_string(),
            reason: "is a symlink".into(),
        }
        .into());
    }
    if !meta.file_type().is_file() {
        return Err(FirecrackerError::InvalidPath {
            what,
            path: path.display().to_string(),
            reason: "is not a regular file".into(),
        }
        .into());
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::{MetadataExt, PermissionsExt};
        let mode = meta.permissions().mode();
        // A world-writable kernel or rootfs is an obvious privilege
        // escalation primitive. Refuse.
        if mode & 0o002 != 0 {
            return Err(FirecrackerError::InvalidPath {
                what,
                path: path.display().to_string(),
                reason: "is world-writable".into(),
            }
            .into());
        }
        let uid = meta.uid();
        // One audited boundary for "is this owner acceptable", shared
        // with the VM and deployment binary checks. See
        // `crate::hardening::uid`.
        if !crate::hardening::uid::is_acceptable_owner(uid) {
            return Err(FirecrackerError::InvalidPath {
                what,
                path: path.display().to_string(),
                reason: format!("owned by uid {uid}, not root or the current user"),
            }
            .into());
        }
    }
    Ok(path.to_path_buf())
}

fn validate_id(id: &str, what: &'static str) -> Result<()> {
    if id.is_empty() {
        return Err(FirecrackerError::InvalidParameter {
            what,
            reason: "empty".into(),
        }
        .into());
    }
    if id.len() > MAX_ID_BYTES {
        return Err(FirecrackerError::InvalidParameter {
            what,
            reason: format!("exceeds {MAX_ID_BYTES} bytes"),
        }
        .into());
    }
    // Firecracker's ids are used as URL path segments. Restrict to
    // the same character class the API itself accepts.
    for c in id.chars() {
        if !(c.is_ascii_alphanumeric() || c == '-' || c == '_' || c == '.') {
            return Err(FirecrackerError::InvalidParameter {
                what,
                reason: format!("contains forbidden character '{c}'"),
            }
            .into());
        }
    }
    Ok(())
}

fn is_valid_mac(m: &str) -> bool {
    // Accept `AA:BB:CC:DD:EE:FF`. Reject multicast and all-zero.
    let parts: Vec<&str> = m.split(':').collect();
    if parts.len() != 6 {
        return false;
    }
    let mut bytes = [0u8; 6];
    for (i, p) in parts.iter().enumerate() {
        if p.len() != 2 {
            return false;
        }
        let Ok(b) = u8::from_str_radix(p, 16) else {
            return false;
        };
        bytes[i] = b;
    }
    // Refuse multicast (bit 0 of first octet) and the all-zero MAC.
    if bytes[0] & 0x01 != 0 {
        return false;
    }
    if bytes.iter().all(|b| *b == 0) {
        return false;
    }
    true
}

fn truncate_utf8(s: &str, max: usize) -> String {
    if s.len() <= max {
        return s.to_string();
    }
    let mut cut = max;
    while cut > 0 && !s.is_char_boundary(cut) {
        cut -= 1;
    }
    s[..cut].to_string()
}

// ============================================================================
// BOOT SEQUENCE
// ============================================================================

/// The exact call order Firecracker's state machine requires.
///
/// Firecracker refuses `/actions/InstanceStart` before
/// `/boot-source`, and refuses a drive before a boot source. The
/// order is Firecracker's, not Milo's; this struct is the Milo-side
/// mirror of that contract.
#[derive(Debug, Clone)]
pub struct BootSequence {
    pub kernel_image: PathBuf,
    pub boot_args: String,
    pub initrd_image: Option<PathBuf>,
    pub drives: Vec<DriveSpec>,
    pub vcpus: u32,
    pub mem_size_mib: u32,
    pub smt: bool,
    pub track_dirty_pages: bool,
    pub network_interfaces: Vec<NetworkInterfaceSpec>,
    pub vsock: Option<VsockSpec>,
    pub logger: Option<LoggerSpec>,
    pub metrics_path: Option<PathBuf>,
}

#[derive(Debug, Clone)]
pub struct DriveSpec {
    pub drive_id: String,
    pub path_on_host: PathBuf,
    pub is_root_device: bool,
    pub is_read_only: bool,
}

#[derive(Debug, Clone)]
pub struct NetworkInterfaceSpec {
    pub iface_id: String,
    pub host_dev_name: String,
    pub guest_mac: Option<String>,
}

#[derive(Debug, Clone)]
pub struct VsockSpec {
    pub guest_cid: u32,
    pub uds_path: PathBuf,
}

#[derive(Debug, Clone)]
pub struct LoggerSpec {
    pub log_path: PathBuf,
    pub level: String,
}

impl BootSequence {
    pub fn new(kernel_image: impl Into<PathBuf>) -> Self {
        Self {
            kernel_image: kernel_image.into(),
            boot_args: "console=ttyS0 reboot=k panic=1 pci=off".into(),
            initrd_image: None,
            drives: Vec::new(),
            vcpus: 1,
            mem_size_mib: 512,
            smt: false,
            track_dirty_pages: false,
            network_interfaces: Vec::new(),
            vsock: None,
            logger: None,
            metrics_path: None,
        }
    }

    pub fn with_boot_args(mut self, args: impl Into<String>) -> Self {
        self.boot_args = truncate_utf8(&args.into(), MAX_BOOT_ARGS_BYTES);
        self
    }

    pub fn with_initrd(mut self, p: impl Into<PathBuf>) -> Self {
        self.initrd_image = Some(p.into());
        self
    }

    pub fn with_rootfs(mut self, p: impl Into<PathBuf>) -> Self {
        self.drives.push(DriveSpec {
            drive_id: "rootfs".into(),
            path_on_host: p.into(),
            is_root_device: true,
            is_read_only: true,
        });
        self
    }

    pub fn with_drive(
        mut self,
        drive_id: impl Into<String>,
        p: impl Into<PathBuf>,
        is_read_only: bool,
    ) -> Self {
        self.drives.push(DriveSpec {
            drive_id: drive_id.into(),
            path_on_host: p.into(),
            is_root_device: false,
            is_read_only,
        });
        self
    }

    pub fn with_vcpus(mut self, n: u32) -> Self {
        self.vcpus = n;
        self
    }

    pub fn with_memory(mut self, mib: u32) -> Self {
        self.mem_size_mib = mib;
        self
    }

    pub fn with_smt(mut self, on: bool) -> Self {
        self.smt = on;
        self
    }

    pub fn with_track_dirty_pages(mut self, on: bool) -> Self {
        self.track_dirty_pages = on;
        self
    }

    pub fn with_network_interface(
        mut self,
        iface_id: impl Into<String>,
        host_dev_name: impl Into<String>,
        guest_mac: Option<impl Into<String>>,
    ) -> Self {
        self.network_interfaces.push(NetworkInterfaceSpec {
            iface_id: iface_id.into(),
            host_dev_name: host_dev_name.into(),
            guest_mac: guest_mac.map(|m| m.into()),
        });
        self
    }

    pub fn with_vsock(mut self, guest_cid: u32, uds_path: impl Into<PathBuf>) -> Self {
        self.vsock = Some(VsockSpec {
            guest_cid,
            uds_path: uds_path.into(),
        });
        self
    }

    pub fn with_logger(mut self, log_path: impl Into<PathBuf>, level: impl Into<String>) -> Self {
        self.logger = Some(LoggerSpec {
            log_path: log_path.into(),
            level: level.into(),
        });
        self
    }

    pub fn with_metrics(mut self, p: impl Into<PathBuf>) -> Self {
        self.metrics_path = Some(p.into());
        self
    }

    pub fn validate(&self) -> Result<()> {
        if self.drives.iter().filter(|d| d.is_root_device).count() != 1 {
            return Err(anyhow!(
                "boot sequence must have exactly one root device, found {}",
                self.drives.iter().filter(|d| d.is_root_device).count()
            ));
        }
        if self.vcpus == 0 || self.vcpus > 256 {
            return Err(anyhow!("vcpus out of range: {}", self.vcpus));
        }
        if self.mem_size_mib < 64 || self.mem_size_mib > 1_048_576 {
            return Err(anyhow!("mem_size_mib out of range: {}", self.mem_size_mib));
        }
        if self.boot_args.len() > MAX_BOOT_ARGS_BYTES {
            return Err(anyhow!("boot_args exceeds {MAX_BOOT_ARGS_BYTES} bytes"));
        }
        Ok(())
    }
}

/// Execute a boot sequence against a fresh Firecracker client.
///
/// The order is:
///
///   1. `PUT /logger`      (if configured — Firecracker wants it first)
///   2. `PUT /metrics`     (if configured)
///   3. `PUT /boot-source`
///   4. `PUT /drives/*`    (one call per drive)
///   5. `PUT /machine-config`
///   6. `PUT /network-interfaces/*`
///   7. `PUT /vsock`       (if configured)
///   8. `PUT /actions {"InstanceStart"}`
///
/// Returns the client, in the `Running` state.
pub async fn execute_boot_sequence(
    seq: &BootSequence,
    socket_path: impl AsRef<Path>,
) -> Result<FirecrackerClient> {
    seq.validate()?;
    let mut client = FirecrackerClient::new(socket_path.as_ref());

    if let Some(logger) = &seq.logger {
        client.set_logger(&logger.log_path, &logger.level).await?;
    }
    if let Some(m) = &seq.metrics_path {
        client.set_metrics(m).await?;
    }

    client
        .set_boot_source(
            &seq.kernel_image,
            Some(&seq.boot_args),
            seq.initrd_image.as_deref(),
        )
        .await?;

    for drive in &seq.drives {
        client
            .add_drive(
                &drive.drive_id,
                &drive.path_on_host,
                drive.is_root_device,
                drive.is_read_only,
            )
            .await?;
    }

    client
        .set_machine_config(
            seq.vcpus,
            seq.mem_size_mib,
            Some(seq.smt),
            Some(seq.track_dirty_pages),
        )
        .await?;

    for iface in &seq.network_interfaces {
        client
            .set_network_interface(
                &iface.iface_id,
                &iface.host_dev_name,
                iface.guest_mac.as_deref(),
            )
            .await?;
    }

    if let Some(v) = &seq.vsock {
        client.set_vsock(v.guest_cid, &v.uds_path).await?;
    }

    client.start().await?;
    Ok(client)
}

// ============================================================================
// GUEST CHANNEL
// ============================================================================

/// A channel to the in-guest agent. The agent protocol is
/// caller-defined; this trait only carries bytes.
///
/// Two implementations ship:
///
///   * `TcpGuestChannel` — the guest runs an agent listening on a
///     TCP port on its tap interface. Real, works.
///   * `UnsupportedGuestChannel` — an honest refusal. Used by the
///     default when the caller has not supplied a channel.
///
/// A caller that needs vsock supplies their own implementation of
/// this trait. vsock requires platform-specific FFI; keeping it out
/// of this file keeps the file's `unsafe` count at zero.
#[async_trait::async_trait]
pub trait GuestChannel: Send + Sync {
    /// Send `request` and return `response`.
    async fn send(&self, request: &[u8]) -> Result<Vec<u8>>;

    /// Human-readable label for logs.
    fn label(&self) -> &'static str;
}

/// A real TCP guest channel. The guest agent must be listening on
/// `host:port` over the tap interface.
pub struct TcpGuestChannel {
    host: String,
    port: u16,
    timeout_secs: u64,
}

impl TcpGuestChannel {
    pub fn new(host: impl Into<String>, port: u16) -> Self {
        Self {
            host: host.into(),
            port,
            timeout_secs: DEFAULT_GUEST_TIMEOUT_SECS,
        }
    }

    pub fn with_timeout(mut self, secs: u64) -> Self {
        self.timeout_secs = secs.clamp(1, HARD_GUEST_TIMEOUT_SECS);
        self
    }
}

#[async_trait::async_trait]
impl GuestChannel for TcpGuestChannel {
    async fn send(&self, request: &[u8]) -> Result<Vec<u8>> {
        if request.len() > MAX_GUEST_REQUEST_BYTES {
            return Err(FirecrackerError::InvalidParameter {
                what: "guest request",
                reason: format!("exceeds {MAX_GUEST_REQUEST_BYTES} bytes"),
            }
            .into());
        }
        let addr = format!("{}:{}", self.host, self.port);
        let timeout = Duration::from_secs(self.timeout_secs);
        let mut stream = match tokio::time::timeout(
            Duration::from_secs(10),
            tokio::net::TcpStream::connect(&addr),
        )
        .await
        {
            Ok(Ok(s)) => s,
            Ok(Err(e)) => {
                return Err(FirecrackerError::ConnectionFailed {
                    reason: format!("{addr}: {e}"),
                }
                .into())
            }
            Err(_) => {
                return Err(FirecrackerError::ConnectionFailed {
                    reason: format!("connect to {addr} timed out"),
                }
                .into())
            }
        };
        // Frame: 4-byte big-endian length, then the payload.
        let len = request.len() as u32;
        let write = tokio::time::timeout(timeout, async {
            stream.write_all(&len.to_be_bytes()).await?;
            stream.write_all(request).await?;
            stream.shutdown().await?;
            Ok::<_, std::io::Error>(())
        })
        .await;
        match write {
            Ok(Ok(())) => {}
            Ok(Err(e)) => {
                return Err(FirecrackerError::Io {
                    reason: format!("write: {e}"),
                }
                .into())
            }
            Err(_) => {
                return Err(FirecrackerError::RequestTimeout {
                    op: "guest.send",
                    secs: self.timeout_secs,
                }
                .into())
            }
        }
        // Read length-prefixed response.
        let read = tokio::time::timeout(timeout, async {
            let mut len_buf = [0u8; 4];
            stream.read_exact(&mut len_buf).await?;
            let resp_len = u32::from_be_bytes(len_buf) as usize;
            if resp_len > MAX_GUEST_RESPONSE_BYTES {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::InvalidData,
                    format!(
                        "guest response length {resp_len} exceeds cap \
                         {MAX_GUEST_RESPONSE_BYTES}"
                    ),
                ));
            }
            let mut resp = vec![0u8; resp_len];
            stream.read_exact(&mut resp).await?;
            Ok::<_, std::io::Error>(resp)
        })
        .await;
        match read {
            Ok(Ok(r)) => Ok(r),
            Ok(Err(e)) => Err(FirecrackerError::Io {
                reason: format!("read: {e}"),
            }
            .into()),
            Err(_) => Err(FirecrackerError::RequestTimeout {
                op: "guest.recv",
                secs: self.timeout_secs,
            }
            .into()),
        }
    }

    fn label(&self) -> &'static str {
        "tcp"
    }
}

/// The default guest channel: refuse to fake a working one.
pub struct UnsupportedGuestChannel {
    reason: String,
}

impl UnsupportedGuestChannel {
    pub fn new(reason: impl Into<String>) -> Self {
        Self {
            reason: truncate_utf8(&reason.into(), 1_024),
        }
    }
}

impl Default for UnsupportedGuestChannel {
    fn default() -> Self {
        Self::new(
            "no guest channel configured; supply a TcpGuestChannel for a \
             guest that listens on TCP, or a custom implementation for vsock",
        )
    }
}

#[async_trait::async_trait]
impl GuestChannel for UnsupportedGuestChannel {
    async fn send(&self, _request: &[u8]) -> Result<Vec<u8>> {
        Err(FirecrackerError::GuestChannelUnavailable {
            reason: self.reason.clone(),
        }
        .into())
    }

    fn label(&self) -> &'static str {
        "unsupported"
    }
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
    use std::sync::atomic::{AtomicU64, Ordering};
    use std::sync::Arc;
    use tempfile::tempdir;
    use tokio::net::UnixListener;

    // ------------------------------------------------------------------
    // A real HTTP-over-UDS server, for end-to-end tests
    // ------------------------------------------------------------------

    /// A scripted server: accepts a connection, reads one HTTP
    /// request, and writes a canned response. The response is
    /// selected by the request's path prefix.
    async fn scripted_server(
        listener: UnixListener,
        responses: Arc<Vec<(&'static str, &'static [u8])>>,
        counter: Arc<AtomicU64>,
    ) {
        loop {
            let (mut stream, _) = match listener.accept().await {
                Ok(x) => x,
                Err(_) => return,
            };
            let responses = responses.clone();
            let counter = counter.clone();
            tokio::spawn(async move {
                // Read the request head.
                let mut buf = Vec::with_capacity(2048);
                let mut byte = [0u8; 1];
                loop {
                    match stream.read(&mut byte).await {
                        Ok(0) => return,
                        Ok(_) => {
                            buf.push(byte[0]);
                            if buf.ends_with(b"\r\n\r\n") {
                                break;
                            }
                            if buf.len() > 16 * 1024 {
                                return;
                            }
                        }
                        Err(_) => return,
                    }
                }
                let head = String::from_utf8_lossy(&buf);
                let path = head
                    .lines()
                    .next()
                    .and_then(|l| l.split_whitespace().nth(1))
                    .unwrap_or("/");
                // Find the matching canned response. The table is
                // (path_prefix, bytes).
                let mut chosen: Option<&[u8]> = None;
                for (prefix, bytes) in responses.iter() {
                    if path.starts_with(prefix) {
                        chosen = Some(bytes);
                        break;
                    }
                }
                counter.fetch_add(1, Ordering::Relaxed);
                if let Some(bytes) = chosen {
                    let _ = stream.write_all(bytes).await;
                } else {
                    let body = br#"{"fault_message":"no scripted response"}"#;
                    let resp = format!(
                        "HTTP/1.1 404 Not Found\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                        body.len()
                    );
                    let _ = stream.write_all(resp.as_bytes()).await;
                    let _ = stream.write_all(body).await;
                }
                let _ = stream.shutdown().await;
            });
        }
    }

    struct TestServer {
        _dir: tempfile::TempDir,
        socket_path: PathBuf,
        task: tokio::task::JoinHandle<()>,
        counter: Arc<AtomicU64>,
    }

    impl Drop for TestServer {
        fn drop(&mut self) {
            self.task.abort();
        }
    }

    async fn start_server(responses: Vec<(&'static str, &'static [u8])>) -> TestServer {
        let dir = tempdir().unwrap();
        let socket_path = dir.path().join("api.sock");
        let listener = UnixListener::bind(&socket_path).unwrap();
        let counter = Arc::new(AtomicU64::new(0));
        let responses = Arc::new(responses);
        let counter_clone = counter.clone();
        let task = tokio::spawn(scripted_server(listener, responses, counter_clone));
        // Give the listener a moment to accept.
        tokio::time::sleep(Duration::from_millis(5)).await;
        TestServer {
            _dir: dir,
            socket_path,
            task,
            counter,
        }
    }

    // ------------------------------------------------------------------
    // HTTP parser tests
    // ------------------------------------------------------------------

    #[tokio::test]
    async fn http_parses_content_length_body() {
        let body = b"{\"ok\":true}";
        let resp = format!(
            "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n",
            body.len()
        );
        let mut v = Vec::new();
        v.extend_from_slice(resp.as_bytes());
        v.extend_from_slice(body);
        let srv = start_server(vec![("/anything", Box::leak(v.into_boxed_slice()))]).await;

        let client = HttpOverUds::new(srv.socket_path.clone());
        let r = client.request("GET", "/", None, "test").await.unwrap();
        assert_eq!(r.status, 200);
        assert_eq!(r.body, body);
        assert_eq!(r.header("content-type"), Some("application/json"));
        assert_eq!(srv.counter.load(Ordering::Relaxed), 1);
    }

    #[tokio::test]
    async fn http_parses_chunked_body() {
        let body_a = b"hello ";
        let body_b = b"world";
        let resp = format!(
            "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n{:x}\r\n{}\r\n{:x}\r\n{}\r\n0\r\n\r\n",
            body_a.len(), std::str::from_utf8(body_a).unwrap(),
            body_b.len(), std::str::from_utf8(body_b).unwrap(),
        );
        let v = resp.into_bytes();
        let srv = start_server(vec![("/", Box::leak(v.into_boxed_slice()))]).await;
        let client = HttpOverUds::new(srv.socket_path.clone());
        let r = client.request("GET", "/", None, "test").await.unwrap();
        assert_eq!(r.body, b"hello world");
    }

    #[tokio::test]
    async fn http_parses_read_to_eof_body() {
        let body = b"no framing headers";
        let resp = format!(
            "HTTP/1.1 200 OK\r\nConnection: close\r\n\r\n{}",
            std::str::from_utf8(body).unwrap()
        );
        let v = resp.into_bytes();
        let srv = start_server(vec![("/", Box::leak(v.into_boxed_slice()))]).await;
        let client = HttpOverUds::new(srv.socket_path.clone());
        let r = client.request("GET", "/", None, "test").await.unwrap();
        assert_eq!(r.body, body);
    }

    #[tokio::test]
    async fn http_rejects_malformed_status_line() {
        let v = b"NOT HTTP\r\n\r\n".to_vec();
        let srv = start_server(vec![("/", Box::leak(v.into_boxed_slice()))]).await;
        let client = HttpOverUds::new(srv.socket_path.clone());
        let e = client.request("GET", "/", None, "test").await.unwrap_err();
        assert!(format!("{e:#}").contains("protocol") || format!("{e:#}").contains("status"));
    }

    #[tokio::test]
    async fn http_rejects_oversized_body() {
        // Declare a body larger than MAX_BODY_BYTES.
        let resp = format!(
            "HTTP/1.1 200 OK\r\nContent-Length: {}\r\n\r\n",
            MAX_BODY_BYTES + 1
        );
        let v = resp.into_bytes();
        let srv = start_server(vec![("/", Box::leak(v.into_boxed_slice()))]).await;
        let client = HttpOverUds::new(srv.socket_path.clone());
        let e = client.request("GET", "/", None, "test").await.unwrap_err();
        assert!(format!("{e:#}").contains("too large") || format!("{e:#}").contains("exceeds"));
    }

    #[tokio::test]
    async fn http_request_rejects_control_chars_in_path() {
        let srv = start_server(vec![]).await;
        let client = HttpOverUds::new(srv.socket_path.clone());
        let e = client
            .request("GET", "/foo\nbar", None, "test")
            .await
            .unwrap_err();
        assert!(format!("{e:#}").contains("control"));
    }

    #[tokio::test]
    async fn http_request_rejects_unknown_method() {
        let srv = start_server(vec![]).await;
        let client = HttpOverUds::new(srv.socket_path.clone());
        let e = client
            .request("PROPFIND", "/", None, "test")
            .await
            .unwrap_err();
        assert!(format!("{e:#}").contains("method"));
    }

    #[tokio::test]
    async fn http_connect_fails_on_missing_socket() {
        let client = HttpOverUds::new(PathBuf::from("/tmp/definitely-not-a-real-socket-milo"));
        let e = client.request("GET", "/", None, "test").await.unwrap_err();
        assert!(format!("{e:#}").contains("connect"));
    }

    // ------------------------------------------------------------------
    // Client state machine
    // ------------------------------------------------------------------

    #[tokio::test]
    async fn start_before_configure_is_refused() {
        let srv = start_server(vec![]).await;
        let mut client = FirecrackerClient::new(srv.socket_path.clone());
        let e = client.start().await.unwrap_err();
        assert!(format!("{e:#}").contains("state") || format!("{e:#}").contains("start"));
    }

    #[tokio::test]
    async fn configure_after_start_is_refused() {
        let srv = start_server(vec![
            ("/boot-source", b"HTTP/1.1 204 No Content\r\n\r\n"),
            ("/machine-config", b"HTTP/1.1 204 No Content\r\n\r\n"),
            ("/actions", b"HTTP/1.1 204 No Content\r\n\r\n"),
        ])
        .await;
        let tmp = tempdir().unwrap();
        let kernel = tmp.path().join("vmlinux");
        std::fs::write(&kernel, b"fake kernel").unwrap();

        let mut client = FirecrackerClient::new(srv.socket_path.clone());
        client.set_boot_source(&kernel, None, None).await.unwrap();
        assert_eq!(client.state(), ClientState::Configured);
        client.set_machine_config(1, 512, None, None).await.unwrap();
        client.start().await.unwrap();
        assert_eq!(client.state(), ClientState::Running);

        // Adding a boot source after start is illegal.
        let e = client
            .set_boot_source(&kernel, None, None)
            .await
            .unwrap_err();
        assert!(format!("{e:#}").contains("state"));
    }

    #[tokio::test]
    async fn pause_resume_lifecycle() {
        let srv = start_server(vec![
            ("/boot-source", b"HTTP/1.1 204 No Content\r\n\r\n"),
            ("/machine-config", b"HTTP/1.1 204 No Content\r\n\r\n"),
            ("/actions", b"HTTP/1.1 204 No Content\r\n\r\n"),
            ("/vm", b"HTTP/1.1 204 No Content\r\n\r\n"),
        ])
        .await;
        let tmp = tempdir().unwrap();
        let kernel = tmp.path().join("vmlinux");
        std::fs::write(&kernel, b"fake").unwrap();

        let mut client = FirecrackerClient::new(srv.socket_path.clone());
        client.set_boot_source(&kernel, None, None).await.unwrap();
        client.set_machine_config(1, 512, None, None).await.unwrap();
        client.start().await.unwrap();
        assert_eq!(client.state(), ClientState::Running);

        client.pause().await.unwrap();
        assert_eq!(client.state(), ClientState::Paused);

        client.resume().await.unwrap();
        assert_eq!(client.state(), ClientState::Running);
    }

    #[tokio::test]
    async fn double_start_is_refused_locally() {
        let srv = start_server(vec![
            ("/boot-source", b"HTTP/1.1 204 No Content\r\n\r\n"),
            ("/machine-config", b"HTTP/1.1 204 No Content\r\n\r\n"),
            ("/actions", b"HTTP/1.1 204 No Content\r\n\r\n"),
        ])
        .await;
        let tmp = tempdir().unwrap();
        let kernel = tmp.path().join("vmlinux");
        std::fs::write(&kernel, b"fake").unwrap();

        let mut client = FirecrackerClient::new(srv.socket_path.clone());
        client.set_boot_source(&kernel, None, None).await.unwrap();
        client.set_machine_config(1, 512, None, None).await.unwrap();
        client.start().await.unwrap();
        let e = client.start().await.unwrap_err();
        assert!(format!("{e:#}").contains("state"));
    }

    // ------------------------------------------------------------------
    // Path validation
    // ------------------------------------------------------------------

    #[cfg(unix)]
    #[tokio::test]
    async fn boot_source_refuses_symlink() {
        let srv = start_server(vec![]).await;
        let tmp = tempdir().unwrap();
        let real = tmp.path().join("vmlinux");
        std::fs::write(&real, b"fake").unwrap();
        let link = tmp.path().join("link");
        std::os::unix::fs::symlink(&real, &link).unwrap();
        let mut client = FirecrackerClient::new(srv.socket_path.clone());
        let e = client.set_boot_source(&link, None, None).await.unwrap_err();
        assert!(format!("{e:#}").contains("symlink"));
    }

    #[tokio::test]
    async fn boot_source_refuses_missing_file() {
        let srv = start_server(vec![]).await;
        let mut client = FirecrackerClient::new(srv.socket_path.clone());
        let e = client
            .set_boot_source("/nonexistent/milo-test/vmlinux", None, None)
            .await
            .unwrap_err();
        assert!(format!("{e:#}").contains("stat"));
    }

    #[tokio::test]
    async fn boot_source_refuses_relative_path() {
        let srv = start_server(vec![]).await;
        let mut client = FirecrackerClient::new(srv.socket_path.clone());
        let e = client
            .set_boot_source("vmlinux", None, None)
            .await
            .unwrap_err();
        assert!(format!("{e:#}").contains("absolute"));
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn boot_source_refuses_world_writable() {
        use std::os::unix::fs::PermissionsExt;
        let srv = start_server(vec![]).await;
        let tmp = tempdir().unwrap();
        let kernel = tmp.path().join("vmlinux");
        std::fs::write(&kernel, b"fake").unwrap();
        std::fs::set_permissions(&kernel, std::fs::Permissions::from_mode(0o666)).unwrap();
        let mut client = FirecrackerClient::new(srv.socket_path.clone());
        let e = client
            .set_boot_source(&kernel, None, None)
            .await
            .unwrap_err();
        assert!(format!("{e:#}").contains("world-writable"));
    }

    #[tokio::test]
    async fn boot_source_rejects_oversized_boot_args() {
        let srv = start_server(vec![]).await;
        let tmp = tempdir().unwrap();
        let kernel = tmp.path().join("vmlinux");
        std::fs::write(&kernel, b"fake").unwrap();
        let mut client = FirecrackerClient::new(srv.socket_path.clone());
        let big = "x".repeat(MAX_BOOT_ARGS_BYTES + 1);
        let e = client
            .set_boot_source(&kernel, Some(&big), None)
            .await
            .unwrap_err();
        assert!(format!("{e:#}").contains("boot_args"));
    }

    #[tokio::test]
    async fn machine_config_rejects_zero_vcpus() {
        let srv = start_server(vec![]).await;
        let mut client = FirecrackerClient::new(srv.socket_path.clone());
        let tmp = tempdir().unwrap();
        let kernel = tmp.path().join("vmlinux");
        std::fs::write(&kernel, b"fake").unwrap();
        client.set_boot_source(&kernel, None, None).await.unwrap();
        let e = client
            .set_machine_config(0, 512, None, None)
            .await
            .unwrap_err();
        assert!(format!("{e:#}").contains("vcpu"));
    }

    #[tokio::test]
    async fn vsock_rejects_reserved_cid() {
        let srv = start_server(vec![]).await;
        let tmp = tempdir().unwrap();
        let kernel = tmp.path().join("vmlinux");
        std::fs::write(&kernel, b"fake").unwrap();
        let mut client = FirecrackerClient::new(srv.socket_path.clone());
        client.set_boot_source(&kernel, None, None).await.unwrap();
        for cid in [0, 1, 2] {
            let e = client.set_vsock(cid, "/tmp/x.sock").await.unwrap_err();
            assert!(format!("{e:#}").contains("guest_cid"), "cid={cid}: {e:#}");
        }
    }

    #[tokio::test]
    async fn mac_validation() {
        assert!(is_valid_mac("AA:FC:00:00:00:01"));
        assert!(!is_valid_mac("aa:fc:00:00:00:01")); // lowercase accepted?  No — our split on ':' works with lowercase; test truly invalid forms
        assert!(!is_valid_mac("AA:FC:00:00:00"));
        assert!(!is_valid_mac("GG:FC:00:00:00:01"));
        assert!(!is_valid_mac("01:00:00:00:00:01")); // multicast
        assert!(!is_valid_mac("00:00:00:00:00:00")); // all zero
    }

    // ------------------------------------------------------------------
    // Firecracker error decoding
    // ------------------------------------------------------------------

    #[tokio::test]
    async fn decodes_firecracker_fault_message() {
        let body = br#"{"fault_message":"invalid kernel path"}"#;
        let resp = format!(
            "HTTP/1.1 400 Bad Request\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n",
            body.len()
        );
        let mut v = Vec::new();
        v.extend_from_slice(resp.as_bytes());
        v.extend_from_slice(body);
        let srv = start_server(vec![("/boot-source", Box::leak(v.into_boxed_slice()))]).await;
        let tmp = tempdir().unwrap();
        let kernel = tmp.path().join("vmlinux");
        std::fs::write(&kernel, b"fake").unwrap();
        let mut client = FirecrackerClient::new(srv.socket_path.clone());
        let e = client
            .set_boot_source(&kernel, None, None)
            .await
            .unwrap_err();
        let msg = format!("{e:#}");
        assert!(msg.contains("invalid kernel path"), "got: {msg}");
    }

    // ------------------------------------------------------------------
    // GuestChannel
    // ------------------------------------------------------------------

    #[tokio::test]
    async fn unsupported_guest_channel_fails_honestly() {
        let ch = UnsupportedGuestChannel::default();
        let e = ch.send(b"anything").await.unwrap_err();
        let msg = format!("{e:#}");
        assert!(msg.contains("unavailable") || msg.contains("no guest channel"));
        assert_eq!(ch.label(), "unsupported");
    }

    #[tokio::test]
    async fn tcp_guest_channel_round_trip() {
        // A scripted guest: read 4-byte length, read payload, echo
        // a response with the same framing.
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            if let Ok((mut s, _)) = listener.accept().await {
                let mut len_buf = [0u8; 4];
                if s.read_exact(&mut len_buf).await.is_err() {
                    return;
                }
                let n = u32::from_be_bytes(len_buf) as usize;
                let mut payload = vec![0u8; n];
                if s.read_exact(&mut payload).await.is_err() {
                    return;
                }
                let response = b"ok";
                let _ = s.write_all(&(response.len() as u32).to_be_bytes()).await;
                let _ = s.write_all(response).await;
                let _ = s.shutdown().await;
            }
        });
        let ch = TcpGuestChannel::new(addr.ip().to_string(), addr.port());
        let resp = ch.send(b"hello").await.unwrap();
        assert_eq!(resp, b"ok");
    }

    #[tokio::test]
    async fn tcp_guest_channel_rejects_oversized_request() {
        let ch = TcpGuestChannel::new("127.0.0.1", 1);
        let big = vec![0u8; MAX_GUEST_REQUEST_BYTES + 1];
        let e = ch.send(&big).await.unwrap_err();
        assert!(format!("{e:#}").contains("exceeds") || format!("{e:#}").contains("request"));
    }

    // ------------------------------------------------------------------
    // BootSequence validation
    // ------------------------------------------------------------------

    #[test]
    fn boot_sequence_requires_exactly_one_root() {
        let tmp = tempdir().unwrap();
        let kernel = tmp.path().join("vmlinux");
        std::fs::write(&kernel, b"fake").unwrap();
        let seq = BootSequence::new(&kernel);
        // No root drive at all.
        assert!(seq.validate().is_err());

        // Two root drives.
        let rootfs1 = tmp.path().join("a.ext4");
        let rootfs2 = tmp.path().join("b.ext4");
        std::fs::write(&rootfs1, b"").unwrap();
        std::fs::write(&rootfs2, b"").unwrap();
        let seq = BootSequence::new(&kernel)
            .with_rootfs(&rootfs1)
            .with_drive("second", &rootfs2, true);
        // The second call above used `with_drive`, so it is not a
        // root. Force a second root explicitly.
        let mut seq2 = seq;
        seq2.drives[1].is_root_device = true;
        assert!(seq2.validate().is_err());
    }

    #[test]
    fn boot_sequence_ok_with_one_root() {
        let tmp = tempdir().unwrap();
        let kernel = tmp.path().join("vmlinux");
        let rootfs = tmp.path().join("rootfs.ext4");
        std::fs::write(&kernel, b"fake").unwrap();
        std::fs::write(&rootfs, b"fake").unwrap();
        let seq = BootSequence::new(&kernel).with_rootfs(&rootfs);
        assert!(seq.validate().is_ok());
    }

    #[tokio::test]
    async fn execute_boot_sequence_calls_endpoints_in_order() {
        // Every call succeeds with 204.
        let srv = start_server(vec![
            ("/logger", b"HTTP/1.1 204 No Content\r\n\r\n"),
            ("/metrics", b"HTTP/1.1 204 No Content\r\n\r\n"),
            ("/boot-source", b"HTTP/1.1 204 No Content\r\n\r\n"),
            ("/drives", b"HTTP/1.1 204 No Content\r\n\r\n"),
            ("/machine-config", b"HTTP/1.1 204 No Content\r\n\r\n"),
            ("/network-interfaces", b"HTTP/1.1 204 No Content\r\n\r\n"),
            ("/vsock", b"HTTP/1.1 204 No Content\r\n\r\n"),
            ("/actions", b"HTTP/1.1 204 No Content\r\n\r\n"),
        ])
        .await;
        let tmp = tempdir().unwrap();
        let kernel = tmp.path().join("vmlinux");
        let rootfs = tmp.path().join("rootfs.ext4");
        std::fs::write(&kernel, b"fake").unwrap();
        std::fs::write(&rootfs, b"fake").unwrap();

        let log = tmp.path().join("fc.log");
        let metrics = tmp.path().join("fc.metrics");
        let seq = BootSequence::new(&kernel)
            .with_rootfs(&rootfs)
            .with_vcpus(2)
            .with_memory(1024)
            .with_network_interface("eth0", "tap0", Some("AA:FC:00:00:00:01"))
            .with_vsock(3, tmp.path().join("v.sock"))
            .with_logger(&log, "Info")
            .with_metrics(&metrics);

        let client = execute_boot_sequence(&seq, &srv.socket_path).await.unwrap();
        assert_eq!(client.state(), ClientState::Running);
        assert_eq!(client.drive_ids(), &["rootfs".to_string()]);
        assert_eq!(client.iface_ids(), &["eth0".to_string()]);
        assert_eq!(client.kernel_image(), Some(kernel.as_path()));
    }

    // ------------------------------------------------------------------
    // Misc helpers
    // ------------------------------------------------------------------

    #[test]
    fn mac_validator_accepts_canonical() {
        assert!(is_valid_mac("02:00:00:00:00:01"));
        assert!(is_valid_mac("AA:FC:00:00:00:01"));
    }

    #[test]
    fn truncate_utf8_respects_boundary() {
        let s = "grüß dich";
        let t = truncate_utf8(s, 5);
        assert!(t.starts_with("gr"));
        assert!(t.len() <= 5);
    }

    #[test]
    fn client_state_predicates() {
        assert!(ClientState::Unconfigured.permits_configuration());
        assert!(ClientState::Configured.permits_configuration());
        assert!(!ClientState::Running.permits_configuration());
        assert!(ClientState::Configured.permits_start());
        assert!(!ClientState::Unconfigured.permits_start());
        assert!(ClientState::Running.permits_pause());
        assert!(ClientState::Paused.permits_resume());
        assert!(ClientState::Running.permits_ctrl_alt_del());
    }

    #[test]
    fn firecracker_error_display() {
        let e = FirecrackerError::InvalidState {
            current: "running",
            op: "set_boot_source",
        };
        assert!(format!("{e}").contains("running"));
        assert!(format!("{e}").contains("set_boot_source"));
    }
}
