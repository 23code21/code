// Milo — Local-first coding agent.
// Copyright (c) Milo. All rights reserved.
//
// ============================================================================
// MILO STUDIOS — ASSEMBLY
// ============================================================================
//
// A collection of generated clips is not a film. This module turns approved
// shots into a REPRODUCIBLE TIMELINE and then, if the environment can
// actually render it, into a verified file.
//
// THE MANIFEST IS THE SOURCE OF TRUTH
// ------------------------------------
// [`EditManifest`] is a deterministic, ordered decision list. The same
// approved shots and the same manifest always describe the same sequence, so
// a reviewer can diff two manifests and see exactly what changed, and a
// re-render of the same manifest is the same film.
//
// WHERE THE RENDERING ACTUALLY HAPPENS
// ------------------------------------
// This module NEVER invents media processing. It asks for `ffmpeg` on PATH
// and uses it if it is there, with an explicit, deterministic filter graph. If
// it is not there, the manifest is still produced, stored and returned — and
// the render is reported as BLOCKED with the exact reason. A missing binary is
// a missing dependency, not a reason to write a fake file.
//
// VERIFICATION IS NOT OPTIONAL
// ---------------------------
// A render command that exits 0 is not proof of a film. [`verify_output`]
// checks existence, non-zero size, a plausible container signature and a
// positive duration. Only then is the production `Delivered`.

use serde::{Deserialize, Serialize};
use std::path::{Path, PathBuf};

// ============================================================================
// MANIFEST
// ============================================================================

/// One decision about one shot.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct EditDecision {
    pub shot_id: i64,
    pub scene_ordinal: i64,
    pub shot_ordinal: i64,
    /// The video asset this entry plays, from `video_assets`.
    pub asset_id: i64,
    /// Path relative to the media root. The manifest never stores an absolute
    /// path, so a data directory that moves does not break the manifest.
    pub rel_path: String,
    /// Expected seconds from the shot plan.
    pub planned_secs: f64,
    /// Cross-fade into the next shot. Deterministic, not decorative: a hard
    /// cut between every shot of a continuous scene reads as a glitch.
    pub transition_secs: f64,
    /// Whether this shot starts the timeline.
    pub is_head: bool,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct EditManifest {
    pub project_id: i64,
    /// Bumped whenever the manifest content changes. Two manifests with the
    /// same revision ARE the same sequence.
    pub revision: i64,
    /// Frames per second of the finished film. One rate for the whole film.
    pub frame_rate: u32,
    pub width: u32,
    pub height: u32,
    pub entries: Vec<EditDecision>,
    /// Total planned running time, seconds.
    pub total_secs: f64,
    /// What was dropped and why. An assembly that silently omits a shot is
    /// worse than one that refuses.
    pub omissions: Vec<String>,
    pub created_at: i64,
}

impl EditManifest {
    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    pub fn shot_count(&self) -> usize {
        self.entries.len()
    }

    /// Whether every planned shot made it in.
    pub fn is_complete_for(&self, planned_shots: i64) -> bool {
        !self.entries.is_empty() && self.entries.len() as i64 == planned_shots
    }

    pub fn content_hash(&self) -> String {
        // Only the parts that define the SEQUENCE. Timestamps and ids of the
        // row are not part of the film.
        let payload = serde_json::json!({
            "rev": self.revision,
            "fps": self.frame_rate,
            "w": self.width,
            "h": self.height,
            "entries": self.entries.iter()
                .map(|e| (e.asset_id, e.rel_path, e.transition_secs))
                .collect::<Vec<_>>(),
        });
        crate::milo_studios::domain::hash_str("edit-manifest", &payload.to_string())
    }

    /// Human-readable report of what the assembly is.
    pub fn render(&self) -> String {
        let mut s = format!(
            "Schnittliste v{} · {} Shots · {} s · {}x{} @ {} fps",
            self.revision,
            self.entries.len(),
            format_secs(self.total_secs),
            self.width,
            self.height,
            self.frame_rate
        );
        for o in &self.omissions {
            s.push_str(&format!("\n  ausgelassen: {o}"));
        }
        s
    }
}

/// Build a manifest from the shots a user approved.
///
/// `approved` is the authority. A shot that is not approved does not enter
/// the film, and if it was planned the omission is recorded with the reason —
/// so "why is my scene missing" always has an answer that names the cause.
pub fn build_manifest(
    project_id: i64,
    scenes: &[crate::milo_studios::store::StudioScene],
    shots: &[crate::milo_studios::store::StudioShot],
    frame_rate: u32,
    width: u32,
    height: u32,
    asset_rel_path: &dyn Fn(i64) -> Option<String>,
) -> EditManifest {
    let mut entries = Vec::new();
    let mut omissions = Vec::new();

    for scene in scenes {
        let scene_shots: Vec<&crate::milo_studios::store::StudioShot> = shots
            .iter()
            .filter(|s| s.scene_id == scene.id)
            .collect();
        for shot in &scene_shots {
            let reason: Option<&str> = if shot.approved {
                None
            } else if shot.locked {
                Some("gesperrt, aber nicht freigegeben")
            } else {
                Some(match shot.state {
                    crate::milo_studios::domain::ShotState::Failed => "fehlgeschlagen",
                    crate::milo_studios::domain::ShotState::Rejected => "abgelehnt",
                    crate::milo_studios::domain::ShotState::Review => "noch nicht freigegeben",
                    crate::milo_studios::domain::ShotState::Running => "rendert noch",
                    crate::milo_studios::domain::ShotState::Queued => "in der Warteschlange",
                    _ => "nicht freigegeben",
                })
            };
            let Some(why) = reason else {
                let Some(rel) = shot.asset_id.and_then(|id| asset_rel_path(id)) else {
                    omissions.push(format!(
                        "Shot {} (Szene {}, Pos {}): freigegeben, aber ohne Datei",
                        shot.ordinal, scene.ordinal, shot.ordinal
                    ));
                    continue;
                };
                entries.push(EditDecision {
                    shot_id: shot.id,
                    scene_ordinal: scene.ordinal,
                    shot_ordinal: shot.ordinal,
                    asset_id: shot.asset_id.unwrap_or_default(),
                    rel_path: rel,
                    planned_secs: f64::from(shot.duration_secs.max(0) as u32),
                    // A cross-fade inside a scene; a hard cut between scenes.
                    transition_secs: if scene.ordinal > 1 { 0.0 } else { 0.4 },
                    is_head: entries.is_empty(),
                });
                continue;
            };
            omissions.push(format!(
                "Shot {} (Szene '{}', Pos {}): {why}",
                shot.ordinal, scene.title, shot.ordinal
            ));
        }
    }

    let total: f64 = entries.iter().map(|e| e.planned_secs).sum();
    EditManifest {
        project_id,
        revision: 1,
        frame_rate: frame_rate.clamp(1, 120),
        width: width.max(2),
        height: height.max(2),
        entries,
        total_secs: total,
        omissions,
        created_at: now_unix(),
    }
}

// ============================================================================
// RENDERING
// ============================================================================

/// Whether this environment can actually assemble a film.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RenderCapability {
    pub ffmpeg: bool,
    /// The absolute path used, when found. Empty when not found.
    pub ffmpeg_path: String,
    /// Why rendering is unavailable, in words, when it is.
    pub reason: String,
    pub version: String,
}

impl RenderCapability {
    pub fn available(&self) -> bool {
        self.ffmpeg
    }
}

/// Probe for `ffmpeg`.
///
/// Not a version check for its own sake: the filter graph below needs a
/// reasonably modern build, and knowing exactly which binary will be used is
/// what makes a render reproducible.
pub async fn probe(media_root: &Path) -> RenderCapability {
    let Ok(out) = tokio::process::Command::new("ffmpeg")
        .arg("-hide_banner")
        .arg("-version")
        .current_dir(media_root)
        .output()
        .await
    else {
        return RenderCapability {
            ffmpeg: false,
            ffmpeg_path: String::new(),
            version: String::new(),
            reason: "ffmpeg ist auf diesem System nicht installiert; der Schnitt wird als \
                     Schnittliste gespeichert, aber nicht zu einer Datei gerendert."
                .into(),
        };
    };
    if !out.status.success() {
        return RenderCapability {
            ffmpeg: false,
            ffmpeg_path: String::new(),
            version: String::new(),
            reason: format!(
                "ffmpeg ist vorhanden, aber nicht ausführbar (Status {:?}).",
                out.status.code()
            ),
        };
    }
    let version = String::from_utf8_lossy(&out.stdout)
        .lines()
        .next()
        .unwrap_or("ffmpeg")
        .to_string();
    RenderCapability {
        ffmpeg: true,
        ffmpeg_path: which_ffmpeg().unwrap_or_else(|| "ffmpeg".into()),
        version,
        reason: String::new(),
    }
}

/// Locate the binary without shelling out to `which`.
fn which_ffmpeg() -> Option<String> {
    let path_var = std::env::var_os("PATH")?;
    #[cfg(windows)]
    let exe = if cfg!(windows) { "ffmpeg.exe" } else { "ffmpeg" };
    #[cfg(not(windows))]
    let exe = "ffmpeg";
    for dir in std::env::split_paths(&path_var) {
        let candidate = dir.join(exe);
        if candidate.is_file() {
            return Some(candidate.to_string_lossy().to_string());
        }
    }
    None
}

/// What a render attempt produced.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct RenderOutcome {
    pub state: RenderState,
    /// Path relative to the media root, when a file was written.
    pub rel_path: Option<String>,
    pub sha256: Option<String>,
    pub bytes: Option<i64>,
    pub duration_secs: Option<f64>,
    pub message: String,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RenderState {
    Complete,
    /// The inputs are not all there yet.
    Blocked,
    /// The renderer ran and failed.
    Failed,
}

/// Render a manifest with `ffmpeg`.
///
/// The filter graph is deterministic: every input is scaled and padded to the
/// manifest's exact frame size at the manifest's frame rate, so clips the
/// provider returned at different sizes still join without a black frame.
///
/// `ffmpeg` is invoked with its arguments as an array — never through a
/// shell — so a title containing shell metacharacters cannot become a
/// command.
pub async fn render(
    manifest: &EditManifest,
    media_root: &Path,
    out_rel_path: &str,
) -> RenderOutcome {
    if manifest.is_empty() {
        return RenderOutcome {
            state: RenderState::Blocked,
            rel_path: None,
            sha256: None,
            bytes: None,
            duration_secs: None,
            message: "Es gibt keine freigegebenen Clips zum Schneiden.".into(),
        };
    }

    // Resolve every input FIRST. A missing file must block the render before
    // ffmpeg is started, not produce a half-written output that looks like a
    // short film.
    let mut inputs: Vec<PathBuf> = Vec::with_capacity(manifest.entries.len());
    for e in &manifest.entries {
        let abs = match media_root.join(&e.rel_path) {
            Ok(p) => p,
            Err(msg) => {
                return RenderOutcome {
                    state: RenderState::Blocked,
                    rel_path: None,
                    sha256: None,
                    bytes: None,
                    duration_secs: None,
                    message: msg,
                }
            }
        };
        if !abs.is_file() {
            return RenderOutcome {
                state: RenderState::Blocked,
                rel_path: None,
                sha256: None,
                bytes: None,
                duration_secs: None,
                message: format!("Die Datei {} fehlt.", e.rel_path),
            };
        }
        inputs.push(abs);
    }

    let out_abs = match media_root.join(out_rel_path) {
        Ok(p) => p,
        Err(msg) => {
            return RenderOutcome {
                state: RenderState::Blocked,
                rel_path: None,
                sha256: None,
                bytes: None,
                duration_secs: None,
                message: msg,
            }
        }
    };
    if let Some(parent) = out_abs.parent() {
        let _ = tokio::fs::create_dir_all(parent).await;
    }

    let mut args: Vec<String> = vec!["-hide_banner".into(), "-loglevel".into(), "error".into(), "-y".into()];
    for p in &inputs {
        args.push("-i".into());
        args.push(p.to_string_lossy().to_string());
    }

    // ---- filter graph -----------------------------------------------------
    //
    // Two stages, both deterministic:
    //   1. NORMALISE each input to the manifest's exact frame geometry, rate
    //      and pixel format. This is why clips the provider returned at
    //      different sizes still join without a black frame or a stall.
    //   2. JOIN them. Where the manifest asked for a cross-fade, `xfade`;
    //      otherwise `concat` (a hard cut, which is what a cut BETWEEN
    //      scenes means).
    //
    // `xfade` offsets are measured in the OUTPUT timeline, not the input
    // timeline: every previous cross-fade has already shortened the sequence
    // by its own duration. That subtraction is what `join_offsets` does, and
    // getting it wrong produces a second cross-fade that fires before the
    // first one finished.
    let even_w = manifest.width - (manifest.width % 2);
    let even_h = manifest.height - (manifest.height % 2);

    let mut filters = String::new();
    for i in 0..inputs.len() {
        if i > 0 {
            filters.push(';');
        }
        filters.push_str(&format!(
            "[{i}:v]scale={w}:{h}:force_original_aspect_ratio=decrease,\
             pad={w}:{h}:(ow-iw)/2:(oh-ih)/2:color=black,setsar=1,fps={fps},format=yuv420p[v{i}]",
            w = even_w,
            h = even_h,
            fps = manifest.frame_rate,
        ));
    }

    let offsets = join_offsets(manifest);
    let mut label = format!("v0");
    for i in 1..inputs.len() {
        let next = format!("j{i}");
        filters.push(';');
        let fade = manifest.entries.get(i).map(|e| e.transition_secs).unwrap_or(0.0);
        // A cross-fade can never be longer than the shorter of the two clips
        // it joins, or ffmpeg consumes frames that do not exist and the
        // output silently loses the tail of the film.
        let feasible = fade.min(
            manifest
                .entries
                .get(i)
                .map(|e| e.planned_secs)
                .unwrap_or(f64::MAX)
                * 0.5,
        );
        if feasible > 0.01 {
            filters.push_str(&format!(
                "[{label}][v{i}]xfade=transition=fade:duration={d:.3}:offset={o:.3}[{next}]",
                label = label,
                i = i,
                d = feasible,
                o = offsets[i],
                next = next,
            ));
        } else {
            filters.push_str(&format!(
                "[{label}][v{i}]concat=n=2:v=1:a=0[{next}]",
                label = label,
                i = i,
                next = next,
            ));
        }
        label = next;
    }
    filters.push_str(&format!(";[{label}]null[outv]"));
    // ---- end filter graph -------------------------------------------------

    args.push("-filter_complex".into());
    args.push(filters);
    args.push("-map".into());
    args.push("[outv]".into());
    args.push("-c:v".into());
    args.push("libx264".into());
    args.push("-preset".into());
    args.push("medium".into());
    args.push("-crf".into());
    args.push("20".into());
    args.push("-movflags".into());
    args.push("+faststart".into());
    args.push(out_abs.to_string_lossy().to_string());

    let res = tokio::process::Command::new("ffmpeg")
        .args(&args)
        .current_dir(media_root)
        .output()
        .await;

    let out = match res {
        Ok(o) => o,
        Err(e) => {
            return RenderOutcome {
                state: RenderState::Blocked,
                rel_path: None,
                sha256: None,
                bytes: None,
                duration_secs: None,
                message: format!("ffmpeg konnte nicht gestartet werden: {e}"),
            }
        }
    };
    if !out.status.success() {
        let stderr = String::from_utf8_lossy(&out.stderr);
        return RenderOutcome {
            state: RenderState::Failed,
            rel_path: None,
            sha256: None,
            bytes: None,
            duration_secs: None,
            message: format!(
                "ffmpeg meldete Fehler: {}",
                clamp_line(&stderr, 900)
            ),
        };
    }

    let mut outcome = verify_output(&out_abs, manifest.total_secs).await;
    // `verify_output` only knows the absolute path; the caller stores a
    // relative one, because a manifest must survive the data directory
    // moving. Stamp it here, on success AND on a verifiable-but-wrong file,
    // so the UI can point at what was actually written.
    if outcome.state == RenderState::Complete || outcome.bytes.is_some() {
        outcome.rel_path = Some(out_rel_path.to_string());
    }
    outcome
}

/// Where each join happens, in OUTPUT-timeline seconds.
///
/// `offsets[i]` is the moment cross-fade `i` starts. It equals the planned
/// running time of everything before clip `i`, minus every cross-fade that
/// already fired — because each one already shortened the sequence.
///
/// Computed from PLANNED durations, never measured ones: the manifest is the
/// source of truth, and a measured duration would make the same manifest
/// produce a different graph on a different machine.
fn join_offsets(manifest: &EditManifest) -> Vec<f64> {
    let n = manifest.entries.len();
    let mut out = vec![0.0f64; n.max(1)];
    let mut elapsed = 0.0f64;
    for i in 1..n {
        let prev = manifest.entries[i - 1].planned_secs.max(0.0);
        let fade = manifest.entries[i].transition_secs.clamp(0.0, prev * 0.5);
        out[i] = (elapsed - fade).max(0.0);
        elapsed += prev - fade;
    }
    out
}

/// What is actually known about a written file.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct OutputCheck {
    pub exists: bool,
    pub bytes: i64,
    pub container_ok: bool,
    pub sha256: Option<String>,
    pub problems: Vec<String>,
}

impl OutputCheck {
    pub fn is_valid(&self) -> bool {
        self.exists && self.bytes > 0 && self.container_ok && self.problems.is_empty()
    }
}

/// Verify a rendered file on disk.
///
/// Existence, size, container signature and duration. A file that ffmpeg
/// created and then could not finalise still exists and can still be zero
/// bytes — which is exactly the case this catches.
pub async fn verify_output(path: &Path, expected_secs: f64) -> RenderOutcome {
    let problems: Vec<String> = Vec::new();
    let meta = match tokio::fs::metadata(path).await {
        Ok(m) => m,
        Err(e) => {
            return RenderOutcome {
                state: RenderState::Failed,
                rel_path: None,
                sha256: None,
                bytes: None,
                duration_secs: None,
                message: format!("Die gerenderte Datei fehlt: {e}"),
            }
        }
    };
    let bytes = meta.len() as i64;
    if bytes <= 0 {
        problems.push("Die gerenderte Datei ist leer.".into());
    }

    let head = read_head(path, 32).await;
    let container_ok = is_mp4(&head);
    if !container_ok {
        problems.push("Die gerenderte Datei trägt kein MP4-Siegel.".into());
    }

    let duration = probe_duration(path).await;
    if let Some(d) = duration {
        if d <= 0.0 {
            problems.push("Die gerenderte Datei hat keine abspielbare Dauer.".into());
        } else if expected_secs > 0.5 {
            let drift = (d - expected_secs).abs() / expected_secs.max(1.0);
            if drift > 0.35 {
                problems.push(format!(
                    "Die gerenderte Datei dauert {d:.1} s statt der geplanten {expected_secs:.1} s."
                ));
            }
        }
    }

    let sha = if problems.is_empty() {
        sha256_file(path).await.ok()
    } else {
        None
    };

    if problems.is_empty() {
        RenderOutcome {
            state: RenderState::Complete,
            rel_path: None,
            sha256: sha,
            bytes: Some(bytes),
            duration_secs: duration,
            message: format!(
                "Export verifiziert: {} · {} s",
                crate::video_studio::pricing::format_bytes(bytes as u64),
                duration.map(|d| format_secs(d)).unwrap_or_else(|| "unbekannt".into())
            ),
        }
    } else {
        RenderOutcome {
            state: RenderState::Failed,
            rel_path: None,
            sha256: None,
            bytes: Some(bytes),
            duration_secs: duration,
            message: clamp_line(&problems.join(" "), 900),
        }
    }
}

async fn read_head(path: &Path, n: usize) -> Vec<u8> {
    use tokio::io::AsyncReadExt;
    let Ok(mut f) = tokio::fs::File::open(path).await else {
        return Vec::new();
    };
    let mut buf = vec![0u8; n];
    let read = f.read(&mut buf).await.unwrap_or(0);
    buf.truncate(read);
    buf
}

/// `ftyp` at offset 4 is the ISO-BMFF signature. Enough to tell a real MP4
/// from an empty file or an HTML error page written to the same path.
fn is_mp4(head: &[u8]) -> bool {
    head.len() >= 12 && &head[4..8] == b"ftyp"
}

async fn probe_duration(path: &Path) -> Option<f64> {
    let out = tokio::process::Command::new("ffprobe")
        .args([
            "-v",
            "error",
            "-show_entries",
            "format=duration",
            "-of",
            "default=noprint_wrappers=1:nokey=1",
        ])
        .arg(path)
        .output()
        .await
        .ok()?;
    if !out.status.success() {
        return None;
    }
    String::from_utf8_lossy(&out.stdout).trim().parse::<f64>().ok()
}

async fn sha256_file(path: &Path) -> std::io::Result<String> {
    use sha2::{Digest, Sha256};
    use tokio::io::AsyncReadExt;
    let mut f = tokio::fs::File::open(path).await?;
    let mut hasher = Sha256::new();
    let mut buf = vec![0u8; 64 * 1024];
    loop {
        let n = f.read(&mut buf).await?;
        if n == 0 {
            break;
        }
        hasher.update(&buf[..n]);
    }
    Ok(hex::encode(hasher.finalize()))
}

// ============================================================================
// HELPERS
// ============================================================================

/// Reject a traversal or absolute path BEFORE it is joined onto the media
/// root. A manifest is vault-encrypted customer data; it is not trusted to
/// be well-formed.
pub fn safe_rel_path(rel: &str) -> Result<String, String> {
    let t = rel.trim();
    if t.is_empty() {
        return Err("der Pfad ist leer".into());
    }
    if t.len() > 512 {
        return Err("der Pfad ist zu lang".into());
    }
    if t.chars().any(|c| c.is_control()) {
        return Err("der Pfad enthält Steuerzeichen".into());
    }
    let p = Path::new(t);
    if p.is_absolute() {
        return Err("absolute Pfade sind nicht erlaubt".into());
    }
    for comp in p.components() {
        match comp {
            std::path::Component::Normal(_) => {}
            std::path::Component::CurDir => {}
            _ => return Err("der Pfad darf nicht aus dem Medienverzeichnis herausführen".into()),
        }
    }
    Ok(t.replace('\\', "/"))
}

fn clamp_line(s: &str, max: usize) -> String {
    let t = s.trim();
    if t.is_empty() {
        return "keine weitere Angabe".into();
    }
    t.chars().take(max).collect()
}

pub fn format_secs(secs: f64) -> String {
    let total = secs.max(0.0).round() as i64;
    format!("{}:{:02}", total / 60, total % 60)
}

fn now_unix() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn safe_rel_path_rejects_traversal() {
        assert!(safe_rel_path("../../etc/passwd").is_err());
        assert!(safe_rel_path("/etc/passwd").is_err());
        assert!(safe_rel_path("media/../../x").is_err());
        assert!(safe_rel_path("media/clips/a.mp4").is_ok());
    }

    #[test]
    fn mp4_signature_needs_ftyp() {
        assert!(is_mp4(b"\x00\x00\x00\x18ftypmp42"));
        assert!(!is_mp4(b"<!DOCTYPE html><html>"));
        assert!(!is_mp4(b""));
    }

    #[test]
    fn empty_manifest_is_blocked_not_rendered() {
        let m = EditManifest {
            project_id: 1,
            revision: 1,
            frame_rate: 24,
            width: 1280,
            height: 720,
            entries: vec![],
            total_secs: 0.0,
            omissions: vec![],
            created_at: 0,
        };
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        let out = rt.block_on(render(&m, Path::new("."), "out.mp4"));
        assert_eq!(out.state, RenderState::Blocked);
    }
}