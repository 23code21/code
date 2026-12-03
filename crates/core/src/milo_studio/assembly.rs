// Milo — Local-first coding agent.
// Copyright (c) Milo. All rights reserved.
//
// ============================================================================
// MILO STUDIOS — ASSEMBLY AND DELIVERY
// ============================================================================
//
// A folder of generated clips is not a film. This module turns approved
// assets into a timeline, renders it, and then CHECKS the file that came
// out.
//
// THE FOUR SEPARATIONS
// --------------------
//
//   1. MANIFEST vs RENDER. `EditManifest` is the source of truth and is
//      written BEFORE any encoder runs. A render that fails leaves the
//      manifest intact and the production resumable; a production whose
//      only record of its cut is a half-written MP4 has no cut.
//
//   2. PROBE vs CLAIM. Every duration, every pixel dimension and every
//      audio flag in the manifest is MEASURED with ffprobe, never taken
//      from what was requested. A clip the provider rendered for 7.4 s is
//      7.4 s in the cut.
//
//   3. RENDER vs VERIFY. `render()` returns success or a typed failure.
//      `verify()` is a separate call that re-reads the produced file. A
//      render is never reported as delivered on the strength of the
//      encoder's exit code alone — an encoder that exits 0 having written
//      an empty file is a real and observed failure mode.
//
//   4. AVAILABLE vs PRESENT. If ffmpeg is not on this machine the studio
//      says so, produces the manifest anyway, and leaves the production
//      in `Assembling`. It does not claim a film it did not render.
//
// WHY NORMALISE-THEN-CONCAT AND NOT ONE FILTER GRAPH
// --------------------------------------------------
// A 200-clip filter graph is one command line of hundreds of kilobytes,
// hits the platform's argument limit, and fails as a whole when one input
// has a different sample rate. Per-clip normalisation into a scratch
// directory plus a stream-copy concat is more invocations, but each one is
// small, each failure names the clip that caused it, and the final concat
// costs no re-encode.

use serde::{Deserialize, Serialize};
use std::path::{Path, PathBuf};
use std::time::Duration;

use crate::milo_studio::domain::*;

// ============================================================================
// BOUNDS
// ============================================================================

/// Seconds one `ffprobe` call may take.
pub const PROBE_TIMEOUT_SECS: u64 = 45;

/// Seconds one normalisation pass may take.
pub const NORMALISE_TIMEOUT_SECS: u64 = 300;

/// Seconds the final concat may take.
pub const CONCAT_TIMEOUT_SECS: u64 = 900;

/// Bytes of a tool's stderr kept for the error message. Enough to see the
/// actual failure, small enough that a chatty encoder cannot fill a log.
pub const MAX_TOOL_ERR_BYTES: usize = 4_096;

/// Largest file the studio will produce, bytes. A guard against a runaway
/// concat, not a quality target.
pub const MAX_RENDER_BYTES: u64 = 4 * 1024 * 1024 * 1024;

/// Absolute tolerance between the expected and the probed duration, in
/// seconds, plus a relative term.
///
/// A single dropped frame is 0.04 s at 24 fps; anything beyond that is a
/// real difference. Tolerance exists so that codec frame quantisation does
/// not report a correct render as broken.
pub fn duration_tolerance(expected: f64, _actual: f64) -> f64 {
    0.5 + expected * 0.02
}

// ============================================================================
// TOOL LOCATIONS
// ============================================================================

/// Locate `ffmpeg`.
///
/// `CODE_FFMPEG` wins when set, so an operator with the binaries somewhere
/// unusual is not forced to edit PATH. Otherwise PATH is consulted. A
/// missing binary is `None`, never a panic and never a guess.
pub fn find_ffmpeg() -> Option<PathBuf> {
    find_tool("CODE_FFMPEG", "ffmpeg")
}

/// Locate `ffprobe`.
pub fn find_ffprobe() -> Option<PathBuf> {
    find_tool("CODE_FFPROBE", "ffprobe")
}

fn find_tool(env_var: &str, name: &str) -> Option<PathBuf> {
    if let Ok(v) = std::env::var(env_var) {
        let p = PathBuf::from(v.trim());
        if p.is_file() {
            return Some(p);
        }
    }
    let path = std::env::var_os("PATH")?;
    for dir in std::env::split_paths(&path) {
        if dir.as_os_str().is_empty() {
            continue;
        }
        let candidate = dir.join(format!("{name}.exe"));
        if candidate.is_file() {
            return Some(candidate);
        }
        let candidate = dir.join(name);
        if candidate.is_file() {
            return Some(candidate);
        }
    }
    None
}

/// Whether this machine can render and verify a film.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Toolchain {
    pub ffmpeg: Option<String>,
    pub ffprobe: Option<String>,
}

impl Toolchain {
    pub fn detect() -> Self {
        Self {
            ffmpeg: find_ffmpeg().map(|p| p.display().to_string()),
            ffprobe: find_ffprobe().map(|p| p.display().to_string()),
        }
    }

    /// Rendering needs both: ffmpeg to write and ffprobe to check.
    pub fn can_render(&self) -> bool {
        self.ffmpeg.is_some() && self.ffprobe.is_some()
    }

    /// One sentence explaining what is missing, or `None`.
    pub fn missing_reason(&self) -> Option<String> {
        match (&self.ffmpeg, &self.ffprobe) {
            (Some(_), Some(_)) => None,
            (None, None) => Some(
                "Neither ffmpeg nor ffprobe is on the path on this machine. \
                 The edit list and the settings are ready, but the film cannot be rendered. \
                 Point CODE_FFMPEG and CODE_FFPROBE at the programs or add ffmpeg \
                 to the path."
                    .into(),
            ),
            (None, Some(_)) => {
                Some("ffmpeg is missing from the path; without it no film can be rendered.".into())
            }
            (Some(_), None) => Some(
                "ffprobe is missing from the path. Without the check no film is reported as \
                 delivered, because the finished file could not be verified."
                    .into(),
            ),
        }
    }
}

// ============================================================================
// PROBE
// ============================================================================

/// What `ffprobe` measured about one file.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct MediaProbe {
    pub duration_secs: f64,
    pub width: u32,
    pub height: u32,
    pub fps: f64,
    pub has_video: bool,
    pub has_audio: bool,
    pub video_codec: String,
    pub audio_codec: String,
    pub byte_size: u64,
}

impl MediaProbe {
    pub fn is_playable(&self) -> bool {
        self.has_video && self.duration_secs > 0.0 && self.byte_size > 0
    }
}

/// Measure one media file.
pub async fn probe(path: &Path) -> Result<MediaProbe, AssembleError> {
    let ffprobe =
        find_ffprobe().ok_or_else(|| AssembleError::ToolMissing("ffprobe".to_string()))?;

    let meta = tokio::fs::metadata(path)
        .await
        .map_err(|e| AssembleError::Unreadable(format!("{}: {e}", path.display())))?;
    if !meta.is_file() {
        return Err(AssembleError::Unreadable(format!(
            "{} is not a file",
            path.display()
        )));
    }
    if meta.len() == 0 {
        return Err(AssembleError::Unreadable(format!(
            "{} is empty (0 bytes)",
            path.display()
        )));
    }

    let out = run(
        &ffprobe,
        vec![
            "-v".into(),
            "error".into(),
            "-print_format".into(),
            "json".into(),
            "-show_format".into(),
            "-show_streams".into(),
            path.display().to_string(),
        ],
        PROBE_TIMEOUT_SECS,
    )
    .await?;

    let doc: ProbeJson = serde_json::from_str(&out.stdout)
        .map_err(|e| AssembleError::Tool(format!("the ffprobe output is not readable: {e}")))?;

    let mut probe = MediaProbe {
        duration_secs: doc
            .format
            .as_ref()
            .and_then(|f| f.duration.as_deref())
            .and_then(|d| d.parse::<f64>().ok())
            .unwrap_or(0.0),
        width: 0,
        height: 0,
        fps: 0.0,
        has_video: false,
        has_audio: false,
        video_codec: String::new(),
        audio_codec: String::new(),
        byte_size: meta.len(),
    };

    for s in &doc.streams {
        match s.codec_type.as_deref() {
            Some("video") => {
                probe.has_video = true;
                probe.width = s.width.unwrap_or(0);
                probe.height = s.height.unwrap_or(0);
                probe.video_codec = s.codec_name.clone().unwrap_or_default();
                if let Some(r) = s.avg_frame_rate.as_deref() {
                    probe.fps = parse_fraction(r);
                }
                if probe.fps <= 0.0 {
                    if let Some(r) = s.r_frame_rate.as_deref() {
                        probe.fps = parse_fraction(r);
                    }
                }
            }
            Some("audio") => {
                probe.has_audio = true;
                probe.audio_codec = s.codec_name.clone().unwrap_or_default();
            }
            _ => {}
        }
    }

    if probe.duration_secs <= 0.0 {
        // Fall back to the video stream's own duration. Some muxers put
        // the duration only there.
        if let Some(d) = doc
            .streams
            .iter()
            .find_map(|s| s.duration.as_deref().and_then(|v| v.parse::<f64>().ok()))
        {
            probe.duration_secs = d;
        }
    }

    if !probe.is_playable() {
        return Err(AssembleError::Unplayable(format!(
            "{}: no playable video track (duration {:.3} s, {} bytes)",
            path.display(),
            probe.duration_secs,
            probe.byte_size
        )));
    }
    Ok(probe)
}

#[derive(Debug, Deserialize)]
struct ProbeJson {
    #[serde(default)]
    streams: Vec<ProbeStream>,
    #[serde(default)]
    format: Option<ProbeFormat>,
}

#[derive(Debug, Deserialize)]
struct ProbeStream {
    #[serde(default)]
    codec_type: Option<String>,
    #[serde(default)]
    codec_name: Option<String>,
    #[serde(default)]
    width: Option<u32>,
    #[serde(default)]
    height: Option<u32>,
    #[serde(default)]
    avg_frame_rate: Option<String>,
    #[serde(default)]
    r_frame_rate: Option<String>,
    #[serde(default)]
    duration: Option<String>,
}

#[derive(Debug, Deserialize)]
struct ProbeFormat {
    #[serde(default)]
    duration: Option<String>,
}

fn parse_fraction(raw: &str) -> f64 {
    let mut parts = raw.split('/');
    let num: f64 = parts.next().and_then(|v| v.parse().ok()).unwrap_or(0.0);
    let den: f64 = parts.next().and_then(|v| v.parse().ok()).unwrap_or(0.0);
    if den.abs() < f64::EPSILON {
        return 0.0;
    }
    num / den
}

// ============================================================================
// ERRORS
// ============================================================================

/// Why the film could not be assembled or delivered.
///
/// Every variant carries a sentence the UI shows unchanged. There is no
/// "render failed" without a reason attached.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum AssembleError {
    /// The binary is not on this machine.
    ToolMissing(String),
    /// The tool ran and failed. Carries its own stderr, truncated.
    Tool(String),
    /// A file could not be read or is empty.
    Unreadable(String),
    /// A file exists and decodes but has no usable video track.
    Unplayable(String),
    /// The manifest cannot be rendered as written.
    InvalidManifest(String),
    /// The output file did not survive verification.
    Verification(String),
    /// A filesystem operation failed.
    Io(String),
}

impl AssembleError {
    pub fn code(&self) -> &'static str {
        match self {
            Self::ToolMissing(_) => "tool_missing",
            Self::Tool(_) => "tool_failed",
            Self::Unreadable(_) => "unreadable",
            Self::Unplayable(_) => "unplayable",
            Self::InvalidManifest(_) => "invalid_manifest",
            Self::Verification(_) => "verification",
            Self::Io(_) => "io",
        }
    }

    pub fn message(&self) -> String {
        match self {
            Self::ToolMissing(t) => {
                format!("{t} is not installed on this machine.")
            }
            Self::Tool(m) => m.clone(),
            Self::Unreadable(m) => m.clone(),
            Self::Unplayable(m) => m.clone(),
            Self::InvalidManifest(m) => m.clone(),
            Self::Verification(m) => m.clone(),
            Self::Io(m) => format!("filesystem error: {m}"),
        }
    }
}

impl std::fmt::Display for AssembleError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}", self.message())
    }
}

// ============================================================================
// MANIFEST
// ============================================================================

/// Build the cut from approved shots.
///
/// `media_root` is Milo's media directory; `rel_path` values in the
/// manifest are resolved against it and nowhere else, so a compromised
/// manifest cannot point the renderer at an arbitrary file on the machine.
///
/// Order is scene order then shot order — which is the order the director
/// wrote them in and therefore the only order that tells the story.
///
/// Every clip is PROBED before it enters the manifest. A clip that does not
/// decode is reported and skipped; the film is assembled from what is real
/// and the omission is visible in the manifest, never silent.
pub async fn build_manifest(
    project_title: &str,
    aspect_ratio: &str,
    bible_version: u32,
    _scenes: &[PlannedScene],
    shots: &[StudioShotLike],
    media_root: &Path,
) -> Result<(EditManifest, Vec<String>), AssembleError> {
    let mut manifest = EditManifest::new(project_title, aspect_ratio);
    manifest.bible_version = bible_version;
    manifest.created_at = now_unix();

    let mut warnings: Vec<String> = Vec::new();

    let mut order = 0usize;
    for shot in shots {
        if shot.state != ShotState::Approved {
            continue;
        }
        let Some(asset_rel) = shot.asset_rel_path.as_deref() else {
            warnings.push(format!(
                "{} is approved, but has no file - taken out of the edit.",
                shot.shot_key
            ));
            continue;
        };
        let abs = resolve_media_path(media_root, asset_rel)?;
        let measured = match probe(&abs).await {
            Ok(p) => p,
            Err(e) => {
                warnings.push(format!("{} could not be checked ({}).", shot.shot_key, e));
                continue;
            }
        };
        if measured.byte_size > crate::video_studio::media::MAX_ASSET_BYTES {
            warnings.push(format!(
                "{} exceeds the maximum stored media size and was left out.",
                shot.shot_key
            ));
            continue;
        }

        manifest.clips.push(ManifestClip {
            order,
            shot_key: shot.shot_key.clone(),
            scene_key: shot.scene_key.clone(),
            asset_id: shot.asset_id.unwrap_or_default(),
            rel_path: asset_rel.to_string(),
            sha256: shot.sha256.clone(),
            // MEASURED, not requested.
            duration_secs: round3(measured.duration_secs),
            has_audio: measured.has_audio,
            transition_in: "cut".to_string(),
        });
        order += 1;
    }

    if manifest.clips.is_empty() {
        return Err(AssembleError::InvalidManifest(
            "No approved shot has a readable file. There is nothing to cut.".into(),
        ));
    }

    // A dissolve between two clips whose audio layouts differ produces a
    // file that plays with a glitch. The studio ships cuts only; a dissolve
    // is a deliberate act, not a default.
    manifest.recompute();
    Ok((manifest, warnings))
}

/// The minimum a shot must expose to be placed in a cut.
///
/// A trait rather than the concrete `StudioShot` so this module has no
/// dependency on the store and can be reasoned about — and tested — on its
/// own.
#[derive(Debug, Clone)]
pub struct StudioShotLike {
    pub shot_key: String,
    pub scene_key: String,
    pub state: ShotState,
    pub asset_id: Option<i64>,
    pub asset_rel_path: Option<String>,
    pub sha256: String,
}

/// Resolve a manifest path inside the media root and refuse to escape it.
///
/// `..` segments and absolute paths are rejected outright rather than
/// canonicalised, because the manifest is written by this module and
/// anything else in it is either a bug or an attack.
pub fn resolve_media_path(media_root: &Path, rel_path: &str) -> Result<PathBuf, AssembleError> {
    let rel = rel_path.replace('\\', "/");
    if rel.is_empty() || rel.starts_with('/') || rel.contains(':') {
        return Err(AssembleError::Unreadable(format!(
            "invalid media path: {rel_path}"
        )));
    }
    if rel.split('/').any(|seg| seg == ".." || seg.is_empty()) {
        return Err(AssembleError::Unreadable(format!(
            "the media path leaves the media directory: {rel_path}"
        )));
    }
    let mut p = media_root.to_path_buf();
    for seg in rel.split('/') {
        p.push(seg);
    }
    Ok(p)
}

// ============================================================================
// RENDER
// ============================================================================

/// What came out of the renderer.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct RenderOutcome {
    /// The file, if one was written.
    pub path: Option<String>,
    pub verified: bool,
    /// Probed facts about the delivered file. `None` when nothing was
    /// written or nothing could be measured.
    pub probe: Option<MediaProbe>,
    /// Seconds the renderer needed.
    pub elapsed_secs: f64,
    /// Anything the user should know that is not a failure.
    pub notes: Vec<String>,
    /// Set when the file exists but did not pass verification.
    pub verification_failure: Option<String>,
}

impl RenderOutcome {
    pub fn is_delivered(&self) -> bool {
        self.verified && self.path.is_some()
    }
}

/// Render the manifest to `out_path`.
///
/// The function is deterministic with respect to its inputs: same
/// manifest, same assets, same encoder version, same bytes. It is NOT
/// destructive — `out_path` is written to a temporary sibling first and
/// only moved into place after verification, so a failed render cannot
/// destroy a previously delivered film.
pub async fn render(
    manifest: &EditManifest,
    media_root: &Path,
    out_path: &Path,
    scratch_dir: &Path,
) -> Result<RenderOutcome, AssembleError> {
    let started = std::time::Instant::now();
    let ffmpeg = find_ffmpeg().ok_or_else(|| AssembleError::ToolMissing("ffmpeg".to_string()))?;
    find_ffprobe().ok_or_else(|| AssembleError::ToolMissing("ffprobe".to_string()))?;

    if manifest.clips.is_empty() {
        return Err(AssembleError::InvalidManifest(
            "The edit list contains no clips.".into(),
        ));
    }

    let notes: Vec<String> = Vec::new();
    if let Some(parent) = out_path.parent() {
        tokio::fs::create_dir_all(parent)
            .await
            .map_err(|e| AssembleError::Io(format!("{}: {e}", parent.display())))?;
    }
    tokio::fs::create_dir_all(scratch_dir)
        .await
        .map_err(|e| AssembleError::Io(format!("{}: {e}", scratch_dir.display())))?;

    // --- 1. normalise every clip ---------------------------------------
    let mut normalised: Vec<PathBuf> = Vec::with_capacity(manifest.clips.len());
    for (i, clip) in manifest.clips.iter().enumerate() {
        let src = resolve_media_path(media_root, &clip.rel_path)?;
        let dst = scratch_dir.join(format!("part_{i:04}.mp4"));
        normalise_one(
            &ffmpeg,
            &src,
            &dst,
            manifest.width,
            manifest.height,
            manifest.fps,
            clip.duration_secs,
            clip.has_audio,
        )
        .await?;
        normalised.push(dst);
    }

    // --- 2. concat ------------------------------------------------------
    let list_path = scratch_dir.join("concat.txt");
    let mut list = String::new();
    for part in &normalised {
        // The concat demuxer reads a TEXT list, so a path containing a
        // quote or a backslash has to be escaped rather than trusted.
        // Forward slashes keep Windows paths out of the reader's backslash
        // escaping rules entirely; ffmpeg accepts them on every platform.
        let printable = part.display().to_string().replace('\\', "/");
        list.push_str(&format!("file '{}'\n", concat_escape(&printable)));
    }
    tokio::fs::write(&list_path, list.as_bytes())
        .await
        .map_err(|e| AssembleError::Io(format!("{}: {e}", list_path.display())))?;

    let tmp_out = out_path.with_extension("partial.mp4");
    let _ = tokio::fs::remove_file(&tmp_out).await;

    run(
        &ffmpeg,
        vec![
            "-hide_banner".into(),
            "-nostdin".into(),
            "-y".into(),
            "-f".into(),
            "concat".into(),
            "-safe".into(),
            "0".into(),
            "-i".into(),
            list_path.display().to_string(),
            "-c".into(),
            "copy".into(),
            "-movflags".into(),
            "+faststart".into(),
            tmp_out.display().to_string(),
        ],
        CONCAT_TIMEOUT_SECS,
    )
    .await?;

    // --- 3. verify BEFORE publishing -----------------------------------
    let outcome = match probe(&tmp_out).await {
        Ok(p) => {
            if !p.is_playable() {
                let _ = tokio::fs::remove_file(&tmp_out).await;
                return Err(AssembleError::Verification(format!(
                    "The rendered file contains no playable frame (video: {}, {:.2} s, {} bytes).",
                    p.has_video, p.duration_secs, p.byte_size
                )));
            }
            // Checked before the file is published. Doing it after a rename
            // would leave an over-limit film on disk while the caller records
            // the export as failed - the file and the record would disagree.
            if p.byte_size > MAX_RENDER_BYTES {
                let _ = tokio::fs::remove_file(&tmp_out).await;
                return Err(AssembleError::Verification(format!(
                    "The finished file is {} MB and exceeds the upper limit.",
                    p.byte_size / (1024 * 1024)
                )));
            }
            let expected: f64 = manifest.clips.iter().map(|c| c.duration_secs).sum();
            let delta = (p.duration_secs - expected).abs();
            let tol = duration_tolerance(expected, p.duration_secs);
            let got = p.duration_secs;
            if delta > tol {
                // Do not keep a file that failed its own length check: a
                // leftover `.partial.mp4` next to the finished film is an
                // invitation to play the wrong one.
                let _ = tokio::fs::remove_file(&tmp_out).await;
                RenderOutcome {
                    // No file was published, so there is no path to report.
                    // `Some(out_path)` here made `render_path` name a file
                    // that had just been deleted.
                    path: None,
                    verified: false,
                    probe: Some(p),
                    elapsed_secs: round3(started.elapsed().as_secs_f64()),
                    notes,
                    verification_failure: Some(format!(
                        "The rendered file is {} s long, {} s were expected (± {:.2} s).",
                        round3(got),
                        round3(expected),
                        tol
                    )),
                }
            } else {
                tokio::fs::rename(&tmp_out, out_path)
                    .await
                    .map_err(|e| AssembleError::Io(format!("{}: {e}", out_path.display())))?;
                RenderOutcome {
                    path: Some(out_path.display().to_string()),
                    verified: true,
                    probe: Some(p),
                    elapsed_secs: round3(started.elapsed().as_secs_f64()),
                    notes,
                    verification_failure: None,
                }
            }
        }
        Err(e) => {
            let _ = tokio::fs::remove_file(&tmp_out).await;
            return Err(e);
        }
    };

    // The scratch directory is disposable by construction. Best-effort
    // cleanup: a leftover part file must not fail a successful delivery.
    let _ = tokio::fs::remove_dir_all(scratch_dir).await;

    Ok(outcome)
}

/// Normalise one clip to the manifest's geometry, frame rate and audio
/// layout.
///
/// `scale` + `pad` rather than a bare `scale`: the provider's output
/// dimensions are not guaranteed to match the requested aspect ratio
/// exactly, and the concat demuxer cannot join streams of differing sizes.
/// Padding to a constant frame also removes a class of "video dimension
/// mismatch" failures that would otherwise surface only at the concat.
async fn normalise_one(
    ffmpeg: &Path,
    src: &Path,
    dst: &Path,
    width: u32,
    height: u32,
    fps: u32,
    duration: f64,
    has_audio: bool,
) -> Result<(), AssembleError> {
    let vf = format!(
        "scale={width}:{height}:force_original_aspect_ratio=decrease,\
         pad={width}:{height}:(ow-iw)/2:(oh-ih)/2:color=black,\
         fps={fps},setsar=1,format=yuv420p"
    );
    let _ = tokio::fs::remove_file(dst).await;

    let mut args: Vec<String> = vec![
        "-hide_banner".into(),
        "-nostdin".into(),
        "-y".into(),
        "-i".into(),
        src.display().to_string(),
    ];

    if has_audio {
        args.extend([
            "-map".into(),
            "0:v:0".into(),
            "-map".into(),
            "0:a:0".into(),
            // `apad` + `-shortest` gives the clip an audio stream of the
            // same length as its picture, so a slightly short track does
            // not shift every later clip's audio.
            "-af".into(),
            "aresample=async=1:first_pts=0,apad".into(),
        ]);
    } else {
        // A clip without audio cannot be made uniform by `-af`: there is no
        // stream to filter, and ffmpeg would fail with "does not contain any
        // stream". A generated silent input supplies the track the concat
        // demuxer needs instead.
        args.extend([
            "-f".into(),
            "lavfi".into(),
            "-i".into(),
            "anullsrc=channel_layout=stereo:sample_rate=48000".into(),
            "-map".into(),
            "0:v:0".into(),
            "-map".into(),
            "1:a:0".into(),
        ]);
    }

    args.extend([
        "-t".into(),
        format!("{:.3}", duration.max(0.1)),
        "-vf".into(),
        vf,
        "-c:v".into(),
        "libx264".into(),
        "-preset".into(),
        "veryfast".into(),
        "-crf".into(),
        "20".into(),
        "-c:a".into(),
        "aac".into(),
        "-ar".into(),
        "48000".into(),
        "-ac".into(),
        "2".into(),
        "-shortest".into(),
        "-movflags".into(),
        "+faststart".into(),
        dst.display().to_string(),
    ]);

    let out = run(ffmpeg, args, NORMALISE_TIMEOUT_SECS).await?;

    let meta = tokio::fs::metadata(dst)
        .await
        .map_err(|e| AssembleError::Io(format!("{}: {e}", dst.display())))?;
    if meta.len() == 0 {
        // ffmpeg exited 0 and wrote nothing. Treated as a failure, not a
        // success, because that is what it is.
        return Err(AssembleError::Verification(format!(
            "ffmpeg reported success but wrote no file ({}). Output: {}",
            src.display(),
            clip_chars(out.stdout.trim(), 200)
        )));
    }
    Ok(())
}

// ============================================================================
// TOOL RUNNER
// ============================================================================

struct ToolOutput {
    stdout: String,
}

/// Run a media tool with a hard timeout and bounded output.
///
/// The arguments are passed as a vector, never through a shell, so a path
/// with a space, a quote or a semicolon in it is data and not syntax.
/// `kill_on_drop(true)` means a hung encoder dies with the future instead
/// of outliving the studio.
async fn run(
    bin: &Path,
    args: Vec<String>,
    timeout_secs: u64,
) -> Result<ToolOutput, AssembleError> {
    let mut cmd = crate::childproc::cmd_async(bin);
    cmd.args(&args)
        .stdin(std::process::Stdio::null())
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::piped())
        .kill_on_drop(true);

    #[cfg(windows)]
    {
        // Do not flash a console window for a headless encode on Windows.
        // `tokio::process::Command` carries its own `creation_flags`, so no
        // trait import is needed here.
        const CREATE_NO_WINDOW: u32 = 0x0800_0000;
        cmd.creation_flags(CREATE_NO_WINDOW);
    }

    let child = cmd
        .spawn()
        .map_err(|e| AssembleError::Tool(format!("{} could not be started: {e}", bin.display())))?;

    let wait =
        tokio::time::timeout(Duration::from_secs(timeout_secs), child.wait_with_output()).await;

    let output = match wait {
        Ok(Ok(o)) => o,
        Ok(Err(e)) => {
            return Err(AssembleError::Tool(format!(
                "{} could not be run: {e}",
                bin.display()
            )))
        }
        Err(_) => {
            return Err(AssembleError::Tool(format!(
                "{} did not respond after {} s and was terminated.",
                bin.display(),
                timeout_secs
            )))
        }
    };

    let stdout = String::from_utf8_lossy(&output.stdout).to_string();
    let stderr = String::from_utf8_lossy(&output.stderr).to_string();

    if !output.status.success() {
        return Err(AssembleError::Tool(format!(
            "{} was terminated with status {}: {}",
            bin.display(),
            output.status,
            clip_chars(&stderr, MAX_TOOL_ERR_BYTES)
        )));
    }
    // `stderr` is folded into the error message above on failure and is
    // diagnostic noise on success, so only stdout travels back.
    Ok(ToolOutput { stdout })
}

/// Escape a path for the ffmpeg concat demuxer's text list.
///
/// The format is `file '<path>'` with a backslash escape for a literal
/// single quote. Paths never go through a shell here, but the concat file
// is parsed by ffmpeg's own text reader, which does have quoting rules.
fn concat_escape(path: &str) -> String {
    path.replace('\'', r"'\''")
}

// ============================================================================
// SMALL HELPERS
// ============================================================================

fn round3(v: f64) -> f64 {
    (v * 1000.0).round() / 1000.0
}

fn clip_chars(input: &str, max: usize) -> String {
    crate::milo_studio::domain::clip_chars(input, max)
}

// ============================================================================
// TESTS
// ============================================================================
//
// The last mile. A render is DELIVERED when it verified and a file
// exists, and a file that did not pass its own length check is not kept
// at all - a leftover `.partial.mp4` next to the finished film is an
// invitation to play the wrong one.
//
// `resolve_media_path` is the boundary between a path the provider
// named and a path on this machine, so it is pinned here too.

#[cfg(test)]
mod tests {
    // Test code is allowed to unwrap and to panic: a failed
    // assertion IS the report. The production paths these
    // tests cover are the ones that must not.
    #![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
    use super::*;
    use std::path::PathBuf;

    fn outcome(verified: bool, path: Option<&str>) -> RenderOutcome {
        RenderOutcome {
            path: path.map(|p| p.to_string()),
            verified,
            probe: None,
            elapsed_secs: 1.0,
            notes: Vec::new(),
            verification_failure: None,
        }
    }

    #[test]
    fn the_length_tolerance_is_half_a_second_plus_two_percent() {
        // A short film is allowed a smaller absolute error, a long one a
        // larger share - but never less than half a second, because a
        // second of drift on a two-second clip is half the film.
        assert!((duration_tolerance(10.0, 10.0) - 0.7).abs() < 1e-9);
        assert!((duration_tolerance(60.0, 60.0) - 1.7).abs() < 1e-9);
        assert!((duration_tolerance(0.0, 0.0) - 0.5).abs() < 1e-9);
    }

    #[test]
    fn a_render_is_delivered_only_when_it_verified_and_a_file_exists() {
        assert!(outcome(true, Some("/tmp/film.mp4")).is_delivered());
        // The file is there but did not pass verification: not
        // delivered, and the reason is reported separately.
        assert!(!outcome(false, Some("/tmp/film.mp4")).is_delivered());
        // It verified but nothing was written: also not delivered.
        assert!(!outcome(true, None).is_delivered());
    }

    #[test]
    fn a_media_path_that_leaves_the_media_directory_is_refused() {
        let root = PathBuf::from("/tmp/media");
        // The ordinary case works.
        assert!(resolve_media_path(&root, "a/b.mp4").is_ok());
        // Everything that walks out of the root is refused.
        assert!(resolve_media_path(&root, "../secret.mp4").is_err());
        assert!(resolve_media_path(&root, "a/../../secret.mp4").is_err());
        assert!(resolve_media_path(&root, "/etc/passwd").is_err());
        assert!(resolve_media_path(&root, "C:/Windows/system32").is_err());
        assert!(resolve_media_path(&root, "").is_err());
        // An empty segment is refused too: `a//b` is a path with a hole
        // in it, and normalising it is how a traversal gets in.
        assert!(resolve_media_path(&root, "a//b.mp4").is_err());
    }
}
