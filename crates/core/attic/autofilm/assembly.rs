// Milo — Local-first coding agent.
// Copyright (c) Milo. All rights reserved.
//
// ============================================================================
// AUTOFILM — FILM ASSEMBLY (Milo Studios)
// ============================================================================
//
// A collection of generated clips is not a film. This module turns the
// approved shots into a timeline and then into an actual file.
//
// TWO SEPARATIONS
// ---------------
//   1. MANIFEST vs RENDER. [`build_manifest`] is pure: approved shots in,
//      one deterministic [`EditManifest`] out. It does not touch the disk
//      and cannot fail for an environmental reason. That is what makes the
//      edit reproducible and reviewable BEFORE anyone spends a minute
//      rendering it.
//   2. RENDER vs VERIFY. [`render`] produces a file and returns. It does not
//      decide whether the file is good — [`verify`] opens it with ffprobe
//      and reports what is actually there. A render that "succeeded" because
//      the process exited 0 is not a delivered film.
//
// THE DETERMINISM RULE
// --------------------
// Same manifest + same approved assets ⇒ identical ffmpeg invocation.
// Nothing here reads the clock, iterates a HashMap, or picks a codec by
// hardware. The command line is built from the manifest and nothing else,
// and it is logged at info level so an operator can reproduce any render.
//
// FFMPEG IS EXTERNAL AND OPTIONAL
// -------------------------------
// Stated rather than hidden. Without a working `ffmpeg`, assembly REFUSES
// and says which binary it looked for. It does not write a placeholder,
// does not produce a silent file, and does not report a success it did not
// achieve.

use crate::autofilm::domain::{EditDecision, EditManifest};
use crate::autofilm::store::ShotRecord;
use crate::video_studio::media::MediaStore;
use anyhow::{anyhow, Context, Result};
use std::path::{Path, PathBuf};
use std::process::Stdio;
use std::time::Duration;

/// Longest a render may run before it is killed and reported as failed.
pub const RENDER_TIMEOUT_SECS: u64 = 60 * 60;

/// Longest a probe may run.
pub const PROBE_TIMEOUT_SECS: u64 = 120;

/// Where assembled films are written, under the data directory.
pub const RENDERS_DIR_NAME: &str = "milo-studios";
pub const RENDERS_BUCKET: &str = "renders";

/// Ceiling on one output file.
pub const MAX_RENDER_BYTES: u64 = 4 * 1024 * 1024 * 1024;

/// What a probe found in the rendered file.
#[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
pub struct RenderVerification {
    pub ok: bool,
    pub path: String,
    pub exists: bool,
    pub byte_size: u64,
    pub sha256: String,
    pub duration_secs: Option<f64>,
    pub width: Option<u32>,
    pub height: Option<u32>,
    pub frame_rate: Option<f64>,
    pub has_video: bool,
    pub has_audio: bool,
    pub expected_secs: f64,
    /// Every finding, in words. Empty means nothing objectionable.
    pub findings: Vec<String>,
}

impl RenderVerification {
    fn fail(path: &Path, finding: impl Into<String>) -> Self {
        Self {
            ok: false,
            path: path.display().to_string(),
            exists: false,
            byte_size: 0,
            sha256: String::new(),
            duration_secs: None,
            width: None,
            height: None,
            frame_rate: None,
            has_video: false,
            has_audio: false,
            expected_secs: 0.0,
            findings: vec![finding.into()],
        }
    }
}

/// Which external binary to use.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Toolchain {
    /// Found on disk.
    Ready { ffmpeg: PathBuf, ffprobe: PathBuf },
    /// Not found. `missing` names what was looked for.
    Missing { missing: String },
}

impl Toolchain {
    /// Resolve ffmpeg/ffprobe, honouring `MILO_FFMPEG` and `MILO_FFPROBE`.
    ///
    /// Deliberately NOT running `where`/`which` through a shell: a PATH
    /// lookup that shells out is a PATH lookup that can be hijacked by
    /// whatever the first `which` on the system happens to be. The
    /// override variables cover any installation that is not in a standard
    /// directory.
    pub fn detect() -> Self {
        let ffmpeg = resolve_binary("MILO_FFMPEG", "ffmpeg");
        let ffprobe = resolve_binary("MILO_FFPROBE", "ffprobe");
        match (ffmpeg, ffprobe) {
            (Some(f), Some(p)) => Toolchain::Ready {
                ffmpeg: f,
                ffprobe: p,
            },
            (None, _) => Toolchain::Missing {
                missing: "ffmpeg (PATH oder MILO_FFMPEG)".into(),
            },
            (Some(_), None) => Toolchain::Missing {
                missing: "ffprobe (PATH oder MILO_FFPROBE)".into(),
            },
        }
    }

    pub fn is_ready(&self) -> bool {
        matches!(self, Toolchain::Ready { .. })
    }

    /// The sentence the UI shows when assembly cannot run.
    pub fn unavailable_reason(&self) -> Option<String> {
        match self {
            Toolchain::Ready { .. } => None,
            Toolchain::Missing { missing } => Some(format!(
                "Für den Schnitt wird {missing} benötigt. Ohne dieses Programm kann Milo Studios \
                 den Film nicht rendern — der Schnittplan wird trotzdem erstellt und kann \
                 exportiert werden."
            )),
        }
    }
}

fn resolve_binary(env_var: &str, name: &str) -> Option<PathBuf> {
    if let Ok(explicit) = std::env::var(env_var) {
        let t = explicit.trim();
        if !t.is_empty() {
            let p = PathBuf::from(t);
            if p.is_file() {
                return Some(p);
            }
        }
    }
    let file_name = if cfg!(windows) {
        format!("{name}.exe")
    } else {
        name.to_string()
    };
    let mut dirs: Vec<String> = Vec::new();
    if cfg!(windows) {
        dirs.extend(
            [
                r"C:\ffmpeg\bin".to_string(),
                r"C:\Program Files\ffmpeg\bin".to_string(),
                r"C:\ProgramData\chocolatey\bin".to_string(),
            ]
            .into_iter(),
        );
        if let Some(p) = std::env::var_os("PATH") {
            dirs.extend(p.to_string_lossy().split(';').map(|s| s.to_string()));
        }
    } else {
        dirs.extend(
            [
                "/usr/bin",
                "/usr/local/bin",
                "/opt/homebrew/bin",
                "/snap/bin",
            ]
            .into_iter()
            .map(|s| s.to_string()),
        );
        if let Some(p) = std::env::var_os("PATH") {
            dirs.extend(p.to_string_lossy().split(':').map(|s| s.to_string()));
        }
    }
    for d in dirs {
        if d.is_empty() {
            continue;
        }
        let p = Path::new(&d).join(&file_name);
        if p.is_file() {
            return Some(p);
        }
    }
    None
}

// ============================================================================
// MANIFEST
// ============================================================================

/// Build the editing manifest from the approved shots.
///
/// Pure. Takes the shots, the project's output format and frame rate, and
/// returns the manifest or the reasons it cannot be built.
///
/// The default decisions are deliberately boring: full clip, audio kept, no
/// fade. A cut that someone did not ask for is a cut that has to be undone,
/// and a 0.4-second dissolve at every join turns a sequence into a
/// slideshow. Transitions are opt-in per clip.
pub fn build_manifest(
    project_id: i64,
    approved: &[ShotRecord],
    aspect_ratio: &str,
    width: u32,
    height: u32,
    frame_rate: u32,
) -> std::result::Result<EditManifest, String> {
    if approved.is_empty() {
        return Err(
            "Es ist noch kein Shot freigegeben. Ohne freigegebene Clips gibt es nichts zu \
             schneiden."
                .into(),
        );
    }
    if approved.len() > crate::autofilm::domain::MAX_SHOTS_PER_PROJECT as usize {
        return Err(format!(
            "{} freigegebene Clips; der Schnitt ist auf {} begrenzt.",
            approved.len(),
            crate::autofilm::domain::MAX_SHOTS_PER_PROJECT
        ));
    }

    let clips: Vec<EditDecision> = approved
        .iter()
        .enumerate()
        .map(|(i, s)| {
            EditDecision {
                shot_id: s.id,
                ordinal: i as u32,
                trim_start_secs: 0.0,
                duration_secs: f64::from(s.duration_secs.max(1)),
                transition_secs: 0.0,
                keep_audio: true,
                title: String::new(),
            }
        })
        .collect();

    let manifest = EditManifest {
        project_id,
        version: 0,
        aspect_ratio: aspect_ratio.to_string(),
        width,
        height,
        frame_rate: frame_rate.clamp(1, 120),
        clips,
        notes: format!(
            "{} Clips, {}x{}, {} fps. Erzeugt aus den freigegebenen Shots; die Reihenfolge ist die \
             Szenen- und Shotordnung.",
            approved.len(),
            width,
            height,
            frame_rate
        ),
    };

    let problems = manifest.validate();
    if problems.is_empty() {
        Ok(manifest)
    } else {
        Err(problems)
    }
}

// ============================================================================
// RENDER
// ============================================================================

/// One clip's resolved input file.
#[derive(Debug, Clone)]
pub struct ClipSource {
    pub shot_id: i64,
    pub path: PathBuf,
}

/// Resolve an asset to a readable file, refusing anything outside the media
/// root.
///
/// The ownership check happened at the store; this is the path check. They
/// are separate because a row can name a path and a path can be hostile,
/// and only the second is knowable here.
pub fn resolve_clip(
    media: &MediaStore,
    asset: &crate::video_studio::store::AssetRecord,
) -> Result<ClipSource> {
    let p = media
        .absolute_path(&asset.rel_path)
        .map_err(|e| anyhow!("Asset {}: {e}", asset.id))?;
    if !p.is_file() {
        return Err(anyhow!(
            "Die Videodatei zu Asset {} liegt nicht im Medienspeicher.",
            asset.id
        ));
    }
    Ok(ClipSource {
        shot_id: asset.id,
        path: p,
    })
}

/// The complete ffmpeg invocation, video graph and audio graph in ONE
/// filtergraph.
///
/// Both graphs go into a single `-filter_complex`, because ffmpeg treats
/// two separate `-filter_complex` arguments as one overwriting the other,
/// and the failure mode of getting it wrong is a video-only file that the
/// exit code reports as a success.
///
/// Every clip is normalised to the same geometry, pixel format, frame rate
/// and time base before anything is concatenated.
pub fn build_full_command(
    ffmpeg: &Path,
    out: &Path,
    manifest: &EditManifest,
    clips: &[ClipSource],
) -> Result<Vec<String>> {
    if clips.len() != manifest.clips.len() {
        return Err(anyhow!(
            "Der Schnittplan hat {} Clips, es wurden {} Dateien aufgeloest.",
            manifest.clips.len(),
            clips.len()
        ));
    }
    let by_shot: std::collections::HashMap<i64, &PathBuf> =
        clips.iter().map(|c| (c.shot_id, &c.path)).collect();

    let fps = manifest.frame_rate.max(1);
    let mut args: Vec<String> = vec![
        "-hide_banner".into(),
        "-loglevel".into(),
        "error".into(),
        "-y".into(),
        "-nostdin".into(),
    ];

    for d in &manifest.clips {
        let src = by_shot
            .get(&d.shot_id)
            .ok_or_else(|| anyhow!("Shot {} hat keine Datei.", d.shot_id))?;
        args.push("-i".into());
        args.push(src.display().to_string());
    }

    let mut graph: Vec<String> = Vec::new();
    for (i, d) in manifest.clips.iter().enumerate() {
        let dur = d.duration_secs.max(0.1);
        // The two `{:.3}` holes are written as NAMED placeholders because the
    // arguments beside them are passed by name. A positional `{}` there
    // makes `start` and `dur` unused named arguments, and the values would
    // then be taken positionally in whatever order they happen to appear -
    // which for two `f64`s differing in magnitude is a silent wrong frame
    // count, not a compile error.
    graph.push(format!(
            "[{i}:v]trim=start={start:.3}:duration={dur:.3},setpts=PTS-STARTPTS,\
             scale={w}:{h}:force_original_aspect_ratio=decrease,\
             pad={w}:{h}:(ow-iw)/2:(oh-ih)/2:color=black,setsar=1,fps={fps},format=yuv420p[tn{i}]",
            i = i,
            start = d.trim_start_secs.max(0.0),
            dur = dur,
            w = manifest.width,
            h = manifest.height,
            fps = fps,
        ));
        // A fade is expressed as an in/out pair rather than a variable
        // `xfade` chain: an xfade offset depends on every preceding
        // duration, so one changed decision would silently change every
        // later join. The pair is a different LOOK from a true dissolve,
        // and the distinction is written down here rather than discovered
        // on the timeline.
        if d.transition_secs > 0.0 {
            let t = d.transition_secs.min(dur / 2.0);
            if t > 0.01 {
                let out_start = (dur - t).max(0.0);
                graph.push(format!(
                    "[tn{i}]fade=t=in:st=0:d={t:.3},fade=t=out:st={out_start:.3}:d={t:.3}[tv{i}]",
                    i = i,
                    t = t,
                    out_start = out_start,
                ));
                continue;
            }
        }
        graph.push(format!("[tn{i}]null[tv{i}]", i = i));
    }

    let vlabels: Vec<String> = (0..manifest.clips.len()).map(|i| format!("[tv{i}]")).collect();
    if manifest.clips.len() > 1 {
        graph.push(format!(
            "{}concat=n={}:v=1:a=0[cv]",
            vlabels.join(""),
            manifest.clips.len()
        ));
    } else {
        graph.push("[tv0]null[cv]".into());
    }

    // Audio: each clip's own track, optionally silenced, mixed to one. The
    // mix is padded to the film's running time so a short clip does not
    // truncate the soundtrack.
    let with_audio: Vec<usize> = manifest
        .clips
        .iter()
        .enumerate()
        .filter(|(_, d)| d.keep_audio)
        .map(|(i, _)| i)
        .collect();
    let total = manifest.total_secs().max(0.1);
    if !with_audio.is_empty() {
        for &i in &with_audio {
            let d = &manifest.clips[i];
            let dur = d.duration_secs.max(0.1);
            // Same named-placeholder rule as the video graph above. `whole_dur` is
    // the film's TOTAL length, not the clip's: `apad` extends a short audio
            // track to the length of the assembled timeline, which is what
            // keeps the mix from truncating when a clip carries little audio.
            graph.push(format!(
                "[{i}:a]aformat=sample_fmts=fltp:sample_rates=48000:channel_layouts=stereo,\
                 atrim=start={start:.3}:duration={dur:.3},asetpts=PTS-STARTPTS,apad=whole_dur={total:.3}[ta{i}]",
                i = i,
                start = d.trim_start_secs.max(0.0),
                dur = dur,
                total = total,
            ));
        }
        let alabels: Vec<String> = with_audio.iter().map(|i| format!("[ta{i}]")).collect();
        graph.push(format!(
            "{}amix=inputs={}:duration=longest:normalize=0,alimiter=limit=0.95[ca]",
            alabels.join(""),
            with_audio.len()
        ));
        graph.push(format!("[ca]apad=whole_dur={total:.3}[caout]", total = total));
    }

    args.push("-filter_complex".into());
    args.push(graph.join(";"));
    args.push("-map".into());
    args.push("[cv]".into());
    if with_audio.is_empty() {
        args.push("-an".into());
    } else {
        args.push("-map".into());
        args.push("[caout]".into());
        args.push("-c:a".into());
        args.push("aac".into());
        args.push("-b:a".into());
        args.push("192k".into());
    }

    args.push("-c:v".into());
    args.push("libx264".into());
    args.push("-preset".into());
    args.push("medium".into());
    args.push("-crf".into());
    args.push("20".into());
    args.push("-pix_fmt".into());
    args.push("yuv420p".into());
    args.push("-movflags".into());
    args.push("+faststart".into());
    args.push("-t".into());
    args.push(format!("{total:.3}"));
    args.push("-y".into());
    args.push(out.display().to_string());

    Ok(args)
}

/// Render the film. Returns the output path on success.
///
/// Does NOT decide whether the file is good — call [`verify`] next and
/// report its findings.
pub async fn render(
    toolchain: &Toolchain,
    manifest: &EditManifest,
    clips: &[ClipSource],
    out_dir: &Path,
) -> Result<PathBuf> {
    let Toolchain::Ready { ffmpeg, .. } = toolchain else {
        return Err(anyhow!(
            "{}",
            toolchain
                .unavailable_reason()
                .unwrap_or_else(|| "ffmpeg ist nicht verfügbar.".into())
        ));
    };
    let problems = manifest.validate();
    if !problems.is_empty() {
        return Err(anyhow!("Der Schnittplan ist ungültig: {problems}"));
    }

    tokio::fs::create_dir_all(out_dir)
        .await
        .with_context(|| format!("Ausgabeverzeichnis {} nicht anlegbar", out_dir.display()))?;

    let out = out_dir.join(format!("film-{}.mp4", manifest.project_id));

    let args = build_full_command(ffmpeg, &out, manifest, clips)?;
    tracing::info!(
        project = manifest.project_id,
        clips = clips.len(),
        command = %format_args!("{} {}", ffmpeg.display(), args.join(" ")),
        "rendering studio film"
    );

    let mut cmd = tokio::process::Command::new(ffmpeg);
    cmd.args(&args)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .kill_on_drop(true);

    let child = cmd
        .spawn()
        .with_context(|| format!("{} konnte nicht gestartet werden", ffmpeg.display()))?;

    let fut = child.wait_with_output();
    let output = match tokio::time::timeout(Duration::from_secs(RENDER_TIMEOUT_SECS), fut).await {
        Ok(Ok(o)) => o,
        Ok(Err(e)) => return Err(anyhow!("ffmpeg wurde beim Rendern beendet: {e}")),
        Err(_) => {
            return Err(anyhow!(
                "Das Rendern hat {RENDER_TIMEOUT_SECS} s überschritten und wurde abgebrochen."
            ));
        }
    };

    if !output.status.success() {
        let err = String::from_utf8_lossy(&output.stderr);
        let lines: Vec<&str> = err.lines().filter(|l| !l.trim().is_empty()).collect();
        let start = lines.len().saturating_sub(8);
        let detail: Vec<&str> = lines[start..].to_vec();
        return Err(anyhow!(
            "ffmpeg meldete einen Fehler: {}",
            detail.join(" | ")
        ));
    }

    if !out.is_file() {
        return Err(anyhow!(
            "ffmpeg wurde mit Erfolg beendet, hat aber keine Datei geschrieben."
        ));
    }
    Ok(out)
}

// ============================================================================
// VERIFY
// ============================================================================

/// Probe the rendered file and report what is actually in it.
///
/// This is the function that makes "delivered" mean something. It checks
/// existence, size, hash, container duration, geometry, frame rate and
/// whether there is any audio stream at all — and compares the duration
/// against what the manifest said the film should be.
pub async fn verify(toolchain: &Toolchain, out: &Path, expected_secs: f64) -> RenderVerification {
    let Toolchain::Ready { ffprobe, .. } = toolchain else {
        return RenderVerification::fail(
            out,
            "ffprobe ist nicht verfügbar; die Ausgabedatei kann nicht geprüft werden.",
        );
    };

    let meta = match tokio::fs::metadata(out).await {
        Ok(m) => m,
        Err(e) => {
            return RenderVerification::fail(out, format!("Ausgabedatei nicht lesbar: {e}"))
        }
    };
    let byte_size = meta.len();
    if byte_size == 0 {
        return RenderVerification::fail(out, "Die Ausgabedatei ist 0 Byte groß.");
    }
    if byte_size > MAX_RENDER_BYTES {
        return RenderVerification::fail(
            out,
            format!("Die Ausgabedatei ist {byte_size} Byte und damit größer als erlaubt."),
        );
    }

    let sha = match tokio::fs::read(out).await {
        Ok(bytes) => crate::video_studio::media::sha256_hex(&bytes),
        Err(e) => return RenderVerification::fail(out, format!("Ausgabedatei nicht lesbar: {e}")),
    };

    let probe = tokio::process::Command::new(ffprobe)
        .args([
            "-v",
            "error",
            "-print_format",
            "json",
            "-show_format",
            "-show_streams",
        ])
        .arg(out)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .kill_on_drop(true)
        .output();

    let output = match tokio::time::timeout(Duration::from_secs(PROBE_TIMEOUT_SECS), probe).await {
        Ok(Ok(o)) => o,
        Ok(Err(e)) => {
            return RenderVerification::fail(out, format!("ffprobe konnte nicht laufen: {e}"))
        }
        Err(_) => {
            return RenderVerification::fail(out, "ffprobe hat nicht rechtzeitig geantwortet.")
        }
    };

    if !output.status.success() {
        let err = String::from_utf8_lossy(&output.stderr);
        return RenderVerification::fail(
            out,
            format!(
                "ffprobe konnte die Datei nicht lesen — sie ist moeglicherweise beschaedigt: {}",
                err.lines().last().unwrap_or("").trim()
            ),
        );
    }

    let parsed: serde_json::Value = match serde_json::from_slice(&output.stdout) {
        Ok(v) => v,
        Err(e) => {
            return RenderVerification::fail(
                out,
                format!("ffprobe lieferte kein lesbares Ergebnis: {e}"),
            )
        }
    };

    let streams = parsed
        .get("streams")
        .and_then(|s| s.as_array())
        .cloned()
        .unwrap_or_default();
    let video = streams
        .iter()
        .find(|s| s.get("codec_type").and_then(|c| c.as_str()) == Some("video"));
    let audio = streams
        .iter()
        .find(|s| s.get("codec_type").and_then(|c| c.as_str()) == Some("audio"));

    let duration_secs = parsed
        .get("format")
        .and_then(|f| f.get("duration"))
        .and_then(|d| d.as_str())
        .and_then(|d| d.parse::<f64>().ok());
    let width = video
        .and_then(|v| v.get("width"))
        .and_then(|w| w.as_u64())
        .map(|w| w as u32);
    let height = video
        .and_then(|v| v.get("height"))
        .and_then(|h| h.as_u64())
        .map(|h| h as u32);
    let frame_rate = video
        .and_then(|v| v.get("avg_frame_rate"))
        .and_then(|r| r.as_str())
        .and_then(parse_rational);

    let mut findings: Vec<String> = Vec::new();

    if video.is_none() {
        findings.push("Die Datei enthaelt keinen Videostream.".into());
    }
    if audio.is_none() {
        findings.push("Die Datei enthaelt keinen Audiostream — der Film ist lautlos.".into());
    }
    match (duration_secs, expected_secs) {
        (Some(actual), expected) if expected > 0.0 => {
            // A tenth of a second is container rounding. Half a second is
            // a clip that was dropped or a transition that ate the film.
            if (actual - expected).abs() > 0.5 {
                findings.push(format!(
                    "Der Film dauert {actual:.2} s, der Schnittplan sieht {expected:.2} s vor."
                ));
            }
        }
        (None, _) => findings.push("Die Containerdauer konnte nicht gelesen werden.".into()),
        _ => {}
    }
    if width == Some(0) || height == Some(0) {
        findings.push("Der Videostream hat eine Bildgroesse von 0.".into());
    }
    if let Some(fps) = frame_rate {
        if fps < 1.0 || fps > 240.0 {
            findings.push(format!("Die Bildrate {fps:.2} ist unplausibel."));
        }
    }

    let ok = findings.is_empty();
    if ok {
        findings.push(format!(
            "Geprueft: {byte_size} Byte, {:.2} s, {}x{}, {:.2} fps, mit Ton.",
            duration_secs.unwrap_or(0.0),
            width.unwrap_or(0),
            height.unwrap_or(0),
            frame_rate.unwrap_or(0.0)
        ));
    }

    RenderVerification {
        ok,
        path: out.display().to_string(),
        exists: true,
        byte_size,
        sha256: sha,
        duration_secs,
        width,
        height,
        frame_rate,
        has_video: video.is_some(),
        has_audio: audio.is_some(),
        expected_secs,
        findings,
    }
}

fn parse_rational(s: &str) -> Option<f64> {
    let (n, d) = s.split_once('/')?;
    let n: f64 = n.parse().ok()?;
    let d: f64 = d.parse().ok()?;
    if d == 0.0 {
        return None;
    }
    Some(n / d)
}

/// The output directory for one installation.
pub fn renders_dir(data_dir: &Path) -> PathBuf {
    data_dir.join(RENDERS_DIR_NAME).join(RENDERS_BUCKET)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::autofilm::domain::{ShotState, ShotSpec};

    fn shot(id: i64, secs: u32) -> ShotRecord {
        ShotRecord {
            id,
            project_id: 1,
            scene_id: 1,
            ordinal: id as u32,
            spec: ShotSpec::default(),
            prompt: String::new(),
            bible_version: 0,
            duration_secs: secs,
            state: ShotState::Approved,
            generation_job_id: None,
            asset_id: None,
            quoted_micros: 0,
            charged_micros: 0,
            attempts: 0,
            locked: true,
            approved: true,
            qa_state: QaVerdict::Pass,
            qa_score: None,
            qa_note: None,
            error_message: None,
            created_at: 0,
            updated_at: 0,
        }
    }

    #[test]
    fn a_manifest_is_built_in_cut_order_with_no_invented_transitions() {
        let m = build_manifest(7, &[shot(10, 5), shot(11, 8)], "16:9", 1280, 720, 24)
            .expect("two approved shots make a manifest");
        assert_eq!(m.clips.len(), 2);
        assert_eq!(m.clips[0].shot_id, 10);
        assert_eq!(m.clips[1].shot_id, 11);
        assert!(m.clips.iter().all(|c| c.transition_secs == 0.0));
        assert_eq!(m.total_secs(), 13.0);
    }

    #[test]
    fn a_manifest_is_a_pure_function_of_its_inputs() {
        let a = build_manifest(7, &[shot(1, 4), shot(2, 6)], "16:9", 1280, 720, 24).unwrap();
        let b = build_manifest(7, &[shot(1, 4), shot(2, 6)], "16:9", 1280, 720, 24).unwrap();
        assert_eq!(a, b);
    }

    #[test]
    fn an_empty_approval_list_is_refused_not_rendered_as_a_zero_length_film() {
        assert!(build_manifest(7, &[], "16:9", 1280, 720, 24).is_err());
    }

    #[test]
    fn the_command_normalises_every_clip_before_concatenating() {
        let m = build_manifest(7, &[shot(1, 4), shot(2, 6)], "16:9", 1280, 720, 24).unwrap();
        let clips = vec![
            ClipSource {
                shot_id: 1,
                path: PathBuf::from("a.mp4"),
            },
            ClipSource {
                shot_id: 2,
                path: PathBuf::from("b.mp4"),
            },
        ];
        let args =
            build_full_command(Path::new("ffmpeg"), Path::new("out.mp4"), &m, &clips)
                .expect("command builds");
        let joined = args.join(" ");
        assert!(joined.contains("scale=1280:720"));
        assert!(joined.contains("fps=24"));
        assert!(joined.contains("concat=n=2"));
        assert!(joined.contains("[cv]"));
        assert!(joined.contains("[caout]"));
        assert!(
            !joined.contains("-an"),
            "clips keep audio, so -an must not appear"
        );
    }

    #[test]
    fn a_mismatched_clip_count_is_refused() {
        let m = build_manifest(7, &[shot(1, 4), shot(2, 6)], "16:9", 1280, 720, 24).unwrap();
        let clips = vec![ClipSource {
            shot_id: 1,
            path: PathBuf::from("a.mp4"),
        }];
        assert!(build_full_command(Path::new("ffmpeg"), Path::new("o.mp4"), &m, &clips).is_err());
    }

    #[test]
    fn a_silent_film_gets_an_explicit_no_audio_mapping() {
        let mut m = build_manifest(7, &[shot(1, 4)], "16:9", 1280, 720, 24).unwrap();
        m.clips[0].keep_audio = false;
        let clips = vec![ClipSource {
            shot_id: 1,
            path: PathBuf::from("a.mp4"),
        }];
        let args =
            build_full_command(Path::new("ffmpeg"), Path::new("o.mp4"), &m, &clips).unwrap();
        assert!(args.join(" ").contains("-an"));
    }

    #[tokio::test]
    async fn verifying_without_a_toolchain_fails_with_a_reason() {
        let v = verify(
            &Toolchain::Missing {
                missing: "ffprobe".into(),
            },
            Path::new("nicht-hier.mp4"),
            10.0,
        )
        .await;
        assert!(!v.ok);
        assert!(!v.findings.is_empty());
    }

    #[test]
    fn an_absent_toolchain_explains_itself() {
        let t = Toolchain::Missing {
            missing: "ffmpeg".into(),
        };
        let r = t.unavailable_reason().expect("a reason");
        assert!(r.contains("ffmpeg"));
        assert!(!t.is_ready());
    }
}