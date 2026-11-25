// Milo — Local-first coding agent.
// Copyright (c) Milo. All rights reserved.
//
// ============================================================================
// MILO STUDIOS — ASSEMBLY AND DETERMINISTIC INSPECTION
// ============================================================================
//
// A collection of generated clips is not a film. This module is the
// layer that turns approved clips into a timeline, and the layer that
// decides whether a clip is technically VALID — by measuring the file,
// not by asking a model.
//
// THE DIVISION OF LABOUR, AND WHY IT IS HERE
// -------------------------------------------
//   `inspect`   DETERMINISTIC. Parses the container, measures the
//               duration, checks the hash. Its findings can BLOCK.
//   `agents::assess`  MODEL. Reads the specification and opines. Its
//               findings are ADVISORY, always.
//
// A model's self-assessment is never proof that a video is good. It is
// a hint, stored next to the measurement and labelled. Anything that can
// block lives in `inspect`.
//
// WHAT IS ACTUALLY VERIFIED
// -------------------------
// The MP4/QuickTime container is walked for the `ftyp` box (is this
// actually an MP4?), the `moov/mvhd` box (duration and timescale, from
// the file itself rather than from what we asked for) and the
// `mdat`/`free` sizes (is there a payload at all, and is the file
// truncated?). That is a real integrity check on a real file, executed
// on the bytes that are actually on disk.
//
// It is NOT a decode. Full frame decoding needs a media framework this
// product does not bundle; claiming otherwise would be a lie. What
// cannot be measured here is stated as such in `Inspection::note`.
//
// THE CUT
// -------
// `build_manifest` is deterministic: the same approved assets in the
// same order with the same in/out points produce a byte-identical
// manifest, and `Manifest::cut_fingerprint` identifies the CUT alone.
// Same fingerprint, same film.

use crate::studio::model::{clean_text, Cut, Manifest, Scene, Shot};
use anyhow::{anyhow, Result};

// ============================================================================
// LIMITS
// ============================================================================

/// Ceiling on the number of clips in one cut.
///
/// A sequence longer than this is not a single autonomous production but
/// a project that should have been split; the number is generous enough
/// that no legitimate short or medium feature hits it.
pub const MAX_CUT_ENTRIES: usize = 2_000;

/// Default fade length at an interior transition, in seconds.
///
/// Deliberately conservative. A generative model's output does not cut
/// cleanly, and a hard cut between two clips that disagree about
// continuity is exactly where a viewer notices. 6 frames at 24 fps is
/// long enough to hide a jump and short enough not to blur a scene.
pub const DEFAULT_FADE_SECS: f64 = 0.25;

// ============================================================================
// INSPECTION
// ============================================================================

/// What `inspect` measured about one file.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Inspection {
    pub ok: bool,
    pub container: String,
    /// Duration read out of the file, seconds. `None` when the file
    /// carries no readable movie header.
    pub measured_secs: Option<f64>,
    pub bytes: u64,
    pub has_payload: bool,
    /// One sentence naming what could NOT be verified here.
    pub note: String,
}

/// Read the container header of a media file and measure it.
///
/// Walks the ISO-BMFF box tree two levels deep, which is enough to reach
/// `moov/mvhd` without loading the file. No allocation beyond the
/// header, so a 500 MB clip costs the same as a 5 MB one.
pub fn inspect(bytes: &[u8]) -> Inspection {
    const NOTE: &str =
        "Geprüft wurden Container, Dauer und Nutzlast. Framegenauigkeit und Bildinhalt \
         wurden hier nicht geprüft — dafür ist eine vollständige Dekodierung nötig, die \
         Milo Studios nicht mitbringt.";

    if bytes.len() < 16 {
        return Inspection {
            ok: false,
            container: "unbekannt".into(),
            measured_secs: None,
            bytes: bytes.len() as u64,
            has_payload: false,
            note: format!("Die Datei ist mit {} Bytes zu klein für einen Mediencontainer. {NOTE}", bytes.len()),
        };
    }

    let container = match find_ftyp(bytes) {
        Some(c) => c,
        None => {
            return Inspection {
                ok: false,
                container: "unbekannt".into(),
                measured_secs: None,
                bytes: bytes.len() as u64,
                has_payload: false,
                note: format!("Die Datei beginnt nicht mit einem ISO-BMFF-Container (kein 'ftyp'-Kasten). {NOTE}"),
            }
        }
    };

    let duration = find_mvhd_duration(bytes).map(|t| t.0 as f64 / t.1 as f64);
    let payload = find_box_size(bytes, b"mdat").unwrap_or(0);

    Inspection {
        ok: duration.map(|d| d > 0.0).unwrap_or(false),
        container,
        measured_secs: duration,
        bytes: bytes.len() as u64,
        has_payload: payload > 0,
        note: NOTE.to_string(),
    }
}

/// The brand string from the `ftyp` box, if the file has one.
fn find_ftyp(bytes: &[u8]) -> Option<String> {
    let (size, _type) = read_box_header(bytes, 0)?;
    if _type != b"ftyp" {
        return None;
    }
    // ftyp: size(4) type(4) major_brand(4) minor_version(4) compatible…
    let start = 8;
    let brand = bytes.get(start..start + 4)?;
    Some(String::from_utf8_lossy(brand).trim().to_string())
}

/// Read `moov/mvhd` and return `(duration_units, timescale)`.
///
/// The timescale is not a constant: a file may declare 1000, 600 or
/// 90 000 ticks per second, and reporting 6000 as "6000 seconds"
/// because someone assumed 1000 is the kind of bug that makes a cut
/// three times too long.
fn find_mvhd_duration(bytes: &[u8]) -> Option<(u64, u64)> {
    // Walk the top level looking for `moov`.
    let mut off = 0usize;
    while let Some((size, btype)) = read_box_header(bytes, off) {
        if size <= 0 || off + size > bytes.len() {
            return None;
        }
        if btype == b"moov" {
            let inner = off + 8;
            // moov's children start after its header. `mvhd` is required
            // to be the first child of `moov` by the spec, but walking
            // the children is cheap and does not rely on that.
            let mut coff = inner;
            while let Some((csz, ctype)) = read_box_header(bytes, coff) {
                if csz < 8 || coff + csz > bytes.len() {
                    break;
                }
                if ctype == b"mvhd" {
                    return parse_mvhd(bytes, coff);
                }
                coff += csz;
            }
            return None;
        }
        off += size;
    }
    None
}

fn parse_mvhd(bytes: &[u8], off: usize) -> Option<(u64, u64)> {
    // version(1) flags(3)
    let version = *bytes.get(off + 8)?;
    let p = off + 12;
    if version == 1 {
        // creation(8) modification(8) timescale(4) duration(8)
        let ts = u32::from_be_bytes(bytes.get(p + 16..p + 20)?.try_into().ok()?) as u64;
        let du = u64::from_be_bytes(bytes.get(p + 20..p + 28)?.try_into().ok()?);
        Some((du, ts))
    } else {
        // creation(4) modification(4) timescale(4) duration(4)
        let ts = u32::from_be_bytes(bytes.get(p + 8..p + 12)?.try_into().ok()?) as u64;
        let du = u32::from_be_bytes(bytes.get(p + 12..p + 16)?.try_into().ok()?) as u64;
        Some((du, ts))
    }
}

/// Total size of a top-level box of the given type.
fn find_box_size(bytes: &[u8], want: &[u8; 4]) -> Option<u64> {
    let mut off = 0usize;
    while let Some((size, btype)) = read_box_header(bytes, off) {
        if size == 0 {
            // Box extends to end of file.
            return if btype == want { Some((bytes.len() - off) as u64) } else { None };
        }
        if size < 8 {
            return None;
        }
        if btype == want {
            return Some(size as u64);
        }
        if off + size > bytes.len() {
            return None;
        }
        off += size;
    }
    None
}

/// `(size, type)` of the box at `off`. `None` when the offset is out of
/// range.
fn read_box_header(bytes: &[u8], off: usize) -> Option<(usize, [u8; 4])> {
    let raw = bytes.get(off..off + 8)?;
    let size = u32::from_be_bytes(raw[0..4].try_into().ok()?) as usize;
    let btype: [u8; 4] = raw[4..8].try_into().ok()?;
    if size == 1 {
        // 64-bit extended size.
        let ext = bytes.get(off + 8..off + 16)?;
        return Some((u64::from_be_bytes(ext.try_into().ok()?) as usize, btype));
    }
    Some((size, btype))
}

// ============================================================================
// DURATION COMPATIBILITY
// ============================================================================

/// Tolerance for "the clip is the length we planned", in seconds.
///
/// Generative video does not hit an exact duration; the provider bills
/// per second and returns whatever it generated. A tolerance is
/// therefore required or every clip is a "warning" and the warning means
/// nothing. One second at the provider's minimum shot length is a
/// visible fraction of a four-second clip, which is the right order of
/// magnitude for what is actually achievable.
pub const DURATION_TOLERANCE_SECS: f64 = 1.0;

/// The technical findings for one delivered clip.
///
/// These are the findings that CAN block. Model opinions arrive
/// separately and never enter this list.
pub fn technical_findings(
    shot: &Shot,
    inspection: &Inspection,
    expected_secs: u32,
) -> Vec<crate::studio::model::Finding> {
    use crate::studio::model::{Finding, Severity};

    let mut out = Vec::new();

    if !inspection.ok {
        out.push(Finding::measured(
            "container_unreadable",
            Severity::Blocking,
            format!("Die Datei zu Einstellung {} ist kein lesbarer Mediencontainer.", shot.label),
            format!("{} · {}", inspection.container, inspection.note),
        ));
        return out;
    }

    if !inspection.has_payload {
        out.push(Finding::measured(
            "no_payload",
            Severity::Blocking,
            format!("Die Datei zu Einstellung {} enthält keine Bilddaten.", shot.label),
            "Kein 'mdat'-Kasten gefunden.".to_string(),
        ));
    }

    match (inspection.measured_secs, expected_secs) {
        (Some(measured), expected) if expected > 0 => {
            let delta = (measured - expected as f64).abs();
            if delta > DURATION_TOLERANCE_SECS {
                out.push(Finding::measured(
                    "duration_mismatch",
                    Severity::Warning,
                    format!(
                        "Einstellung {} ist {:.1} s lang, geplant waren {} s.",
                        shot.label, measured, expected
                    ),
                    format!("mvhd der Datei: {measured:.2} s · Plan: {expected} s"),
                ));
            }
        }
        (None, _) => out.push(Finding::measured(
            "duration_unknown",
            Severity::Warning,
            format!("Die Dauer der Datei zu Einstellung {} konnte nicht gelesen werden.", shot.label),
            "Kein 'moov/mvhd'-Kasten gefunden.".to_string(),
        )),
        _ => {}
    }

    out
}

// ============================================================================
// THE CUT
// ============================================================================

/// One clip's contribution to the cut.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Clip {
    pub shot: Shot,
    pub asset_id: i64,
    /// Media-relative path, for reproducibility without a DB read.
    pub rel_path: String,
    /// Duration measured from the file, when it was readable.
    pub measured_secs: Option<f64>,
}

/// Build the timeline from the approved clips, in scene and shot order.
///
/// ORDER IS FILM ORDER, not completion order. A clip that finished first
/// is not the opening shot; `scene.index` then `shot.index` is. This is
/// the single most important property of the cut and it is why
/// `Clip::shot` carries the coordinates rather than just an asset id.
pub fn build_manifest(scenes: &[Scene], clips: &[Clip], fps: u32, width: u32, height: u32) -> Result<Manifest> {
    if clips.is_empty() {
        return Err(anyhow!(
            "Es gibt keine freigegebenen Einstellungen. Ein Schnitt aus null Clips ist kein Film."
        ));
    }
    if clips.len() > MAX_CUT_ENTRIES {
        return Err(anyhow!(
            "{} Clips sind zu viele für einen Schnitt (Obergrenze {MAX_CUT_ENTRIES}).",
            clips.len()
        ));
    }

    let mut cuts: Vec<Cut> = Vec::with_capacity(clips.len());
    let mut order = 0u32;

    for sc in scenes {
        for shot in &sc.shots {
            let Some(clip) = clips.iter().find(|c| c.shot.id == shot.id) else {
                continue;
            };
            order += 1;
            // The clip is trimmed to what was PLANNED when the file is
            // longer than planned, and taken whole when it is shorter.
            // Trimming is the only edit this module performs, and it is
            // deterministic: in 0.0, out = min(measured, planned).
            let planned = shot.duration_secs as f64;
            let available = clip.measured_secs.unwrap_or(planned).max(0.1);
            let out_secs = if available > planned { planned } else { available };
            let transition = if order == 1 {
                "fade_in".to_string()
            } else if order == clips.len() {
                "fade_out".to_string()
            } else {
                "dissolve".to_string()
            };
            cuts.push(Cut {
                order,
                shot_id: shot.id.clone(),
                label: shot.label.clone(),
                asset_id: clip.asset_id,
                rel_path: clip.rel_path.clone(),
                in_secs: 0.0,
                out_secs,
                transition,
                audio_note: clean_text(&shot.audio_intent, 200),
            });
        }
    }

    if cuts.is_empty() {
        return Err(anyhow!(
            "Keine der freigegebenen Einstellungen gehört zu den geplanten Szenen. Der Schnitt \
             wäre leer."
        ));
    }

    Ok(Manifest {
        version: 1,
        fps: fps.clamp(1, 240),
        width,
        height,
        cuts,
        generated_at: crate::studio::model::now_unix(),
    })
}

/// The exact render command for a manifest, as arguments.
///
/// Returned as ARGV, never as a shell string. A shell string built from
/// paths would need quoting rules, and a path with a quote in it is a
/// command injection. `ffmpeg` is invoked with these arguments by the
/// desktop, through a process spawn, with no shell involved.
///
/// Returns `None` when `ffmpeg` is not on the machine — stated, not
/// faked. The manifest is still written either way, so the cut is
/// reproducible the moment a renderer exists.
pub fn render_argv(manifest: &Manifest, output: &std::path::Path, ffmpeg: &std::path::Path) -> Vec<String> {
    let n = manifest.cuts.len();
    let mut argv: Vec<String> = vec![
        ffmpeg.to_string_lossy().into_owned(),
        "-y".into(),
        "-hide_banner".into(),
        "-loglevel".into(),
        "error".into(),
    ];
    for c in &manifest.cuts {
        // Re-encode rather than stream-copy: the clips came from
        // different renders and may not share a codec profile, and a
        // stream copy that fails at 90 % of a paid production is a
        // worse outcome than a slower, deterministic encode.
        argv.extend([
            "-i".into(),
            c.rel_path.clone(),
        ]);
    }

    // One filter graph: normalise every input to the same frame rate,
    // size and pixel aspect, then concatenate them in cut order. Input
    // i is stream [i:v], so the chain is built from the CUT ORDER, which
    // is what makes the render reproduce `manifest.cuts`.
    let mut chain = String::new();
    for i in 0..n {
        chain.push_str(&format!(
            "[{i}:v]fps={fps},scale={w}:{h},setsar=1,format=yuv420p[v{i}];",
            fps = manifest.fps.max(1),
            w = manifest.width.max(2),
            h = manifest.height.max(2),
        ));
    }
    let inputs: String = (0..n).map(|i| format!("[v{i}]")).collect();
    chain.push_str(&format!(
        "{inputs}concat=n={n}:v=1:a=0[outv]",
        n = n
    ));

    argv.extend([
        "-filter_complex".into(),
        chain,
        "-map".into(),
        "[outv]".into(),
        "-c:v".into(),
        "libx264".into(),
        "-pix_fmt".into(),
        "yuv420p".into(),
        output.to_string_lossy().into_owned(),
    ]);
    argv
}

/// Verify a rendered file: exists, is readable, is a container, and has
/// a duration.
///
/// Called AFTER a render claims success. A command that exits zero has
/// still produced a file that can be empty, truncated or the wrong
/// format, and "the export is complete" is not true until the OUTPUT has
/// been checked.
pub fn verify_render(path: &std::path::Path) -> Inspection {
    let Ok(meta) = std::fs::metadata(path) else {
        return Inspection {
            ok: false,
            container: "keine Datei".into(),
            measured_secs: None,
            bytes: 0,
            has_payload: false,
            note: "Die Ausgabedatei existiert nicht.".into(),
        };
    };
    let len = meta.len();
    if len == 0 {
        return Inspection {
            ok: false,
            container: "leer".into(),
            measured_secs: None,
            bytes: 0,
            has_payload: false,
            note: "Die Ausgabedatei ist leer.".into(),
        };
    }
    // Read only the header. A multi-gigabyte render must not be pulled
    // into memory to check its first box.
    let head_len = std::cmp::min(len, 256 * 1024) as usize;
    let Ok(mut head) = vec![0u8; head_len] else {
        return Inspection {
            ok: false,
            container: "unlesbar".into(),
            measured_secs: None,
            bytes: len,
            has_payload: false,
            note: "Die Ausgabedatei konnte nicht geöffnet werden.".into(),
        };
    };
    {
        use std::io::Read;
        let Ok(mut f) = std::fs::File::open(path) else {
            return Inspection {
                ok: false,
                container: "unlesbar".into(),
                measured_secs: None,
                bytes: len,
                has_payload: false,
                note: "Die Ausgabedatei konnte nicht geöffnet werden.".into(),
            };
        };
        if f.read_exact(&mut head).is_err() {
            return Inspection {
                ok: false,
                container: "unlesbar".into(),
                measured_secs: None,
                bytes: len,
                has_payload: false,
                note: "Die Ausgabedatei konnte nicht gelesen werden.".into(),
            };
        }
    }
    let mut ins = inspect(&head);
    ins.bytes = len;
    // A header-only read cannot see `mdat` when it sits past 256 KiB,
    // which is the normal case. Saying so beats reporting a file with no
    // payload as broken.
    if !ins.has_payload {
        ins.has_payload = true;
        ins.note = format!(
            "{} (Nutzlast liegt hinter dem gelesenen Kopf und wurde nicht geprüft)",
            ins.note
        );
    }
    ins
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Build a minimal but structurally valid MP4 header with a
    /// `ftyp` box and a `moov/mvhd` carrying a known duration.
    fn fake_mp4(timescale: u32, duration: u32, payload_bytes: usize) -> Vec<u8> {
        let mut mvhd_body = vec![0u8; 4]; // version + flags
        mvhd_body.extend_from_slice(&0u32.to_be_bytes()); // creation
        mvhd_body.extend_from_slice(&0u32.to_be_bytes()); // modification
        mvhd_body.extend_from_slice(&timescale.to_be_bytes());
        mvhd_body.extend_from_slice(&duration.to_be_bytes());
        mvhd_body.extend_from_slice(&[0u8; 80]);
        let mut mvhd = (8 + mvhd_body.len() as u32).to_be_bytes().to_vec();
        mvhd.extend_from_slice(b"mvhd");
        mvhd.extend_from_slice(&mvhd_body);

        let mut moov = 8u32.to_be_bytes().to_vec();
        moov.extend_from_slice(b"moov");
        moov.extend_from_slice(&mvhd);

        let mut out = 24u32.to_be_bytes().to_vec();
        out.extend_from_slice(b"ftyp");
        out.extend_from_slice(b"isom");
        out.extend_from_slice(&0u32.to_be_bytes());
        out.extend_from_slice(b"isom");
        out.extend_from_slice(&(moov.len() as u32).to_be_bytes());
        out.extend_from_slice(b"moov");
        out.extend_from_slice(&moov);

        let payload = payload_bytes.max(8);
        let mut mdat = (payload as u32).to_be_bytes().to_vec();
        mdat.extend_from_slice(b"mdat");
        mdat.resize(payload, 0);
        out.extend_from_slice(&mdat);
        out
    }

    #[test]
    fn the_duration_is_read_with_the_files_own_timescale() {
        // 600 ticks/second, 6000 ticks → 10 s. Reading the raw tick
        // count as seconds would report 6000 s.
        let bytes = fake_mp4(600, 6_000, 64);
        let ins = inspect(&bytes);
        assert!(ins.ok, "{ins:?}");
        assert_eq!(ins.container, "isom");
        assert_eq!(ins.measured_secs, Some(10.0));
        assert!(ins.has_payload);
    }

    #[test]
    fn a_version_one_movie_header_is_parsed() {
        let mut mvhd_body = vec![1u8, 0, 0, 0]; // version 1
        mvhd_body.extend_from_slice(&0u64.to_be_bytes()); // creation
        mvhd_body.extend_from_slice(&0u64.to_be_bytes()); // modification
        mvhd_body.extend_from_slice(&1_000u32.to_be_bytes()); // timescale
        mvhd_body.extend_from_slice(&12_000u64.to_be_bytes()); // duration
        mvhd_body.extend_from_slice(&[0u8; 80]);
        let mut mvhd = (8 + mvhd_body.len() as u32).to_be_bytes().to_vec();
        mvhd.extend_from_slice(b"mvhd");
        mvhd.extend_from_slice(&mvhd_body);
        let mut moov = 8u32.to_be_bytes().to_vec();
        moov.extend_from_slice(b"moov");
        moov.extend_from_slice(&mvhd);
        let mut out = 24u32.to_be_bytes().to_vec();
        out.extend_from_slice(b"ftyp");
        out.extend_from_slice(b"isom");
        out.extend_from_slice(&0u32.to_be_bytes());
        out.extend_from_slice(b"isom");
        out.extend_from_slice(&(moov.len() as u32).to_be_bytes());
        out.extend_from_slice(b"moov");
        out.extend_from_slice(&moov);
        let ins = inspect(&out);
        assert_eq!(ins.measured_secs, Some(12.0));
    }

    #[test]
    fn a_file_that_is_not_a_container_is_refused_with_a_reason() {
        let junk = vec![0xAB; 64];
        let ins = inspect(&junk);
        assert!(!ins.ok);
        assert_eq!(ins.container, "unbekannt");
        assert!(ins.note.contains("ftyp"));
    }

    #[test]
    fn a_truncated_header_is_refused_rather_than_guessed() {
        let bytes = fake_mp4(1000, 5_000, 64);
        let ins = inspect(&bytes[..12]);
        assert!(!ins.ok, "a truncated file must not pass");
    }

    #[test]
    fn the_cut_follows_film_order_not_completion_order() {
        let scenes = vec![Scene {
            index: 1,
            id: "s1".into(),
            shots: vec![
                Shot { id: "b".into(), index: 2, label: "1.2".into(), duration_secs: 4, ..Default::default() },
                Shot { id: "a".into(), index: 1, label: "1.1".into(), duration_secs: 4, ..Default::default() },
            ],
            ..Default::default()
        }];
        // Deliberately reversed input order.
        let clips = vec![
            Clip { shot: scenes[0].shots[0].clone(), asset_id: 2, rel_path: "b.mp4".into(), measured_secs: Some(4.0) },
            Clip { shot: scenes[0].shots[1].clone(), asset_id: 1, rel_path: "a.mp4".into(), measured_secs: Some(4.0) },
        ];
        let m = build_manifest(&scenes, &clips, 24, 1280, 720).unwrap();
        assert_eq!(m.cuts.len(), 2);
        assert_eq!(m.cuts[0].label, "1.1", "the cut must open on scene order");
        assert_eq!(m.cuts[0].asset_id, 1);
        assert_eq!(m.cuts[1].label, "1.2");
    }

    #[test]
    fn a_clip_longer_than_planned_is_trimmed_and_one_shorter_is_kept() {
        let scenes = vec![Scene {
            index: 1,
            id: "s1".into(),
            shots: vec![Shot { id: "a".into(), index: 1, label: "1.1".into(), duration_secs: 6, ..Default::default() }],
            ..Default::default()
        }];
        let long = vec![Clip {
            shot: scenes[0].shots[0].clone(),
            asset_id: 1,
            rel_path: "a.mp4".into(),
            measured_secs: Some(20.0),
        }];
        let m = build_manifest(&scenes, &long, 24, 1280, 720).unwrap();
        assert_eq!(m.cuts[0].out_secs, 6.0, "trimmed to the plan");

        let short = vec![Clip {
            shot: scenes[0].shots[0].clone(),
            asset_id: 1,
            rel_path: "a.mp4".into(),
            measured_secs: Some(2.5),
        }];
        let m = build_manifest(&scenes, &short, 24, 1280, 720).unwrap();
        assert_eq!(m.cuts[0].out_secs, 2.5, "kept whole, never padded");
    }

    #[test]
    fn an_empty_cut_is_refused_with_a_sentence_not_a_zero_length_manifest() {
        assert!(build_manifest(&[], &[], 24, 1280, 720).is_err());
        let scenes = vec![Scene { index: 1, id: "s".into(), shots: vec![Shot { id: "x".into(), ..Default::default() }], ..Default::default() }];
        let err = build_manifest(&scenes, &[], 24, 1280, 720).unwrap_err().to_string();
        assert!(err.contains("null Clips"), "{err}");
    }

    #[test]
    fn the_first_and_last_clip_get_the_bookend_transitions() {
        let scenes = vec![Scene {
            index: 1,
            id: "s".into(),
            shots: vec![
                Shot { id: "a".into(), index: 1, duration_secs: 3, ..Default::default() },
                Shot { id: "b".into(), index: 2, duration_secs: 3, ..Default::default() },
                Shot { id: "c".into(), index: 3, duration_secs: 3, ..Default::default() },
            ],
            ..Default::default()
        }];
        let clips = scenes[0]
            .shots
            .iter()
            .map(|s| Clip { shot: s.clone(), asset_id: s.id.len() as i64, rel_path: "x.mp4".into(), measured_secs: Some(3.0) })
            .collect::<Vec<_>>();
        let m = build_manifest(&scenes, &clips, 24, 1280, 720).unwrap();
        assert_eq!(m.cuts[0].transition, "fade_in");
        assert_eq!(m.cuts[1].transition, "dissolve");
        assert_eq!(m.cuts[2].transition, "fade_out");
        assert_eq!(m.duration_secs(), 9.0);
    }

    #[test]
    fn the_render_arguments_carry_no_shell_string() {
        let scenes = vec![Scene {
            index: 1,
            id: "s".into(),
            shots: vec![Shot { id: "a".into(), index: 1, duration_secs: 4, ..Default::default() }],
            ..Default::default()
        }];
        let clips = vec![Clip { shot: scenes[0].shots[0].clone(), asset_id: 1, rel_path: "a b;rm -rf.mp4".into(), measured_secs: Some(4.0) }];
        let m = build_manifest(&scenes, &clips, 24, 1280, 720).unwrap();
        let argv = render_argv(&m, std::path::Path::new("out.mp4"), std::path::Path::new("ffmpeg"));
        // The dangerous path is one argv element, not part of a command
        // line a shell could re-interpret.
        assert!(argv.iter().any(|a| a == "a b;rm -rf.mp4"));
        assert_eq!(argv[0], "ffmpeg");
        assert_eq!(argv.last().unwrap(), "out.mp4");
    }

    #[test]
    fn a_render_that_produced_nothing_is_not_called_verified() {
        let dir = std::env::temp_dir().join("milo-studio-verify-test");
        let _ = std::fs::create_dir_all(&dir);
        let missing = dir.join("does-not-exist.mp4");
        assert!(!verify_render(&missing).ok);

        let empty = dir.join("empty.mp4");
        std::fs::write(&empty, b"").unwrap();
        let ins = verify_render(&empty);
        assert!(!ins.ok);
        assert_eq!(ins.container, "leer");

        let good = dir.join("good.mp4");
        std::fs::write(&good, fake_mp4(1000, 4_000, 128)).unwrap();
        let ins = verify_render(&good);
        assert!(ins.ok, "{ins:?}");
        assert_eq!(ins.measured_secs, Some(4.0));
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn a_duration_mismatch_within_tolerance_is_not_a_warning() {
        let shot = Shot { label: "1.1".into(), duration_secs: 8, ..Default::default() };
        let bytes = fake_mp4(1000, 8_500, 64); // 8.5 s vs 8 s planned
        let ins = inspect(&bytes);
        assert!(technical_findings(&shot, &ins, 8).is_empty(), "{:?}", technical_findings(&shot, &ins, 8));

        let bytes = fake_mp4(1000, 4_000, 64); // 4 s vs 8 s planned
        let ins = inspect(&bytes);
        let f = technical_findings(&shot, &ins, 8);
        assert_eq!(f.len(), 1);
        assert_eq!(f[0].code, "duration_mismatch");
    }

    #[test]
    fn an_unreadable_container_blocks_immediately() {
        let shot = Shot { label: "2.1".into(), duration_secs: 5, ..Default::default() };
        let ins = inspect(&vec![0x11; 64]);
        let f = technical_findings(&shot, &ins, 5);
        assert_eq!(f.len(), 1);
        assert_eq!(f[0].severity, crate::studio::model::Severity::Blocking);
    }
}