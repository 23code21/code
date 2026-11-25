//! Assembly tests: a film cut from real clips, with the real ffmpeg.
//!
//! WHY THIS FILE EXISTS
//!
//! Everything else in this module is tested with a fixture. The ASSEMBLY is
//! the one step that runs a real program on real files: it normalises every
//! clip, concatenates them, and PROBES the result to decide whether the
//! delivery is real. A bug there is invisible to every other test, and it is
//! the last step before the user has a film.
//!
//! The clips are made BY ffmpeg (`lavfi` colour sources), so the test needs
//! no asset store, no provider and no key - and the file it produces is a
//! genuine H.264 MP4 that ffmpeg itself measures back.
//!
//! The test is `#[ignore]`d, the way this repository handles a test that
//! needs a tool: it is VISIBLY not-run, never a silent green. Run it with
//!
//! ```text
//! cargo test -p milo-core --lib -- --ignored
//! ```
//!
//! and it FAILS if ffmpeg or ffprobe is missing, because a test that quietly
//! does nothing is worse than no test.

use std::path::Path;

use super::assembly::{find_ffmpeg, find_ffprobe, render};
use super::domain::{EditManifest, ManifestClip};

/// One second of solid colour, encoded by ffmpeg.
fn make_clip(ffmpeg: &Path, out: &Path, colour: &str) {
    let source = format!("color=c={colour}:s=320x240:r=24:d=1");
    let output = crate::childproc::cmd(ffmpeg)
        .args([
            "-y", "-f", "lavfi", "-i", &source, "-c:v", "libx264", "-pix_fmt", "yuv420p", "-an",
        ])
        .arg(out)
        .output()
        .expect("ffmpeg runs");
    assert!(
        output.status.success(),
        "ffmpeg could not make the test clip: {}",
        String::from_utf8_lossy(&output.stderr)
    );
}

#[tokio::test]
#[ignore = "needs ffmpeg and ffprobe on PATH; run with --ignored"]
async fn two_clips_are_cut_into_one_film_and_the_result_is_probed() {
    let ffmpeg = find_ffmpeg().expect("ffmpeg is on PATH");
    find_ffprobe().expect("ffprobe is on PATH");

    let dir = tempfile::tempdir().expect("tempdir");
    let media = dir.path().join("media");
    std::fs::create_dir_all(&media).expect("the media directory is created");
    make_clip(&ffmpeg, &media.join("a.mp4"), "red");
    make_clip(&ffmpeg, &media.join("b.mp4"), "blue");

    let mut manifest = EditManifest::new("Der Nebelhafen", "16:9");
    for (i, name) in ["a.mp4", "b.mp4"].iter().enumerate() {
        manifest.clips.push(ManifestClip {
            order: i,
            shot_key: format!("S1-K{}", i + 1),
            scene_key: "S1".into(),
            asset_id: i as i64 + 1,
            rel_path: (*name).to_string(),
            sha256: String::new(),
            duration_secs: 1.0,
            has_audio: false,
            transition_in: "cut".into(),
        });
    }
    manifest.recompute();

    let out = dir.path().join("film.mp4");
    let outcome = render(&manifest, &media, &out, &dir.path().join("scratch"))
        .await
        .expect("the renderer runs");

    assert!(
        outcome.is_delivered(),
        "the film was not delivered: {:?}",
        outcome
    );
    assert!(out.exists(), "the file is on disk: {}", out.display());

    // The delivery is VERIFIED, not just written: ffmpeg measured it back.
    let probe = outcome.probe.expect("the delivered file was probed");
    assert!(
        probe.is_playable(),
        "the delivered file is playable: {:?}",
        probe
    );
    assert!(
        (probe.duration_secs - 2.0).abs() < 0.5,
        "the film is two seconds long: {}",
        probe.duration_secs
    );
    assert_eq!(probe.width, manifest.width, "the width is the manifest's");
    assert_eq!(
        probe.height, manifest.height,
        "the height is the manifest's"
    );
    assert!(probe.byte_size > 0, "the file has bytes in it");
}

#[tokio::test]
#[ignore = "needs ffmpeg and ffprobe on PATH; run with --ignored"]
async fn an_empty_manifest_is_refused_rather_than_producing_an_empty_film() {
    let dir = tempfile::tempdir().expect("tempdir");
    let media = dir.path().join("media");
    std::fs::create_dir_all(&media).expect("the media directory is created");

    let manifest = EditManifest::new("Der Nebelhafen", "16:9");
    let out = dir.path().join("film.mp4");

    let err = render(&manifest, &media, &out, &dir.path().join("scratch"))
        .await
        .expect_err("an empty cut is not a film");
    assert!(
        err.to_string().contains("no clips"),
        "the refusal names the cause: {}",
        err
    );
    assert!(!out.exists(), "no file is written for a refused cut");
}
