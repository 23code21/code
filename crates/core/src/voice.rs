// Milo — Local-first coding agent.
// Copyright (c) Milo. All rights reserved.
//
// Cross-platform text-to-speech via the host OS.
//
//   Windows  → PowerShell + System.Speech
//   macOS    → /usr/bin/say
//   Linux    → espeak-ng, then espeak, then spd-say, then festival,
//              then flite
//
// Never blocks the runtime: the OS binary is spawned as a child
// process and awaited under a timeout. If no TTS binary is found,
// `available()` returns false and `speak()` returns a clear error.
//
// Hardening in this revision:
//   * **PowerShell string escaping is now correct.** The old helper
//     escaped `$` and backtick as if the payload were interpolated
//     inside double quotes. But the payload is placed inside
//     single-quoted PowerShell strings, where `$` and backtick are
//     literals. Escaping them produced a string that the synthesizer
//     read literally as "backtick dollar env …" — corrupting the
//     spoken text. The helper now escapes only `'` (as `''`), which is
//     the sole escape required inside a single-quoted PowerShell
//     string.
//   * **Every child process is killed on drop.** `tokio::process` is
//     configured with `kill_on_drop(true)`, and `speak()` wraps the
//     child in a wall-clock timeout. A hung `espeak-ng` or `say` no
//     longer leaks a process.
//   * **`probe()` has its own timeout.** A stuck `powershell.exe`
//     launch does not stall agent startup.
//   * **`truncate_chars` counts characters, not bytes.** The byte
//     slice is taken at a char boundary via `char_indices` so
//     `speak()` can never panic on multi-byte input.
//   * **`normalize` strips Unicode control characters and bidi
//     overrides** so RTL/LTR override marks cannot confuse a TTS
//     engine, and it bounds the output to `MAX_TTS_CHARS` characters
//     before it leaves the module.
//
// Speech-to-text (the `listen` direction) is the mirror of the above
// and follows the same host-OS contract, never a fake engine:
//
//   Windows  → PowerShell + System.Speech.Recognition (offline, uses
//              the installed OS recognizers and the default input
//              device)
//   macOS    → not implemented in this revision: reports
//              `input_available() == false` and returns a typed error
//   Linux    → ditto (no bundled pocketsphinx/vosk dependency is
//              declared in this workspace)
//
// Honesty contract: `input_available()` is `false` on every platform
// without a real recognizer, so the UI can disable its microphone
// control with a reason instead of pretending to transcribe.
//   * **`sh_quote` produces a POSIX-safe single-quoted string.**
//     Backslashes, `$`, and backticks are all literal inside POSIX
//     single quotes; only `'` requires the `'\''` dance.
//   * **The Festival stdin path writes the entire script before
//     waiting.** The old version could race the child if the pipe
//     buffer filled.

use anyhow::{anyhow, Result};
use std::time::Duration;

/// Maximum number of characters handed to any TTS engine.
const MAX_TTS_CHARS: usize = 2_000;
/// Wall-clock budget for a probe call.
const PROBE_TIMEOUT: Duration = Duration::from_secs(3);
/// Wall-clock budget for a speak call.
const SPEAK_TIMEOUT: Duration = Duration::from_secs(60);

// ============================================================================
// SPEECH INPUT (speech-to-text)
// ============================================================================

/// Maximum number of characters returned by speech recognition.
pub const MAX_STT_CHARS: usize = 2_000;

/// Wall-clock budget for a listen call. The recognizer itself is given
/// a strictly smaller budget; this is the hard backstop that also
/// covers a hung PowerShell launch.
pub const LISTEN_TIMEOUT: Duration = Duration::from_secs(30);

/// Budget handed to the OS recognizer (strictly below
/// [`LISTEN_TIMEOUT`] so a normal "nothing was said" answer returns
/// instead of being killed).
const RECOGNIZE_BUDGET_SECS: u64 = 20;

/// Sentinel the Windows recognizer prints when the budget elapsed
/// without a recognized phrase. Translated to a typed error, never to
/// an empty-but-successful transcript.
const NO_SPEECH_MARKER: &str = "__MILO_NO_SPEECH__";

// ============================================================================
// CHILD PROCESS ENVIRONMENT
// ============================================================================

/// Environment variables a speech child process may see.
///
/// A text-to-speech engine is an ordinary executable on the host: the
/// PowerShell `System.Speech` assembly, macOS `say`, `espeak-ng`,
/// `festival`. None of them needs an API key, and none of them should
/// ever see one: the parent process holds `MILO_DEEPSEEK_KEY` and
/// friends, and a speech engine that reads text from disk is exactly the
/// kind of program that should not be handed the credentials of the
/// session it happens to run in.
///
/// The list is the base set the other spawn sites use (see
/// `docs/verification/env-allowlist-check.js`): the system directories
/// the CRT and the .NET runtime need, the user's home, the locale, and
/// the temporary directory. Nothing else is inherited.
const VOICE_KEPT_ENV: &[&str] = &[
    "PATH",
    "HOME",
    "USER",
    "LOGNAME",
    "LANG",
    "LC_ALL",
    "LC_CTYPE",
    "TZ",
    "TMPDIR",
    "TEMP",
    "TMP",
    // Windows: the CRT, the CLR and most Windows programs resolve the
    // system directory through these. `USERPROFILE` is the default home
    // when `HOME` is unset, which is the normal case on stock Windows.
    "SYSTEMROOT",
    "WINDIR",
    "SYSTEMDRIVE",
    "COMSPEC",
    "PATHEXT",
    "USERPROFILE",
    "HOMEDRIVE",
    "HOMEPATH",
    "APPDATA",
    "LOCALAPPDATA",
    "PSModulePath",
];

/// A child process that sees only [`VOICE_KEPT_ENV`].
///
/// Every speech child goes through here. The environment is cleared
/// first: an allowlist that only *adds* variables to the inherited set
/// is not an allowlist.
fn speech_command(program: &str) -> tokio::process::Command {
    let mut cmd = crate::childproc::cmd_async(program);
    cmd.env_clear();
    for &name in VOICE_KEPT_ENV {
        if let Ok(v) = std::env::var(name) {
            cmd.env(name, v);
        }
    }
    cmd
}

// ============================================================================
// AVAILABILITY
// ============================================================================

/// Whether a working TTS backend is available on this host.
pub async fn available() -> bool {
    tokio::time::timeout(PROBE_TIMEOUT, imp::probe())
        .await
        .unwrap_or(false)
}

// ============================================================================
// PUBLIC ENTRY
// ============================================================================

/// Speak `text` through the host TTS engine. Returns an error if no
/// backend is available or the backend exits non-zero. Empty or
/// whitespace-only input is a no-op.
pub async fn speak(text: &str) -> Result<()> {
    let clean = normalize(text);
    if clean.is_empty() {
        return Ok(());
    }
    let payload = truncate_chars(&clean, MAX_TTS_CHARS);
    match tokio::time::timeout(SPEAK_TIMEOUT, imp::speak(&payload)).await {
        Ok(r) => r,
        Err(_) => Err(anyhow!(
            "TTS backend exceeded {}s wall-clock budget",
            SPEAK_TIMEOUT.as_secs()
        )),
    }
}

// ============================================================================
// PUBLIC ENTRY — SPEECH INPUT
// ============================================================================

/// Whether a working speech-recognition backend exists on this host.
///
/// `false` means the microphone control must stay disabled with a
/// reason. It is never a placeholder for a working engine.
pub async fn input_available() -> bool {
    tokio::time::timeout(PROBE_TIMEOUT, imp::probe_input())
        .await
        .unwrap_or(false)
}

/// Listen once and return the recognized text.
///
/// Returns a typed error when no recognizer exists, when the engine
/// budget elapsed without a phrase, or when the child failed. It never
/// returns an empty string as a success.
pub async fn listen() -> Result<String> {
    match tokio::time::timeout(LISTEN_TIMEOUT, imp::listen()).await {
        Ok(Ok(text)) => {
            let clean = normalize(&text);
            if clean.is_empty() {
                return Err(anyhow!("speech recognizer returned no usable text"));
            }
            Ok(truncate_chars(&clean, MAX_STT_CHARS))
        }
        Ok(Err(e)) => Err(e),
        Err(_) => Err(anyhow!(
            "speech recognizer exceeded {}s wall-clock budget",
            LISTEN_TIMEOUT.as_secs()
        )),
    }
}

// ============================================================================
// SHARED HELPERS
// ============================================================================

/// Escapes a string for inclusion inside a PowerShell *single-quoted*
/// string.
///
/// Inside single quotes, PowerShell treats every character literally
/// except `'`, which is escaped by doubling it. Backtick and `$` are
/// literal and must NOT be escaped, or the spoken text is corrupted.
fn ps_quote(text: &str) -> String {
    text.replace('\'', "''")
}

/// Wraps a string in POSIX single quotes, escaping embedded single
/// quotes with the standard `'\''` idiom. The result is safe to embed
/// in an `sh -c` script or a `festival` `(SayText …)` form.
#[cfg(any(not(windows), test))]
fn sh_quote(text: &str) -> String {
    format!("'{}'", text.replace('\'', "'\\''"))
}

/// Collapses whitespace, strips Unicode control characters, and
/// removes bidi override marks. Never returns a string longer than
/// `text.len()`, and often shorter.
fn normalize(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    let mut last_was_space = false;
    for ch in text.chars() {
        // Drop C0/C1 control characters except common whitespace.
        if ch.is_control() && ch != '\n' && ch != '\t' {
            continue;
        }
        // Drop zero-width and bidi-control format characters.
        if matches!(
            ch,
            '\u{200B}'..='\u{200F}' | '\u{202A}'..='\u{202E}' | '\u{2066}'..='\u{2069}'
        ) {
            continue;
        }
        if matches!(ch, '\n' | '\t' | ' ') {
            if !last_was_space {
                out.push(' ');
                last_was_space = true;
            }
        } else {
            out.push(ch);
            last_was_space = false;
        }
    }
    out.trim().to_string()
}

/// Truncates `s` to at most `max` *characters*. Always returns a valid
/// UTF-8 string, regardless of multi-byte input.
fn truncate_chars(s: &str, max: usize) -> String {
    if s.chars().count() <= max {
        return s.to_string();
    }
    let mut byte_end = 0usize;
    for (count, (i, c)) in s.char_indices().enumerate() {
        if count >= max {
            break;
        }
        byte_end = i + c.len_utf8();
    }
    s.get(..byte_end).unwrap_or_default().to_string()
}

// ============================================================================
// WINDOWS
// ============================================================================

#[cfg(windows)]
mod imp {
    use super::{ps_quote, truncate_chars, NO_SPEECH_MARKER, PROBE_TIMEOUT, RECOGNIZE_BUDGET_SECS};
    use anyhow::anyhow;
    use std::process::Stdio;

    pub async fn probe() -> bool {
        // Kill the probe on drop if it hangs.
        let fut = super::speech_command("powershell")
            .arg("-NoProfile")
            .arg("-NonInteractive")
            .arg("-Command")
            .arg("$PSVersionTable.PSVersion.Major")
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .stdin(Stdio::null())
            .kill_on_drop(true)
            .status();
        match tokio::time::timeout(PROBE_TIMEOUT, fut).await {
            Ok(Ok(s)) => s.success(),
            _ => false,
        }
    }

    pub async fn speak(text: &str) -> anyhow::Result<()> {
        let escaped = ps_quote(text);
        // The payload is placed inside single quotes, so the only
        // escape required is doubling `'`. Backtick and `$` are
        // literal.
        let script = format!(
            "$ErrorActionPreference='Stop'; \
             Add-Type -AssemblyName System.Speech; \
             $s = New-Object System.Speech.Synthesis.SpeechSynthesizer; \
             $s.Rate = 0; $s.Volume = 100; \
             $s.Speak('{escaped}');"
        );

        let status = super::speech_command("powershell")
            .arg("-NoProfile")
            .arg("-NonInteractive")
            .arg("-WindowStyle")
            .arg("Hidden")
            .arg("-Command")
            .arg(&script)
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .stdin(Stdio::null())
            .kill_on_drop(true)
            .status()
            .await
            .map_err(|e| anyhow!("failed to launch PowerShell TTS: {e}"))?;

        if !status.success() {
            return Err(anyhow!("PowerShell TTS exited {:?}", status.code()));
        }
        Ok(())
    }

    /// PowerShell one-liner that only reports whether a recognizer can
    /// be constructed. Never prints a transcript.
    const PROBE_INPUT_SCRIPT: &str = concat!(
        "$ErrorActionPreference='Stop'; ",
        "Add-Type -AssemblyName System.Speech; ",
        "$e = New-Object System.Speech.Recognition.SpeechRecognitionEngine; ",
        "$n = $e.InstalledRecognizers().Count; ",
        "$e.Dispose(); ",
        "if ($n -gt 0) { 'ok' } else { throw 'no recognizer installed' }",
    );

    pub async fn probe_input() -> bool {
        let fut = super::speech_command("powershell")
            .arg("-NoProfile")
            .arg("-NonInteractive")
            .arg("-WindowStyle")
            .arg("Hidden")
            .arg("-Command")
            .arg(PROBE_INPUT_SCRIPT)
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .stdin(Stdio::null())
            .kill_on_drop(true)
            .output();
        match tokio::time::timeout(PROBE_TIMEOUT, fut).await {
            Ok(Ok(out)) => out.status.success(),
            _ => false,
        }
    }

    /// Listen once through the offline System.Speech recognizer.
    ///
    /// The script prints either the recognized text or
    /// [`NO_SPEECH_MARKER`]; both the NUL and the marker are handled
    /// before the text ever reaches `normalize`.
    pub async fn listen() -> anyhow::Result<String> {
        let script = format!(
            "$ErrorActionPreference='Stop'; \
             Add-Type -AssemblyName System.Speech; \
             $e = New-Object System.Speech.Recognition.SpeechRecognitionEngine; \
             if ($e.InstalledRecognizers().Count -lt 1) {{ $e.Dispose(); throw 'no recognizer installed' }}; \
             $e.LoadGrammar((New-Object System.Speech.Recognition.DictationGrammar)); \
             $e.SetInputToDefaultAudioDevice(); \
             try {{ \
               $r = $e.Recognize([TimeSpan]::FromSeconds({RECOGNIZE_BUDGET_SECS})); \
               if ($null -eq $r) {{ '{NO_SPEECH_MARKER}' }} else {{ $r.Text }} \
             }} finally {{ $e.Dispose() }}"
        );

        let out = super::speech_command("powershell")
            .arg("-NoProfile")
            .arg("-NonInteractive")
            .arg("-WindowStyle")
            .arg("Hidden")
            .arg("-Command")
            .arg(&script)
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .stdin(Stdio::null())
            .kill_on_drop(true)
            .output()
            .await
            .map_err(|e| anyhow!("failed to launch PowerShell speech recognition: {e}"))?;

        if !out.status.success() {
            let err = String::from_utf8_lossy(&out.stderr);
            let trimmed = err.trim();
            let detail = if trimmed.is_empty() {
                String::new()
            } else {
                format!(": {}", truncate_chars(trimmed, 300))
            };
            return Err(anyhow!(
                "speech recognition failed (exit {:?}){detail}",
                out.status.code()
            ));
        }

        // BUGFIX (mid-character split). The old code sliced the
        // collected bytes at a fixed offset:
        //
        //     &stdout[..stdout.len().min(MAX_RECOGNIZER_OUTPUT_BYTES)]
        //
        // That offset is not a UTF-8 boundary, so any dictation longer
        // than the cap had its last character cut in half and
        // `from_utf8_lossy` inserted U+FFFD into the text the user
        // then sent to the agent. It also claimed a memory bound it
        // did not enforce: `output()` buffers the whole child stream
        // BEFORE this slice runs, so a runaway recognizer had already
        // spent the memory.
        //
        // What actually bounds this path:
        //   * `LISTEN_TIMEOUT` in `listen()` caps wall-clock collection.
        //   * `MAX_STT_CHARS` caps characters leaving the module.
        //   * `normalize()` above strips control/bidi characters.
        // The byte slice is dropped entirely — decode lossily over
        // everything, then let `truncate_chars` cut on a character
        // boundary. No split character can be manufactured.
        let stdout = out.stdout;
        if stdout.is_empty() {
            return Err(anyhow!("recognizer produced no stdout"));
        }
        // Lossy decode, never a panic on non-UTF8 output. `truncate_chars`
        // in `listen()` applies the real, character-aligned cap.
        let text = String::from_utf8_lossy(&stdout).trim().to_string();
        if text.is_empty() || text == NO_SPEECH_MARKER {
            return Err(anyhow!(
                "nothing recognized within {RECOGNIZE_BUDGET_SECS}s"
            ));
        }
        Ok(text)
    }
}

// ============================================================================
// MACOS
// ============================================================================

#[cfg(target_os = "macos")]
mod imp {
    use anyhow::anyhow;
    use std::process::Stdio;

    const SAY: &str = "/usr/bin/say";

    pub async fn probe() -> bool {
        tokio::fs::metadata(SAY).await.is_ok()
    }

    pub async fn speak(text: &str) -> anyhow::Result<()> {
        let status = super::speech_command(SAY)
            .arg(text)
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .kill_on_drop(true)
            .status()
            .await
            .map_err(|e| anyhow!("failed to launch say: {e}"))?;

        if !status.success() {
            return Err(anyhow!("say exited {:?}", status.code()));
        }
        Ok(())
    }

    /// No offline recognizer is declared for macOS in this workspace.
    pub async fn probe_input() -> bool {
        false
    }

    pub async fn listen() -> anyhow::Result<String> {
        Err(anyhow!(
            "speech input is not available on macOS \
             (no offline recognizer is bundled)"
        ))
    }
}

// ============================================================================
// LINUX + OTHER UNIX
// ============================================================================

#[cfg(all(unix, not(target_os = "macos")))]
mod imp {
    use super::sh_quote;
    use anyhow::anyhow;
    use std::process::Stdio;

    const CANDIDATES: &[&str] = &["espeak-ng", "espeak", "spd-say", "festival", "flite"];

    pub async fn probe() -> bool {
        pick().await.is_some()
    }

    async fn pick() -> Option<&'static str> {
        for name in CANDIDATES {
            if which(name).await {
                return Some(name);
            }
        }
        None
    }

    async fn which(name: &str) -> bool {
        super::speech_command("which")
            .arg(name)
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .kill_on_drop(true)
            .status()
            .await
            .map(|s| s.success())
            .unwrap_or(false)
    }

    pub async fn speak(text: &str) -> anyhow::Result<()> {
        let bin = pick().await.ok_or_else(|| {
            anyhow!(
                "no TTS backend available \
                 (tried espeak-ng, espeak, spd-say, festival, flite)"
            )
        })?;

        if bin == "festival" {
            return speak_festival(text).await;
        }

        let mut cmd = super::speech_command(bin);
        match bin {
            "espeak-ng" | "espeak" => {
                cmd.arg("-s").arg("175").arg(text);
            }
            "spd-say" => {
                cmd.arg("-w").arg(text);
            }
            "flite" => {
                cmd.arg("-t").arg(text);
            }
            _ => {
                cmd.arg(text);
            }
        }
        cmd.stdout(Stdio::null())
            .stderr(Stdio::null())
            .stdin(Stdio::null())
            .kill_on_drop(true);

        let status = cmd
            .status()
            .await
            .map_err(|e| anyhow!("failed to launch {bin}: {e}"))?;
        if !status.success() {
            return Err(anyhow!("{bin} exited {:?}", status.code()));
        }
        Ok(())
    }

    async fn speak_festival(text: &str) -> anyhow::Result<()> {
        use tokio::io::AsyncWriteExt;

        let mut child = super::speech_command("festival")
            .stdin(Stdio::piped())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .kill_on_drop(true)
            .spawn()
            .map_err(|e| anyhow!("failed to launch festival: {e}"))?;

        if let Some(mut stdin) = child.stdin.take() {
            let script = format!("(SayText {})\n", sh_quote(text));
            // Write the entire script before dropping the handle, so
            // the child sees EOF on stdin.
            if let Err(e) = stdin.write_all(script.as_bytes()).await {
                return Err(anyhow!("failed to write to festival stdin: {e}"));
            }
            let _ = stdin.flush().await;
            drop(stdin);
        }

        let status = child
            .wait()
            .await
            .map_err(|e| anyhow!("festival wait: {e}"))?;
        if !status.success() {
            return Err(anyhow!("festival exited {:?}", status.code()));
        }
        Ok(())
    }

    /// No offline recognizer is declared for Linux in this workspace.
    pub async fn probe_input() -> bool {
        false
    }

    pub async fn listen() -> anyhow::Result<String> {
        Err(anyhow!(
            "speech input is not available on Linux \
             (no offline recognizer is bundled)"
        ))
    }
}

// ============================================================================
// OTHER PLATFORMS
// ============================================================================

#[cfg(not(any(windows, target_os = "macos", unix)))]
mod imp {
    use anyhow::{anyhow, Result};

    pub async fn probe() -> bool {
        false
    }

    pub async fn speak(_text: &str) -> Result<()> {
        Err(anyhow!("TTS is not supported on this platform"))
    }

    pub async fn probe_input() -> bool {
        false
    }

    pub async fn listen() -> anyhow::Result<String> {
        Err(anyhow!("speech input is not supported on this platform"))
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

    /// A speech child must not inherit the parent's environment.
    ///
    /// The parent holds the session's credentials; a TTS engine is an
    /// ordinary executable and has no business seeing them. This test
    /// runs a child through [`speech_command`] and checks that a canary
    /// set in the parent does not reach it.
    #[tokio::test]
    async fn a_speech_child_does_not_see_the_parent_environment() {
        const CANARY: &str = "MILO_VOICE_ENV_CANARY";
        // The process environment is global: the guard keeps this test
        // from racing another one that reads or writes it.
        let _g = crate::kill_switch::test_guard();
        std::env::set_var(CANARY, "leaked");

        let mut cmd = speech_command(if cfg!(windows) { "cmd" } else { "sh" });
        if cfg!(windows) {
            cmd.arg("/c").arg("echo").arg("%MILO_VOICE_ENV_CANARY%");
        } else {
            cmd.arg("-c").arg("echo $MILO_VOICE_ENV_CANARY");
        }
        let out = cmd.output().await.expect("the child runs");
        std::env::remove_var(CANARY);

        let text = String::from_utf8_lossy(&out.stdout);
        assert!(
            !text.contains("leaked"),
            "the child saw the parent environment: {text}"
        );
    }

    // ---------------------------------------------------------------
    // Escaping
    // ---------------------------------------------------------------

    #[test]
    fn ps_quote_escapes_single_quote() {
        assert_eq!(ps_quote("don't"), "don''t");
        assert_eq!(ps_quote("it's a 'test'"), "it''s a ''test''");
    }

    #[test]
    fn ps_quote_leaves_dollar_and_backtick_alone() {
        // Regression: the old helper escaped `$` and backtick, which
        // corrupted the spoken text because the payload sits inside
        // single quotes.
        assert_eq!(ps_quote("$env:PATH"), "$env:PATH");
        assert_eq!(ps_quote("back`tick"), "back`tick");
    }

    #[test]
    fn sh_quote_wraps_and_escapes() {
        assert_eq!(sh_quote("hello"), "'hello'");
        assert_eq!(sh_quote("it's"), "'it'\\''s'");
        // `$`, backtick, backslash are literal inside POSIX single
        // quotes and must not be touched.
        assert_eq!(sh_quote("$HOME"), "'$HOME'");
        assert_eq!(sh_quote("a\\b"), "'a\\b'");
    }

    // ---------------------------------------------------------------
    // Normalization
    // ---------------------------------------------------------------

    #[test]
    fn normalize_collapses_whitespace() {
        assert_eq!(normalize("hello    world"), "hello world");
        assert_eq!(normalize("a\n\n\nb"), "a b");
        assert_eq!(
            normalize("  leading and trailing  "),
            "leading and trailing"
        );
    }

    #[test]
    fn normalize_drops_control_chars() {
        assert_eq!(normalize("a\u{0007}b"), "ab");
        assert_eq!(normalize("a\u{001B}[31mred"), "a[31mred");
    }

    #[test]
    fn normalize_drops_bidi_overrides() {
        assert_eq!(normalize("a\u{202E}b"), "ab");
        assert_eq!(normalize("a\u{200E}b"), "ab");
        assert_eq!(normalize("a\u{2066}b\u{2069}c"), "abc");
    }

    #[test]
    fn normalize_empty_input() {
        assert!(normalize("").is_empty());
        assert!(normalize("   \n\t  ").is_empty());
    }

    // ---------------------------------------------------------------
    // Truncation
    // ---------------------------------------------------------------

    #[test]
    fn truncate_chars_respects_utf8() {
        let s = "grüß dich";
        let t = truncate_chars(s, 4);
        assert_eq!(t.chars().count(), 4);
        assert!(s.starts_with(&t));
    }

    #[test]
    fn truncate_chars_short_string_unchanged() {
        assert_eq!(truncate_chars("short", 100), "short");
    }

    #[test]
    fn truncate_chars_exact_boundary() {
        // Two-character string, cap of 2: no truncation.
        assert_eq!(truncate_chars("ab", 2), "ab");
        // Three-character string, cap of 2: one character removed.
        assert_eq!(truncate_chars("abc", 2), "ab");
    }

    #[test]
    fn truncate_chars_handles_multibyte_correctly() {
        // Four-byte chars must be sliced on a char boundary.
        let s = "𝕏𝕐ℤ";
        let t = truncate_chars(s, 2);
        assert_eq!(t.chars().count(), 2);
        assert_eq!(t, "𝕏𝕐");
    }

    #[test]
    fn truncate_chars_cap_zero() {
        assert_eq!(truncate_chars("anything", 0), "");
    }

    // ---------------------------------------------------------------
    // Public entry
    // ---------------------------------------------------------------

    #[tokio::test]
    async fn speak_empty_is_ok() {
        assert!(speak("").await.is_ok());
        assert!(speak("   ").await.is_ok());
        assert!(speak("\u{202E}\u{200B}").await.is_ok());
    }
}
