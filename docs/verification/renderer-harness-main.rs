// Standalone harness. The two renderer functions below are sliced verbatim
// out of apps/desktop/src-tauri/src/main.rs by the calling script, so this
// tests the shipped text and not a retyped copy.
//
// `redact_secrets` is a reduced copy of model_fabric::error::redact_secrets:
// only the `sk-` prefix pass, because every fixture here uses that shape.
// What this harness proves is the renderer arithmetic (caps, marker
// survival, redaction call sites), not the full redactor.

const MAX_SEARCH_OUTPUT_BYTES: usize = 4 * 1024;
const TRUNCATION_MARKER: &str = "\n.truncated";
const MAX_AUDIT_OUTPUT_BYTES: usize = 8 * 1024;

fn redact_secrets(s: &str) -> String {
    let prefix = "sk-";
    let mut out = String::with_capacity(s.len());
    let mut i = 0usize;
    let bytes = s.as_bytes();
    while i < s.len() {
        if s[i..].starts_with(prefix) {
            let mut j = i + prefix.len();
            let mut consumed = 0usize;
            while j < s.len() && consumed < 64 {
                let c = bytes[j] as char;
                if c.is_ascii_alphanumeric() || c == '_' || c == '-' || c == '.' {
                    j += 1;
                    consumed += 1;
                } else {
                    break;
                }
            }
            if consumed >= 4 {
                out.push_str(prefix);
                out.push_str("[redacted]");
                i = j;
                continue;
            }
        }
        let ch = s[i..].chars().next().unwrap_or('?');
        out.push(ch);
        i += ch.len_utf8();
    }
    out
}

fn truncate_utf8(s: &str, max: usize) -> String {
    if s.len() <= max { return s.to_string(); }
    let mut cut = max;
    while cut > 0 && !s.is_char_boundary(cut) { cut -= 1; }
    s[..cut].to_string()
}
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
        let room = MAX_SEARCH_OUTPUT_BYTES
            .saturating_sub(out.len() + 1 + TRUNCATION_MARKER.len());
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
            Some(p) if !p.is_empty() => format!(" — {}", redact_secrets(p)),
            _ => String::new(),
        };
        let line = format!(
            "  #{id} {} {at_unix}{note}\n",
            redact_secrets(event)
        );
        // Reserve the marker *before* deciding the row fits. The previous
        // order — write the row, notice the cap, append the marker, then
        // truncate — put the marker past the cut every single time, so a
        // cut list never said it was cut.
        let room = MAX_AUDIT_OUTPUT_BYTES
            .saturating_sub(out.len() + TRUNCATION_MARKER.len());
        if line.len() > room {
            out.push_str(TRUNCATION_MARKER);
            break;
        }
        out.push_str(&line);
    }
    truncate_utf8(&out, MAX_AUDIT_OUTPUT_BYTES)
}


fn main() {
    let secret = "sk-proj-AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA";

    // ---- /search -------------------------------------------------------
    let hits: Vec<String> = (0..400)
        .map(|i| format!("src/file{i}.rs:{}", "match needle ".repeat(12)))
        .collect();
    let out = render_search_hits("needle", &hits, 400, false);
    assert!(out.len() <= MAX_SEARCH_OUTPUT_BYTES,
        "search: output {} exceeds {} ", out.len(), MAX_SEARCH_OUTPUT_BYTES);
    assert!(out.contains(".truncated"), "search: truncation must be visible");
    assert!(out.trim_end().ends_with(".truncated"),
        "search: marker must be last, got: {:?}", &out[out.len().saturating_sub(60)..]);
    println!("OK search: 400 hits bounded at {} bytes, marker last", out.len());

    let hits = vec![format!("src/keys.rs: const K = \"{secret}\";")];
    let out = render_search_hits("K", &hits, 1, false);
    assert!(!out.contains(secret), "search: excerpt leaked the secret: {out}");
    assert!(out.contains("src/keys.rs"), "search: hit path dropped");
    println!("OK search: hit excerpt redacted, path kept");

    let out = render_search_hits(secret, &[], 12, false);
    assert!(!out.contains(secret), "search: query leaked the secret: {out}");
    assert!(out.contains("no hits"), "search: empty result must say so");
    println!("OK search: unredacted query echo fixed");

    let out = render_search_hits("q", &["hit".to_string()], 9_000, true);
    assert!(out.contains("(truncated)"), "search: capped scan must say so");
    assert!(!out.contains(".truncated"), "search: one hit is not a cut list");
    println!("OK search: scan-truncation distinct from output-truncation");

    // A single hit larger than the whole cap: must keep as much as fits,
    // then say it was cut. Old code printed the raw hit and truncated the
    // marker away.
    let huge = vec![format!("src/big.rs: {}", "z".repeat(6000))];
    let out = render_search_hits("z", &huge, 1, false);
    assert!(out.len() <= MAX_SEARCH_OUTPUT_BYTES, "search: huge hit breached cap");
    assert!(out.trim_end().ends_with(".truncated"), "search: huge hit lost marker");
    assert!(out.contains("src/big.rs"), "search: huge hit lost its path");
    println!("OK search: single oversized hit bounded at {} bytes, path kept", out.len());

    // ---- /audit --------------------------------------------------------
    let rows = vec![(
        7i64,
        format!("exec:{secret}"),
        Some("harmless".to_string()),
        1_700_000_000i64,
    )];
    let out = render_audit_rows(&rows);
    assert!(!out.contains(secret), "audit: event name leaked the secret: {out}");
    assert!(out.contains("#7"), "audit: row id missing");
    assert!(out.contains("exec:"), "audit: event name missing");
    assert!(out.contains("harmless"), "audit: payload dropped");
    println!("OK audit: secret in event name masked, payload kept");

    let rows = vec![(8i64, "workspace_bound".into(), Some(secret.into()), 1i64)];
    let out = render_audit_rows(&rows);
    assert!(!out.contains(secret), "audit: payload leaked the secret: {out}");
    println!("OK audit: secret in payload masked");

    assert!(render_audit_rows(&[]).contains("no entries"),
        "audit: empty log must say so");
    println!("OK audit: empty log is a sentence");

    let many: Vec<(i64, String, Option<String>, i64)> = (0..500)
        .map(|i| (i, format!("event_{i}_{}", "x".repeat(64)), Some("y".repeat(64)), 1))
        .collect();
    let out = render_audit_rows(&many);
    assert!(out.len() <= MAX_AUDIT_OUTPUT_BYTES,
        "audit: output {} exceeds {}", out.len(), MAX_AUDIT_OUTPUT_BYTES);
    assert!(out.contains("truncated"), "audit: a cut-off list must say so");
    assert!(out.trim_end().ends_with(".truncated"),
        "audit: marker must survive the cut it announces, tail: {:?}",
        &out[out.len().saturating_sub(60)..]);
    assert!(std::str::from_utf8(out.as_bytes()).is_ok(), "audit: invalid UTF-8");
    println!("OK audit: 500 rows bounded at {} bytes, marker last", out.len());

    // The old ordering must actually be reproducible as a failure, so the
    // regression is understood rather than assumed: simulate it.
    let mut old = format!("audit: {} entry/entries (newest first)\n", many.len());
    for (id, event, payload, at) in &many {
        let note = match payload { Some(p) if !p.is_empty() => format!(" - {}", p), _ => String::new() };
        old.push_str(&format!("  #{id} {event} {at}{note}\n"));
        if old.len() >= MAX_AUDIT_OUTPUT_BYTES { old.push_str("  ... truncated\n"); break; }
    }
    let old = truncate_utf8(&old, MAX_AUDIT_OUTPUT_BYTES);
    assert!(!old.contains("truncated"),
        "the old ordering was supposed to lose its marker; it did not - re-derive the bug");
    println!("OK audit: old ordering reproduces the lost marker (bug confirmed, fixed)");

    println!("\nrenderer harness: all assertions passed");
}