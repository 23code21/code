// Standalone proof for the truncated credit display.
//
// `crates/core/src/billing.rs` truncated a micro-amount to two decimals
// instead of rounding it, so a charge of 5_000 to 9_999 micro read as
// "0.00 cr" - and `format_credits_exact`, which appends the exact
// figure only below 5_000, did not append it either. The amount was
// gone in both places.
//
// The probe replicates the OLD and the NEW implementation side by side
// and checks the values the crate's own test pins.
//
// Build and run:
//   rustc --edition 2021 -O format-credits-rounding.rs -o probe.exe
//   probe.exe
//
// Exit code 0 means every expectation held.

/// The implementation as it was: truncation.
fn format_credits_truncating(micros: i64) -> String {
    let neg = micros < 0;
    let abs = micros.unsigned_abs();
    format!(
        "{}{}.{:02} cr",
        if neg { "-" } else { "" },
        abs / 1_000_000,
        (abs % 1_000_000) / 10_000
    )
}

/// The implementation after the fix: rounding, half away from zero.
fn format_credits(micros: i64) -> String {
    let neg = micros < 0;
    let abs = micros.unsigned_abs();
    let rounded = abs + 5_000;
    format!(
        "{}{}.{:02} cr",
        if neg { "-" } else { "" },
        rounded / 1_000_000,
        (rounded % 1_000_000) / 10_000
    )
}

/// The exact formatter, unchanged: the exact figure only where the
/// readable form would still hide the amount.
fn format_credits_exact(micros: i64) -> String {
    let rounded = format_credits(micros);
    if micros != 0 && micros.abs() < 5_000 {
        return format!("{rounded} ({} micro)", micros.abs());
    }
    rounded
}

fn main() {
    let mut failures: Vec<String> = Vec::new();

    // The values the crate's own test pins.
    let expected: &[(i64, &str)] = &[
        (286, "0.00 cr (286 micro)"),
        (0, "0.00 cr"),
        (1_500_000, "1.50 cr"),
        (5_000, "0.01 cr"),
        (4_999, "0.00 cr (4999 micro)"),
        (5_001, "0.01 cr"),
    ];
    println!("the values the crate test pins:");
    for (micros, want) in expected {
        let got = format_credits_exact(*micros);
        let ok = got == *want;
        println!("  {micros:>9} -> {got:<24} expected {want:<24} {}", if ok { "ok" } else { "MISMATCH" });
        if !ok {
            failures.push(format!("format_credits_exact({micros}) = {got}, expected {want}"));
        }
    }

    // The hole the truncation left: 5_000..=9_999 read as "0.00 cr" and
    // carried no exact figure, so a real charge looked like no charge.
    println!("\nthe hole in the old implementation (5_000..=9_999):");
    for micros in [5_000i64, 6_000, 7_500, 9_999] {
        let old = format_credits_truncating(micros);
        let new = format_credits(micros);
        let old_hides = old == "0.00 cr";
        println!("  {micros:>9}: old {old:<10} hides the amount: {old_hides:<5} | new {new}");
        if old_hides {
            continue;
        }
        failures.push(format!("the old form did not hide {micros} - the hole moved"));
    }

    // The carry: 999_999 must not render as "1.100 cr".
    println!("\nthe carry:");
    for micros in [999_999i64, 1_999_999] {
        let new = format_credits(micros);
        // The fraction must be exactly two digits; "1.100 cr" would be
        // three, and that is what a naive carry produces.
        let frac = new
            .split('.')
            .nth(1)
            .unwrap_or("")
            .split(' ')
            .next()
            .unwrap_or("");
        println!("  {micros:>9} -> {new} (fraction digits: {frac})");
        if frac.len() != 2 {
            failures.push(format!("the carry is broken at {micros}: {new}"));
        }
    }

    // The readable form for a round amount is unchanged.
    for (micros, want) in [(1_500_000i64, "1.50 cr"), (0i64, "0.00 cr")] {
        let got = format_credits(micros);
        if got != want {
            failures.push(format!("format_credits({micros}) = {got}, expected {want}"));
        }
    }

    if failures.is_empty() {
        println!("\nPROBE OK - die Kappung ist die Ursache, die Rundung die Korrektur");
        std::process::exit(0);
    }
    for f in &failures {
        println!("PROBE FAILED: {f}");
    }
    std::process::exit(1);
}
