// EB-008 — standalone decision probe.
//
// The crate test in `crates/core/src/isolation.rs` needs the whole
// `milo-core` test binary. This probe proves the DECISION without the
// crate: every expression below is copied verbatim from `isolation.rs`
// (`required_limits_missing`, `os_sandbox_established` in its old and
// its new form, `IsolationProof::record`, and the two refusal points of
// `IsolationEnforcer::decide`).
//
// What it shows, on a Linux-shaped host (Landlock in force, no
// delegated cgroup v2):
//
//   A  the OLD rule establishes the tier although the operator's
//      required limits were not enforced  -> the run proceeds  (DEFECT)
//   B  the NEW rule drops the tier           -> the policy refuses (FIX)
//   C  a DEFAULT limit that did not land still establishes the tier
//      -> the run proceeds                 (documented behaviour kept)
//   D  the old and the new rule disagree exactly on A's input and
//      agree on C's input                 (negative control)
//
// Build and run:
//   rustc --edition 2021 -O required-limits-decision.rs -o probe.exe
//   probe.exe
//
// Exit code 0 means every expectation held.

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum IsolationTier {
    InProcess,
    OsSandbox,
}

impl IsolationTier {
    fn rank(self) -> u8 {
        match self {
            IsolationTier::InProcess => 0,
            IsolationTier::OsSandbox => 1,
        }
    }
    fn label(self) -> &'static str {
        match self {
            IsolationTier::InProcess => "in_process",
            IsolationTier::OsSandbox => "os_sandbox",
        }
    }
}

#[derive(Debug, Clone)]
struct Mechanism {
    name: &'static str,
    installed: bool,
    required: bool,
    detail: String,
}

impl Mechanism {
    fn required(name: &'static str, detail: &str) -> Self {
        Self {
            name,
            installed: true,
            required: true,
            detail: detail.to_string(),
        }
    }
    fn required_missing(name: &'static str, detail: &str) -> Self {
        Self {
            name,
            installed: false,
            required: true,
            detail: detail.to_string(),
        }
    }
    fn skipped(name: &'static str, detail: &str) -> Self {
        Self {
            name,
            installed: false,
            required: false,
            detail: detail.to_string(),
        }
    }
}

#[derive(Debug, Clone)]
struct IsolationRequest {
    tier: IsolationTier,
    memory_limit_bytes: Option<u64>,
    process_limit: Option<u32>,
    require_limits: bool,
}

// ---------------------------------------------------------------------------
// The production expressions, copied from crates/core/src/isolation.rs
// ---------------------------------------------------------------------------

/// NEW (after the fix).
fn required_limits_missing(req: &IsolationRequest, limits_installed: bool) -> bool {
    let limits_requested = req.memory_limit_bytes.is_some() || req.process_limit.is_some();
    limits_requested && req.require_limits && !limits_installed
}

/// NEW (after the fix).
fn os_sandbox_established(
    backend: &str,
    mechanisms: &[Mechanism],
    fs_layer_installed: bool,
    limits_installed: bool,
    required_limits_missing: bool,
) -> bool {
    backend != "none"
        && !mechanisms.iter().all(|m| !m.installed)
        && (fs_layer_installed || limits_installed)
        && !required_limits_missing
}

/// OLD (before the fix) — three conditions, no fourth one.
fn os_sandbox_established_old(
    backend: &str,
    mechanisms: &[Mechanism],
    fs_layer_installed: bool,
    limits_installed: bool,
) -> bool {
    backend != "none"
        && !mechanisms.iter().all(|m| !m.installed)
        && (fs_layer_installed || limits_installed)
}

/// `IsolationEnforcer::decide`, reduced to its two refusal points.
fn decide(
    requested: IsolationTier,
    applied: IsolationTier,
    degraded: bool,
    allow_degraded: bool,
) -> Result<(), String> {
    if applied.rank() < requested.rank() {
        return Err(format!(
            "isolation below policy floor: requested '{}' (rank {}), applied '{}' (rank {})",
            requested.label(),
            requested.rank(),
            applied.label(),
            applied.rank()
        ));
    }
    if degraded && !allow_degraded {
        return Err("isolation tier could not be established".to_string());
    }
    Ok(())
}

/// What `apply_os_sandbox` does with the answer: the applied tier and
/// whether the proof is degraded.
fn apply_os_sandbox(
    backend: &str,
    mechanisms: &[Mechanism],
    fs_layer_installed: bool,
    limits_installed: bool,
    req: &IsolationRequest,
    use_old_rule: bool,
) -> (IsolationTier, bool) {
    let established = if use_old_rule {
        os_sandbox_established_old(backend, mechanisms, fs_layer_installed, limits_installed)
    } else {
        os_sandbox_established(
            backend,
            mechanisms,
            fs_layer_installed,
            limits_installed,
            required_limits_missing(req, limits_installed),
        )
    };
    let applied = if established {
        IsolationTier::OsSandbox
    } else {
        IsolationTier::InProcess
    };
    let degraded = applied.rank() < req.tier.rank();
    (applied, degraded)
}

// ---------------------------------------------------------------------------

fn linux_shape() -> Vec<Mechanism> {
    // Landlock in force, no delegated cgroup v2.
    vec![
        Mechanism::required("filesystem_confinement", "landlock"),
        Mechanism::required_missing(
            "resource_limits",
            "memory/process limits were REQUIRED (memory_limit_bytes=Some(2147483648), \
             process_limit=Some(128)) but no limiting layer installed",
        ),
    ]
}

fn linux_shape_default() -> Vec<Mechanism> {
    vec![
        Mechanism::required("filesystem_confinement", "landlock"),
        Mechanism::skipped(
            "resource_limits",
            "default memory/process limits were requested (memory_limit_bytes=Some(2147483648), \
             process_limit=Some(128)) but not enforced; this host has no delegated cgroup v2",
        ),
    ]
}

fn request(require_limits: bool) -> IsolationRequest {
    IsolationRequest {
        tier: IsolationTier::OsSandbox,
        memory_limit_bytes: Some(2 * 1024 * 1024 * 1024),
        process_limit: Some(128),
        require_limits,
    }
}

/// Human-readable summary of the reported mechanisms, so the probe
/// shows WHAT the backend reported, not only what was decided.
fn describe(mechs: &[Mechanism]) -> String {
    mechs
        .iter()
        .map(|m| {
            format!(
                "{}(installed={}, required={}, detail=\"{}\")",
                m.name, m.installed, m.required, m.detail
            )
        })
        .collect::<Vec<_>>()
        .join(" | ")
}

fn main() {
    let mut failures: Vec<String> = Vec::new();

    // CASE A — the defect, on the OLD rule.
    let req = request(true);
    let shape = linux_shape();
    println!("CASE A input mechanisms: {}", describe(&shape));
    let (applied_old, degraded_old) =
        apply_os_sandbox("landlock", &shape, true, false, &req, true);
    let run_old = decide(req.tier, applied_old, degraded_old, false);
    println!(
        "CASE A (old rule, required limits not enforced): tier={} degraded={} decide={:?}",
        applied_old.label(),
        degraded_old,
        run_old
    );
    if run_old.is_ok() {
        println!("  -> the run would PROCEED although the required limits were not enforced");
    } else {
        failures.push("CASE A: the old rule must let the run proceed (that is the defect)".into());
    }
    if applied_old != IsolationTier::OsSandbox {
        failures.push("CASE A: the old rule must establish the OsSandbox tier".into());
    }

    // CASE B — the fix, on the NEW rule.
    let (applied_new, degraded_new) =
        apply_os_sandbox("landlock", &linux_shape(), true, false, &req, false);
    let run_new = decide(req.tier, applied_new, degraded_new, false);
    println!(
        "CASE B (new rule, required limits not enforced): tier={} degraded={} decide={:?}",
        applied_new.label(),
        degraded_new,
        run_new
    );
    if applied_new != IsolationTier::InProcess {
        failures.push("CASE B: the new rule must drop the tier to InProcess".into());
    }
    if !degraded_new {
        failures.push("CASE B: the new rule must record the proof as degraded".into());
    }
    match &run_new {
        Err(msg) => println!("  -> the run is REFUSED: {msg}"),
        Ok(()) => failures.push("CASE B: the fail-closed policy must refuse the run".into()),
    }

    // CASE C — a DEFAULT limit that did not land stays informational.
    let req_default = request(false);
    let (applied_default, degraded_default) =
        apply_os_sandbox("landlock", &linux_shape_default(), true, false, &req_default, false);
    let run_default = decide(req_default.tier, applied_default, degraded_default, false);
    println!(
        "CASE C (new rule, DEFAULT limit not enforced): tier={} degraded={} decide={:?}",
        applied_default.label(),
        degraded_default,
        run_default
    );
    if applied_default != IsolationTier::OsSandbox {
        failures.push("CASE C: a default that did not land must still establish the tier".into());
    }
    if run_default.is_err() {
        failures.push("CASE C: a default that did not land must not refuse the run".into());
    }

    // CASE D — negative control: old and new disagree exactly where the
    // defect was, and agree where it was not.
    let old_a = os_sandbox_established_old("landlock", &linux_shape(), true, false);
    let new_a = os_sandbox_established("landlock", &linux_shape(), true, false, true);
    let old_c = os_sandbox_established_old("landlock", &linux_shape_default(), true, false);
    let new_c = os_sandbox_established(
        "landlock",
        &linux_shape_default(),
        true,
        false,
        required_limits_missing(&req_default, false),
    );
    println!(
        "CASE D: old/new on the required-missing input: old={} new={} (must differ); \
         on the default-missing input: old={} new={} (must agree)",
        old_a, new_a, old_c, new_c
    );
    if old_a == new_a {
        failures.push("CASE D: the old and the new rule must disagree on the defect input".into());
    }
    if old_c != new_c {
        failures.push("CASE D: the old and the new rule must agree on the default input".into());
    }

    // The wiring of `required_limits_missing` itself.
    let no_limits = IsolationRequest {
        memory_limit_bytes: None,
        process_limit: None,
        ..req_default.clone()
    };
    if required_limits_missing(&no_limits, false) {
        failures.push("WIRING: a request without limits cannot miss limits".into());
    }
    if required_limits_missing(&req_default, false) {
        failures.push("WIRING: a default limit that did not land is not a refusal".into());
    }
    if !required_limits_missing(&req, false) {
        failures.push("WIRING: a required limit that did not land is a refusal".into());
    }
    if required_limits_missing(&req, true) {
        failures.push("WIRING: an enforced required limit is not missing".into());
    }
    println!("WIRING: required_limits_missing holds for all four cases");

    if failures.is_empty() {
        println!("PROBE OK - the defect and the fix both reproduced");
        std::process::exit(0);
    }
    for f in &failures {
        println!("PROBE FAILED: {f}");
    }
    std::process::exit(1);
}
