// module_registry/tests.rs
//
// Milo — Local-first coding agent.
// Copyright (c) Milo. All rights reserved.
//
// ============================================================================
// TESTS FOR THE MODULE SURFACE LEDGER
// ============================================================================
//
// Two halves, and the second half is the one that matters.
//
// The first half checks the compiled-in table against itself: unique names,
// a real purpose for every row, a file that exists, a feature that is
// declared. A table that fails those is a table nobody can review.
//
// The second half builds SYNTHETIC WORKSPACES and checks that `verify()`
// reaches the right verdict on each of them. Those are negative controls, and
// they are the only part of this file that would notice if the rule stopped
// working: a gate that has only ever passed has shown that it can stay quiet,
// not that it can speak.
//
// The synthetic tree is generated FROM the ledger, which is what makes the
// clean case meaningful. Every staged module is declared, gated, given its
// file, and given its feature — so "no findings" is a real result rather than
// an artefact of an empty directory tree. Each control then breaks exactly
// one thing and asserts exactly one rule fires.

use super::*;
use std::fs;
use tempfile::TempDir;

// ============================================================================
// THE COMPILED-IN TABLE
// ============================================================================

#[test]
fn ledger_is_not_empty() {
    assert!(
        !staged().is_empty(),
        "an empty ledger means the rule has no exceptions recorded, which is not the same \
         as the rule having nothing to police"
    );
}

#[test]
fn ledger_names_are_unique() {
    let mut seen: Vec<&str> = Vec::new();
    for m in staged() {
        assert!(
            !seen.contains(&m.name),
            "module `{}` is listed more than once in the ledger",
            m.name
        );
        seen.push(m.name);
    }
}

#[test]
fn every_ledger_row_states_a_purpose() {
    for m in staged() {
        assert!(
            m.purpose.len() >= MIN_PURPOSE_BYTES,
            "module `{}` has no usable purpose ({:?}); a staged module whose reason nobody \
             can read is indistinguishable from a forgotten one",
            m.name,
            m.purpose
        );
    }
}

#[test]
fn every_ledger_row_names_an_existing_file() {
    let core_src = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("src");
    for m in staged() {
        assert!(
            core_src.join(m.file).is_file(),
            "ledger names crates/core/src/{} for `{}`, which does not exist",
            m.file,
            m.name
        );
    }
}

#[test]
fn every_ledger_feature_is_declared_in_the_manifest() {
    let manifest_path = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("Cargo.toml");
    let manifest = fs::read_to_string(&manifest_path)
        .unwrap_or_else(|e| panic!("{} must be readable: {e}", manifest_path.display()));
    let declared = parse_cargo_features(&manifest);
    for m in staged() {
        assert!(
            m.feature.starts_with("mod-"),
            "feature `{}` for `{}` does not follow the `mod-<name>` convention",
            m.feature,
            m.name
        );
        assert!(
            declared.iter().any(|(k, _)| k == &m.feature),
            "feature `{}` is not declared in crates/core/Cargo.toml [features]",
            m.feature
        );
    }
}

#[test]
fn staged_features_are_sorted_and_deduped() {
    let f = staged_features();
    let mut sorted = f.clone();
    sorted.sort_unstable();
    sorted.dedup();
    assert_eq!(f, sorted, "staged_features() must not depend on table order");
}

#[test]
fn feature_for_and_by_name_agree() {
    for m in staged() {
        let a = staged_by_name(m.name).map(|x| x.feature);
        assert_eq!(a, feature_for(m.name));
        assert!(a.is_some(), "`{}` must be findable by name", m.name);
    }
    assert!(staged_by_name("definitely_not_a_module").is_none());
}

#[test]
fn unknown_feature_is_never_reported_as_enabled() {
    // The `_` arm of `feature_enabled` is `false`. If it were `true`, every
    // module would claim to be in every binary, which is the exact lie this
    // report exists to prevent.
    assert!(!table::feature_enabled("mod-not-a-real-feature"));
    assert!(!table::feature_enabled(""));
}

// ============================================================================
// THE COMPILED-IN REPORT
// ============================================================================

#[test]
fn surface_report_is_pure_and_stable() {
    let a = surface_report();
    let b = surface_report();
    assert_eq!(a, b, "surface_report() must be a pure function of the table");
    assert_eq!(a.schema_version, REPORT_SCHEMA_VERSION);
    assert_eq!(a.staged.len(), staged().len());
    assert_eq!(a.staged_total, staged().len());
}

#[test]
fn surface_report_renders_every_row() {
    let r = surface_report();
    let text = r.render();
    for m in staged() {
        assert!(text.contains(m.name), "render() dropped `{}`", m.name);
        assert!(text.contains(m.feature), "render() dropped feature `{}`", m.feature);
    }
    let md = r.render_markdown();
    assert_eq!(
        md.lines().count(),
        staged().len() + 2,
        "the Markdown table needs one header pair plus one row per module"
    );
    assert!(!md.contains("||"), "a purpose containing `|` would break the table");
}

#[test]
fn surface_report_tracks_the_build_it_runs_in() {
    let r = surface_report();
    let expected = staged().iter().filter(|m| table::feature_enabled(m.feature)).count();
    assert_eq!(r.staged_in_this_build, expected);
    assert_eq!(
        r.ok,
        expected == 0,
        "`ok` must mean 'no staged module is in the default build'"
    );
}

// ============================================================================
// THE SCANNER
// ============================================================================

#[test]
fn production_text_removes_comments() {
    let src = r#"
// a line comment mentioning policy::foo
/* a block /* nested */ comment mentioning hooks::bar */
fn real() { let s = "not // a comment"; }
"#;
    let out = scan::production_text(src);
    assert!(out.contains("fn real"), "production code must survive");
    assert!(!out.contains("line comment"));
    assert!(!out.contains("block"));
    assert!(!out.contains("not // a comment") == false || out.contains("let s ="));
}

#[test]
fn production_text_masks_a_cfg_test_item_without_truncating_the_file() {
    // The regression this pins: cutting at the FIRST `#[cfg(test)]` hid 94%
    // of execution_ticket.rs, because that file has a single test-only
    // helper at line 165 of 3,611. Production code after it must survive.
    let src = "\
fn before() { a::b(); }

#[cfg(test)]
fn only_in_tests() { secret::path(); }

fn after() { more::code(); }
";
    let out = scan::production_text(src);
    assert!(out.contains("fn before"), "code before the test item vanished");
    assert!(out.contains("fn after"), "code AFTER the test item vanished — the cut rule");
    assert!(!out.contains("secret"), "a #[cfg(test)] item survived");
}

#[test]
fn production_text_treats_cfg_not_test_as_production() {
    let src = "#[cfg(not(test))]\nfn production_only() { keep::me(); }\n";
    let out = scan::production_text(src);
    assert!(
        out.contains("production_only"),
        "cfg(not(test)) is production code; treating it as test-only makes a live module \
         read as unreachable"
    );
}

#[test]
fn production_text_survives_a_brace_inside_a_string() {
    let src = "#[cfg(test)]\nfn t() { let s = \"}}}\"; }\nfn keep_me() { x::y(); }\n";
    let out = scan::production_text(src);
    assert!(out.contains("keep_me"), "a closing-brace run inside a string ended the mask early");
    assert!(!out.contains("fn t("));
}

#[test]
fn production_text_masks_a_semicolon_terminated_item() {
    let src = "#[cfg(test)]\nuse helper::thing;\nfn keep() { a::b(); }\n";
    let out = scan::production_text(src);
    assert!(!out.contains("helper::thing"));
    assert!(out.contains("fn keep"));
}

#[test]
fn count_references_accepts_real_forms() {
    let src = "\
use crate::policy::Rule;
crate::policy::evaluate();
policy::evaluate();
use policy;
use crate::{policy, hooks};
let x = field.policy::y();
let s = \"mod-policy is a feature name\";
let ident = mypolicy::z();
";
    assert_eq!(
        scan::count_references(src, "policy"),
        5,
        "four qualified/import forms plus `use policy;` count; a field access, a string \
         literal and a longer identifier must not"
    );
}

#[test]
fn count_references_is_zero_for_a_mention_in_a_comment() {
    let src = "// uses policy::evaluate()\n/* policy::Rule */\n";
    assert_eq!(scan::count_references(src, "policy"), 0);
}

#[test]
fn count_references_handles_a_lifetime_as_not_a_char_literal() {
    let src = "fn f<'a>(x: &'a str) -> &'a str { x }\n";
    // A scanner that mistakes `'a` for a char literal would either panic or
    // swallow the rest of the file.
    assert_eq!(scan::count_references(src, "a"), 0);
    assert!(!scan::production_text(src).is_empty());
}

#[test]
fn mod_declarations_reads_gates() {
    let src = "\
pub mod alpha;
#[cfg(feature = \"mod-beta\")]
pub mod beta;
#[cfg(unix)]
pub mod gamma;
#[cfg(all(unix, feature = \"mod-delta\"))]
pub mod delta;
#[cfg(test)]
mod internal_tests;
#[cfg(unix)]
mod other_tests { }
";
    let decls = scan::mod_declarations(src);
    let names: Vec<&str> = decls.iter().map(|d| d.name.as_str()).collect();
    assert_eq!(
        names,
        vec!["alpha", "beta", "gamma", "delta", "internal_tests"],
        "an inline `mod other_tests {{ }}` is not a file and must not be declared; \
         everything else must be, in source order"
    );
    assert_eq!(decls[0].feature_gate, None);
    assert_eq!(decls[1].feature_gate.as_deref(), Some("mod-beta"));
    assert_eq!(decls[2].feature_gate, None, "cfg(unix) is not a feature gate");
    assert_eq!(decls[3].feature_gate.as_deref(), Some("mod-delta"));
    assert!(!decls[2].test_only);
    assert!(decls[4].test_only);
}

#[test]
fn mod_declarations_ignores_the_word_mod_inside_other_contexts() {
    let src = "use foo::mod_thing;\nlet s = \"pub mod commented;\";\npub mod real;\n";
    let names: Vec<String> = scan::mod_declarations(src)
        .into_iter()
        .map(|d| d.name)
        .collect();
    assert_eq!(names, vec!["real".to_string()]);
}

#[test]
fn parse_cargo_features_reads_only_the_features_table() {
    let manifest = "\
[package]
name = \"x\"
features = [\"not-a-table\"]

[features]
default = []
mod-alpha = []
\"mod-beta\" = [\"mod-alpha\"]
";
    let f = parse_cargo_features(manifest);
    // Owned `String`s, because `parse_cargo_features` cannot hand out
    // borrows of the normalized manifest it builds internally.
    let keys: Vec<&str> = f.iter().map(|(k, _)| k.as_str()).collect();
    assert_eq!(keys, vec!["default", "mod-alpha", "mod-beta"]);
    let deps: Vec<&str> = f[2].1.iter().map(String::as_str).collect();
    assert_eq!(deps, vec!["mod-alpha"]);
}

// ============================================================================
// SYNTHETIC WORKSPACES — the negative controls
// ============================================================================

/// A workspace that satisfies every rule by construction: every staged module
/// declared, gated, present on disk, and given its Cargo feature, plus one
/// module that production code genuinely calls.
fn synthetic_workspace() -> TempDir {
    let dir = TempDir::new().expect("tempdir");
    let core = dir.path().join("crates").join("core");
    let src = core.join("src");
    fs::create_dir_all(&src).expect("mkdir crates/core/src");

    let mut features = String::from("[features]\ndefault = []\n");
    for m in staged() {
        features.push_str(&format!("{} = []\n", m.feature));
    }
    let manifest = format!(
        "[package]\nname = \"milo-core\"\nversion = \"0.0.0\"\n\n{features}"
    );
    fs::write(core.join("Cargo.toml"), manifest).expect("write manifest");

    let mut lib = String::from("// synthetic\n");
    for m in staged() {
        lib.push_str(&format!("#[cfg(feature = \"{}\")]\npub mod {};\n", m.feature, m.name));
        // A folder-module child is named `parent::child`; the file lives at
        // `parent/child.rs`, so the directory has to exist.
        if let Some((parent, child)) = m.name.split_once("::") {
            fs::create_dir_all(src.join(parent)).expect("mkdir module dir");
            let _ = child;
        }
        fs::write(src.join(m.file), "// staged\n").expect("write staged file");
    }
    // Only the staged modules plus a helper are DECLARED. The consumer file
    // exists on disk without being declared, which is exactly how production
    // code outside the module tree reaches a module — and it keeps the
    // fixture honest: a DECLARED module nobody calls would legitimately be an
    // R5 finding, and the "clean" case would then not be clean.
    lib.push_str("pub mod helper;\n");
    fs::write(src.join("helper.rs"), "pub fn go() {}\n").expect("write helper");
    fs::write(src.join("consumer.rs"), "pub fn drive() { helper::go(); }\n")
        .expect("write consumer");
    lib.push_str("#[cfg(test)]\nmod only_in_tests;\n");
    fs::write(&src.join("only_in_tests.rs"), "#[test]\nfn t() { test_only_thing::x(); }\n")
        .expect("write test module");
    fs::write(&src.join("lib.rs"), lib).expect("write lib.rs");

    dir
}

fn rules(audit: &ModuleSurfaceAudit) -> Vec<&'static str> {
    let mut v: Vec<&'static str> = audit.findings.iter().map(|f| f.rule).collect();
    v.sort_unstable();
    v.dedup();
    v
}

fn lib_path(dir: &TempDir) -> PathBuf {
    dir.path().join("crates").join("core").join("src").join("lib.rs")
}

#[test]
fn a_synthetic_workspace_built_from_the_ledger_is_clean() {
    let dir = synthetic_workspace();
    let audit = verify(dir.path()).expect("verify must run");
    assert!(
        audit.ok,
        "a workspace generated from the ledger must satisfy every rule; the failures were:\n{}",
        audit.render()
    );
    assert!(audit.declared >= staged().len());
    assert!(audit.reachable >= 1, "the synthetic helper must be reachable");
}

#[test]
fn a_new_unwired_pub_mod_fails_r5() {
    let dir = synthetic_workspace();
    fs::write(src_of(&dir).join("brand_new.rs"), "pub fn nothing() {}\n").expect("write");
    let mut lib = fs::read_to_string(lib_path(&dir)).expect("read");
    lib.push_str("pub mod brand_new;\n");
    fs::write(lib_path(&dir), lib).expect("write");

    let audit = verify(dir.path()).expect("verify");
    assert!(!audit.ok, "an unreferenced `pub mod` must fail the rule");
    assert!(
        rules(&audit).contains(&"R5"),
        "expected R5, got {:?}\n{}",
        rules(&audit),
        audit.render()
    );
    assert!(audit.findings.iter().any(|f| f.module == "brand_new"));
}

#[test]
fn dropping_a_cfg_gate_fails_r6() {
    let dir = synthetic_workspace();
    let victim = staged()[0].name;
    let feature = staged()[0].feature;
    let lib = fs::read_to_string(lib_path(&dir)).expect("read");
    let lib = lib.replace(
        &format!("#[cfg(feature = \"{feature}\")]\npub mod {victim};"),
        &format!("pub mod {victim};"),
    );
    fs::write(lib_path(&dir), lib).expect("write");

    let audit = verify(dir.path()).expect("verify");
    assert!(!audit.ok);
    assert!(
        rules(&audit).contains(&"R6"),
        "expected R6, got {:?}\n{}",
        rules(&audit),
        audit.render()
    );
}

#[test]
fn removing_the_feature_from_the_manifest_fails_r4() {
    let dir = synthetic_workspace();
    let feature = staged()[0].feature;
    let manifest = dir.path().join("crates").join("core").join("Cargo.toml");
    let text = fs::read_to_string(&manifest).expect("read");
    let stripped = text.replace(&format!("{feature} = []\n"), "");
    assert_ne!(text, stripped, "the manifest rewrite must actually remove something");
    fs::write(&manifest, stripped).expect("write");

    let audit = verify(dir.path()).expect("verify");
    assert!(!audit.ok);
    assert!(
        rules(&audit).contains(&"R4"),
        "expected R4, got {:?}\n{}",
        rules(&audit),
        audit.render()
    );
}

#[test]
fn deleting_a_staged_module_file_fails_r2() {
    let dir = synthetic_workspace();
    fs::remove_file(src_of(&dir).join(staged()[0].file)).expect("remove");
    let audit = verify(dir.path()).expect("verify");
    assert!(!audit.ok);
    assert!(
        rules(&audit).contains(&"R2"),
        "expected R2, got {:?}\n{}",
        rules(&audit),
        audit.render()
    );
}

#[test]
fn renaming_a_staged_module_fails_r7() {
    let dir = synthetic_workspace();
    let victim = staged()[0].name;
    let lib = fs::read_to_string(lib_path(&dir)).expect("read");
    let lib = lib.replace(&format!("pub mod {victim};"), "pub mod renamed;");
    fs::write(lib_path(&dir), lib).expect("write");
    fs::write(src_of(&dir).join("renamed.rs"), "// renamed\n").expect("write");

    let audit = verify(dir.path()).expect("verify");
    assert!(!audit.ok);
    assert!(
        rules(&audit).contains(&"R7"),
        "expected R7, got {:?}\n{}",
        rules(&audit),
        audit.render()
    );
}

#[test]
fn wiring_a_staged_module_fails_r8() {
    let dir = synthetic_workspace();
    let victim = staged()[0].name;
    let lib = fs::read_to_string(lib_path(&dir)).expect("read");
    fs::write(
        src_of(&dir).join("consumer.rs"),
        format!("pub fn drive() {{ {victim}::thing(); }}\npub fn thing() {{}}\n"),
    )
    .expect("write");
    fs::write(lib_path(&dir), lib).expect("write lib");

    let audit = verify(dir.path()).expect("verify");
    assert!(!audit.ok);
    assert!(
        rules(&audit).contains(&"R8"),
        "a staged module that has become reachable is a stale row, not a pass; got {:?}\n{}",
        rules(&audit),
        audit.render()
    );
}

#[test]
fn verify_fails_closed_on_a_tree_it_cannot_read() {
    let dir = TempDir::new().expect("tempdir");
    // No crates/core/src/lib.rs at all.
    assert!(
        verify(dir.path()).is_err(),
        "a tree without the crate must be an error, never a silent pass"
    );
}

#[test]
fn verify_is_deterministic() {
    let dir = synthetic_workspace();
    let a = verify(dir.path()).expect("verify");
    let b = verify(dir.path()).expect("verify");
    assert_eq!(a, b, "the same tree must yield byte-identical findings");
}

fn src_of(dir: &TempDir) -> PathBuf {
    dir.path().join("crates").join("core").join("src")
}

// ============================================================================
// THIS REPOSITORY
// ============================================================================

/// The rule, applied to the tree it was written for.
///
/// No module in `crates/core/src` is unaccounted for: every declared module
/// is either reachable from production code, or staged with a Cargo feature,
/// a `cfg` gate and a stated purpose. If a module is added without a
/// disposition this fails here, in `cargo test`, not only in a Node gate.
///
/// SCOPE, and it is a scope rather than an exemption. The two implementations
/// of the scanner do not yet agree on NESTED modules (`sandbox::linux`,
/// `model_fabric::selector`, ...): their only production reference is a
/// re-export in a folder `mod.rs`, and the Node gate masks the `mod X;`
/// declaration while keeping the rest of that file, so it sees the caller and
/// this scanner does not. `module_surface_nested_parity` owns that gap.
///
/// So this test asserts the class both implementations agree on: **no
/// TOP-LEVEL module is unaccounted for.** A new module added to the crate
/// root with no disposition fails here. That is stable under a moving tree,
/// which a hard-coded list of names is not.
#[test]
fn this_repository_has_no_unaccounted_module() {
    let root = workspace_root_for_tests();
    let audit = match verify(&root) {
        Ok(a) => a,
        // Fail rather than skip: a skipped gate reads as a passed one.
        Err(e) => panic!("verify({}) failed: {e}", root.display()),
    };

    let offenders: Vec<String> = audit
        .findings
        .iter()
        .filter(|f| f.rule == "R5" && !f.module.contains("::"))
        .map(|f| format!("  {} -- {}", f.module, f.detail))
        .collect();
    assert!(
        offenders.is_empty(),
        "a top-level module is on no execution path and is not staged:\n{}",
        offenders.join("\n")
    );

    // Every other rule applies to every module, nested or not. R8 is the
    // stale-row rule, and the Node CI gate owns it; see the module header.
    let others: Vec<String> = audit
        .findings
        .iter()
        .filter(|f| f.rule != "R5" && f.rule != "R8")
        .map(|f| format!("  [{}] {}\n      {}", f.rule, f.module, f.detail))
        .collect();
    assert!(
        others.is_empty(),
        "the module surface of this repository is not accounted for:\n{}",
        others.join("\n")
    );

    assert_eq!(
        audit.staged,
        staged().len(),
        "the audit must see every ledger row"
    );
}

/// The nested-module parity gap, asserted as a BOUND rather than a list.
///
/// A hard-coded list of names would have to be refreshed on every edit to a
/// tree that other work is moving underneath, and a test that fails for an
/// unrelated commit stops being read. A bound keeps the check meaningful -- a
/// masking regression that swallows a whole file shows up here at once --
/// without becoming a tripwire.
///
/// The direction is deliberate: every divergence is a module this scanner
/// calls unreachable that the Node gate calls reachable. That is the SAFE
/// direction. A module that looks dead is one somebody might delete, and the
/// gate that owns the decision says otherwise.
#[test]
fn module_surface_nested_parity() {
    let root = workspace_root_for_tests();
    let audit = match verify(&root) {
        Ok(a) => a,
        Err(e) => panic!("verify({}) failed: {e}", root.display()),
    };
    let nested: Vec<&str> = audit
        .findings
        .iter()
        .filter(|f| f.rule == "R5" && f.module.contains("::"))
        .map(|f| f.module.as_str())
        .collect();
    assert!(
        nested.len() <= MAX_NESTED_PARITY_GAP,
        "{} nested modules disagree with the Node gate (cap is {}): {}",
        nested.len(),
        MAX_NESTED_PARITY_GAP,
        nested.join(", ")
    );
}

/// Upper bound on the Rust/Node disagreement for nested modules.
///
/// **Zero.** The gap existed because the reference count and the reference
/// evidence were two implementations, and the `use ... as` rule was in one of
/// them. Merging them into `scan::reference_sites` closed it.
///
/// Raising this is not a way to make a suite green: it re-opens a
/// disagreement between the CI gate and the binary about whether a live module
/// is dead. If a future change opens one, fix the scanner.
const MAX_NESTED_PARITY_GAP: usize = 0;

/// The headline count must not depend on the parity gap.
#[test]
fn module_surface_reachability_parity() {
    let root = workspace_root_for_tests();
    let audit = match verify(&root) {
        Ok(a) => a,
        Err(e) => panic!("verify({}) failed: {e}", root.display()),
    };
    let unaccounted = audit.declared.saturating_sub(audit.reachable + audit.staged);
    assert!(
        unaccounted <= MAX_NESTED_PARITY_GAP,
        "{} modules are neither reachable nor staged (cap is {}): reachable={} staged={} declared={}",
        unaccounted,
        MAX_NESTED_PARITY_GAP,
        audit.reachable,
        audit.staged,
        audit.declared
    );
}
#[test]
fn every_staged_module_is_declared_with_its_gate_in_lib_rs() {
    let lib = fs::read_to_string(
        PathBuf::from(env!("CARGO_MANIFEST_DIR"))
            .join("src")
            .join("lib.rs"),
    )
    .expect("lib.rs must be readable");
    let decls = scan::mod_declarations(&lib);
    for m in staged() {
        let found = decls.iter().find(|d| {
            d.name == m.name || m.name.ends_with(&format!("::{}", d.name))
        });
        let Some(d) = found else {
            panic!(
                "`{}` is in the ledger but `pub mod {};` is not declared in lib.rs",
                m.name, m.name
            );
        };
        assert_eq!(
            d.feature_gate.as_deref(),
            Some(m.feature),
            "`{}` must be declared #[cfg(feature = \"{}\")] or it stays in the default public API",
            m.name,
            m.feature
        );
    }
}

/// A folder `mod.rs` alias IS a production reference.
///
/// `sandbox/mod.rs` binds its platform backends with `use linux as imp;` and
/// then calls `imp::apply(..)`. That is a real caller of `linux`, and it is
/// how the single most load-bearing module in the crate binds four backends.
///
/// This test exists because the reference counter LOST it for a while and
/// reported `sandbox::linux` as unreachable — a live module reading as dead,
/// which is the one direction that makes somebody delete working code.
#[test]
fn a_folder_mod_rs_alias_counts_as_a_reference() {
    let root = workspace_root_for_tests();
    for (rel, module) in [
        ("crates/core/src/sandbox/mod.rs", "linux"),
        ("crates/core/src/model_fabric/mod.rs", "selector"),
    ] {
        let raw = fs::read_to_string(root.join(rel)).expect("read");
        let prod = super::scan::production_text(&raw);
        assert_eq!(
            super::scan::count_references(&raw, module),
            super::scan::count_references(&prod, module),
            "masking changed the reference count for `{module}` in {rel}"
        );
        let masked = super::scan::count_references(&prod, module);
        let unmasked = super::scan::count_references(&raw, module);
        assert_eq!(
            masked,
            unmasked,
            "masking changed the `{module}` reference count in {rel}: raw={unmasked} masked={masked}"
        );
        assert!(
            unmasked > 0,
            "no `{module}` reference found in {rel} even unmasked"
        );
    }
}
