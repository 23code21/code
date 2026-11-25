// Standalone proof of the EB-003 containment logic and the Windows platform
// assumptions it depends on.
//
// This is NOT a substitute for the crate's #[test] cases (those cannot run
// while foreign files in the workspace do not compile). It is the narrower
// claim: the ALGORITHM, evaluated with the real std, has the properties the
// fix relies on. Every line below is executed.

use std::path::{Path, PathBuf};

// ---- the rule under test, copied from SandboxConfig::validate ------------
fn check_writable_extra(workspace: &Path, extra: &Path) -> Result<(), String> {
    if !extra.is_absolute() {
        return Err(format!("must be absolute: {}", extra.display()));
    }
    if !extra.exists() {
        return Err(format!("does not exist: {}", extra.display()));
    }
    let canon_ws = workspace
        .canonicalize()
        .map_err(|e| format!("workspace cannot be canonicalized: {e}"))?;
    let canon_extra = extra
        .canonicalize()
        .map_err(|e| format!("extra cannot be canonicalized: {e}"))?;

    if canon_extra.parent().is_none() {
        return Err(format!("refusing a filesystem root: {}", canon_extra.display()));
    }
    if canon_ws.starts_with(&canon_extra) {
        return Err(format!(
            "{} contains the workspace {}",
            canon_extra.display(),
            canon_ws.display()
        ));
    }
    Ok(())
}

// ---- the OLD rule, for the negative control ------------------------------
fn old_rule(extra: &Path) -> bool {
    extra.is_absolute() && extra.exists()
}

fn main() {
    let root = std::env::temp_dir().join(format!("f003-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&root);
    std::fs::create_dir_all(&root).unwrap();

    let workspace = root.join("project");
    let sibling = root.join("cache");
    let nested = workspace.join("sub");
    std::fs::create_dir_all(&workspace).unwrap();
    std::fs::create_dir_all(&sibling).unwrap();
    std::fs::create_dir_all(&nested).unwrap();

    let mut failures = 0;

    // ---------- platform fact 1: what is a root here? ----------
    let root_path: PathBuf = if cfg!(windows) {
        PathBuf::from("C:\\")
    } else {
        PathBuf::from("/")
    };
    let canon_root = root_path.canonicalize();
    match &canon_root {
        Ok(p) => {
            println!(
                "FACT 1  canonicalize({}) = {}  parent() = {:?}",
                root_path.display(),
                p.display(),
                p.parent()
            );
            if p.parent().is_some() {
                println!("        UNEXPECTED: a root has a parent on this platform");
                failures += 1;
            }
        }
        Err(e) => {
            println!("FACT 1  canonicalize({}) FAILED: {e}", root_path.display());
            failures += 1;
        }
    }

    // ---------- platform fact 2: canonical casing ----------
    // Does canonicalize() normalize case on Windows? The containment check
    // compares canonicalized paths, so if it does NOT, `c:\temp\x` and
    // `C:\Temp\X` would compare unequal and the rule could be walked past
    // with a different spelling.
    if cfg!(windows) {
        let lower = PathBuf::from(
            workspace
                .to_string_lossy()
                .to_lowercase()
                .replace("\\\\?\\", ""),
        );
        println!("FACT 2  original      : {}", workspace.display());
        println!("        lowercased    : {}", lower.display());
        println!("        canon(original): {}", workspace.canonicalize().unwrap().display());
        if lower.exists() {
            println!("        canon(lower)   : {}", lower.canonicalize().unwrap().display());
            let a = workspace.canonicalize().unwrap();
            let b = lower.canonicalize().unwrap();
            println!(
                "        equal after canonicalization: {}   (case-insensitive lookup: {})",
                a == b,
                lower.exists()
            );
        } else {
            println!("        lowercased spelling does not resolve on this filesystem");
        }
    }

    // ---------- case A: parent of the workspace must be REFUSED ----------
    let parent: &Path = workspace.parent().unwrap();
    let a = check_writable_extra(&workspace, parent);
    println!("\nCASE A  writable_extra = workspace parent");
    println!("        new rule: {:?}", a);
    println!("        old rule would accept: {}", old_rule(parent));
    if a.is_err() && old_rule(parent) {
        println!("        OK  refused, and the old rule would NOT have");
    } else {
        println!("        FAIL");
        failures += 1;
    }

    // ---------- case B: the workspace itself must be REFUSED ----------
    let b = check_writable_extra(&workspace, &workspace);
    println!("\nCASE B  writable_extra = workspace itself");
    println!("        new rule: {:?}", b);
    if b.is_err() {
        println!("        OK  refused");
    } else {
        println!("        FAIL");
        failures += 1;
    }

    // ---------- case C: a filesystem root must be REFUSED ----------
    let c = check_writable_extra(&workspace, &root_path);
    println!("\nCASE C  writable_extra = filesystem root");
    println!("        new rule: {:?}", c);
    if c.is_err() {
        println!("        OK  refused");
    } else {
        println!("        FAIL");
        failures += 1;
    }

    // ---------- case D: a SIBLING must be ACCEPTED ----------
    let d = check_writable_extra(&workspace, &sibling);
    println!("\nCASE D  writable_extra = sibling (legitimate)");
    println!("        new rule: {:?}", d);
    if d.is_ok() {
        println!("        OK  accepted");
    } else {
        println!("        FAIL  the rule is too broad and would break the feature");
        failures += 1;
    }

    // ---------- case E: a NESTED dir must be ACCEPTED ----------
    let e = check_writable_extra(&workspace, &nested);
    println!("\nCASE E  writable_extra = directory INSIDE the workspace");
    println!("        new rule: {:?}", e);
    if e.is_ok() {
        println!("        OK  accepted (it grants nothing the workspace did not)");
    } else {
        println!("        FAIL");
        failures += 1;
    }

    // ---------- case F: a symlink to the parent must be REFUSED ----------
    // This is the reason the check canonicalizes first. A string-only rule
    // sees a harmless path; the kernel sees the parent.
    #[cfg(windows)]
    let link_ok = {
        let link = root.join("escape");
        std::os::windows::fs::symlink_dir(parent, &link).is_ok()
    };
    #[cfg(unix)]
    let link_ok = {
        let link = root.join("escape");
        std::os::unix::fs::symlink(parent, &link).is_ok()
    };
    println!("\nCASE F  writable_extra = symlink whose target is the workspace parent");
    if link_ok {
        let link = root.join("escape");
        let f = check_writable_extra(&workspace, &link);
        println!("        symlink created at {}", link.display());
        println!("        new rule: {:?}", f);
        if f.is_err() {
            println!("        OK  refused AFTER canonicalization");
        } else {
            println!("        FAIL  the symlink walked past the containment check");
            failures += 1;
        }
    } else {
        // Windows refuses symlink creation without Developer Mode. This is a
        // genuinely unverifiable branch on this machine and is reported as
        // such rather than counted as a pass.
        println!("        SKIPPED (symlink creation not permitted for this process)");
        println!("        NOT PROVEN on this machine - not counted as a pass");
    }

    let _ = std::fs::remove_dir_all(&root);

    println!("\n---------------------------------------------");
    if failures == 0 {
        println!("RESULT: every executed case behaved as specified.");
        std::process::exit(0);
    }
    println!("RESULT: {failures} case(s) wrong.");
    std::process::exit(1);
}
