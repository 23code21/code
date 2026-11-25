// Standalone execution harness for the canonical command registry.
//
// The repository's cargo lock was held by another build for the whole
// session, so the registry was compiled directly with rustc against the
// serde/serde_json rlibs that already exist in `target/debug/deps`. This
// proves the module and its 22 tests; it does not prove the rest of
// `milo-core` compiles.
//
// Compile:
//   rustc --edition 2021 --test \
//     docs/verification/command-registry-harness-main.rs \
//     --extern serde=target/debug/deps/libserde-*.rlib \
//     --extern serde_json=target/debug/deps/libserde_json-*.rlib \
//     -L dependency=target/debug/deps \
//     -o %TEMP%\opencode\command_registry_tests.exe
//
// Run:
//   %TEMP%\opencode\command_registry_tests.exe --test-threads=1
//
// The count mode below is a second binary (`--cfg count_main`) that prints
// the partition derived from `entries()` instead of from a prose count.

#[path = "../../crates/core/src/command_registry.rs"]
mod command_registry;

#[cfg(not(count_main))]
fn main() {
    // Not used: `--test` supplies its own main. Kept so the file also
    // compiles without `--test` during inspection.
    println!("compile with --test to run the registry suite");
}

#[cfg(count_main)]
fn main() {
    use command_registry::{entries, CommandId, Section};

    let all = entries();
    let ok = all.iter().filter(|e| e.ok).count();
    println!("total={} real={} stub={}", all.len(), ok, all.len() - ok);
    for section in Section::ORDER {
        let n = all.iter().filter(|e| e.section == section.label()).count();
        println!("section {:?}: {}", section.label(), n);
    }
    let simulate = all
        .iter()
        .find(|e| e.name == CommandId::Simulate.name())
        .expect("/simulate is registered");
    println!(
        "simulate: section={} ok={} needs_arg={} args={}",
        simulate.section, simulate.ok, simulate.needs_arg, simulate.args
    );
    let log = all
        .iter()
        .find(|e| e.name == CommandId::Log.name())
        .expect("/log is registered");
    println!(
        "log: section={} ok={} needs_arg={} args={}",
        log.section, log.ok, log.needs_arg, log.args
    );
    let replay = all
        .iter()
        .find(|e| e.name == CommandId::Replay.name())
        .expect("/replay is registered");
    println!(
        "replay: section={} ok={} needs_arg={} args={}",
        replay.section, replay.ok, replay.needs_arg, replay.args
    );
    let export = all
        .iter()
        .find(|e| e.name == CommandId::Export.name())
        .expect("/export is registered");
    println!(
        "export: section={} ok={} needs_arg={} args={}",
        export.section, export.ok, export.needs_arg, export.args
    );
    let rollback = all
        .iter()
        .find(|e| e.name == CommandId::Rollback.name())
        .expect("/rollback is registered");
    println!(
        "rollback: section={} ok={} needs_arg={} args={}",
        rollback.section, rollback.ok, rollback.needs_arg, rollback.args
    );
    let compare = all
        .iter()
        .find(|e| e.name == CommandId::Compare.name())
        .expect("/compare is registered");
    println!(
        "compare: section={} ok={} needs_arg={} args={}",
        compare.section, compare.ok, compare.needs_arg, compare.args
    );
    let commit = all
        .iter()
        .find(|e| e.name == CommandId::Commit.name())
        .expect("/commit is registered");
    println!(
        "commit: section={} ok={} needs_arg={} args={}",
        commit.section, commit.ok, commit.needs_arg, commit.args
    );
}
