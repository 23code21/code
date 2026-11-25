// Standalone execution harness for the core half of `/simulate`.
//
// The cargo lock was held for the whole session. `test_graph` and
// `test_impact` have no dependency on the rest of `milo-core` beyond two
// small types, so those two types are stubbed here and the real modules
// are compiled directly with rustc against the rlibs that already exist
// in `target/debug/deps`.
//
// What is real in this harness:
//   * `crates/core/src/bounded.rs` (verbatim)
//   * `crates/core/src/test_graph.rs` (verbatim)
//   * `crates/core/src/test_impact.rs` (verbatim)
//
// What is stubbed:
//   * `execution_ticket::{RequestedAction, TicketConsumer}` - only the
//     shapes `test_graph` names. No consumer is attached, so `authorize`
//     is never called.
//   * `index::Language` - the variant set and the two filename helpers.
//     The empty-directory graph and the renderer checks do not depend on
//     language detection.
//
// Compile and run commands are in the evidence log next to this file.

#![allow(dead_code)]

mod index {
    use serde::{Deserialize, Serialize};

    #[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
    #[serde(rename_all = "snake_case")]
    pub enum Language {
        Rust,
        TypeScript,
        JavaScript,
        Python,
        Go,
        Java,
        Kotlin,
        Swift,
        CSharp,
        C,
        Cpp,
        Ruby,
        Php,
        Shell,
        Markdown,
        Toml,
        Yaml,
        Json,
        Xml,
        Html,
        Css,
        Sql,
        Dockerfile,
        Makefile,
        Other,
    }

    impl Language {
        pub fn from_extension(ext: &str) -> Language {
            match ext.to_ascii_lowercase().as_str() {
                "rs" => Language::Rust,
                "ts" | "tsx" | "mts" | "cts" => Language::TypeScript,
                "js" | "jsx" | "mjs" | "cjs" => Language::JavaScript,
                "py" | "pyi" | "pyw" => Language::Python,
                "go" => Language::Go,
                "java" => Language::Java,
                "kt" | "kts" => Language::Kotlin,
                "swift" => Language::Swift,
                "cs" => Language::CSharp,
                "c" | "h" => Language::C,
                "cpp" | "cc" | "cxx" | "hpp" | "hh" | "hxx" => Language::Cpp,
                "rb" => Language::Ruby,
                "php" => Language::Php,
                "sh" | "bash" | "zsh" | "fish" => Language::Shell,
                "md" | "markdown" | "mdx" => Language::Markdown,
                "toml" => Language::Toml,
                "yaml" | "yml" => Language::Yaml,
                "json" | "jsonc" => Language::Json,
                "xml" => Language::Xml,
                "html" | "htm" => Language::Html,
                "css" | "scss" | "sass" | "less" => Language::Css,
                "sql" => Language::Sql,
                _ => Language::Other,
            }
        }

        pub fn from_filename(name: &str) -> Option<Language> {
            match name {
                "Dockerfile" | "dockerfile" | "Containerfile" => Some(Language::Dockerfile),
                "Makefile" | "makefile" | "GNUmakefile" => Some(Language::Makefile),
                _ => None,
            }
        }
    }
}

mod execution_ticket {
    use anyhow::Result;

    #[derive(Debug, Clone)]
    pub enum RequestedAction {
        RunCommand { cmd: String, args: Vec<String> },
        SymbolQuery { query: String },
    }

    /// In the real crate this is a struct with state. The harness never
    /// attaches a consumer, so the shape of `authorize` is all the
    /// compiler needs; the method is never reached.
    pub struct TicketConsumer;

    impl TicketConsumer {
        pub async fn authorize(&self, _action: &RequestedAction) -> Result<()> {
            Ok(())
        }
    }
}

#[path = "../../crates/core/src/bounded.rs"]
mod bounded;

#[path = "../../crates/core/src/test_graph.rs"]
mod test_graph;

#[path = "../../crates/core/src/test_impact.rs"]
mod test_impact;

use test_impact::{ChangeSet, Confidence, ConfidenceReason, ImpactReport, SelectedTest, TestPlan};

fn main() -> anyhow::Result<()> {
    // 1. The documented path boundary: absolute forms are refused, the
    //    two harmless normalizations still happen.
    for raw in [
        "/etc/passwd",
        "C:/repo/src/a.rs",
        "c:relative",
        "//server/share",
    ] {
        assert!(
            ChangeSet::new([raw]).is_err(),
            "absolute form accepted: {raw:?}"
        );
    }
    assert_eq!(
        ChangeSet::new(["src\\a.rs"])?.files(),
        ["src/a.rs"],
        "backslashes must fold"
    );
    assert_eq!(
        ChangeSet::new(["./src//a.rs"])?.files(),
        ["src/a.rs"],
        "dot and empty segments must drop"
    );
    assert!(ChangeSet::new(["src/../secret"]).is_err());

    // 2. An empty graph plus an unknown changed file must produce a FULL
    //    RUN with the file named, not an empty "nothing affected" set.
    let dir = tempfile::tempdir()?;
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()?;
    runtime.block_on(async {
        let graph =
            test_graph::TestGraph::build(dir.path(), test_graph::TestGraphConfig::default())
                .await?;
        let change = ChangeSet::new(["src/not/in/the/graph.rs"])?;
        let report = test_impact::ImpactAnalyzer::new(&graph, test_impact::ImpactConfig::default())
            .analyze(&change)?;
        assert!(report.full_run, "unknown file must not narrow the run");
        assert!(
            report
                .full_run_reasons
                .iter()
                .any(|r| matches!(r, test_impact::FullRunReason::UnknownChangedFile { .. })),
            "the reason must name the unknown file: {:?}",
            report.full_run_reasons
        );

        // The desktop arm calls `analyze_checked`, not `analyze`, so the
        // staleness re-read is part of the route that must be exercised.
        let checked =
            test_impact::ImpactAnalyzer::new(&graph, test_impact::ImpactConfig::default())
                .analyze_checked(&change)
                .await?;
        assert!(checked.full_run, "checked route must also fail closed");
        Ok::<(), anyhow::Error>(())
    })?;

    // 3. The plan renderer: a multi-byte warning straddling the old cut
    //    point used to panic in String::truncate, and the marker was
    //    appended past the cap. Both are regression assertions now.
    let plan = TestPlan {
        schema: 1,
        version: "harness".into(),
        full_run: false,
        steps: Vec::new(),
        estimated_tests: 0,
        warnings: vec!["ä".repeat(20_000)],
        report_hash: String::new(),
        generated_at_unix: 0,
    };
    let rendered = plan.render();
    assert!(
        rendered.len() <= test_impact::MAX_PLAN_RENDER_BYTES,
        "plan render {} exceeds {}",
        rendered.len(),
        test_impact::MAX_PLAN_RENDER_BYTES
    );
    assert!(
        rendered.ends_with("[plan render truncated]\n"),
        "plan marker must be last: {:?}",
        &rendered[rendered.len().saturating_sub(40)..]
    );
    assert!(std::str::from_utf8(rendered.as_bytes()).is_ok());

    // 4. The report renderer with 50 long multi-byte test names: over the
    //    report cap, on a character boundary, marker last.
    let selected_tests: Vec<SelectedTest> = (0..50)
        .map(|i| SelectedTest {
            test_id: i,
            qualified_name: format!("{i}:{}", "ä".repeat(800)),
            file_path: "src/lib.rs".into(),
            target: "demo".into(),
            harness: test_graph::TestHarness::CargoTest,
            kind: test_graph::TestKind::Unit,
            confidence: Confidence::from_bp(9_000),
            reasons: vec![ConfidenceReason::FileChanged],
        })
        .collect();
    let report = ImpactReport {
        schema: 1,
        version: "harness".into(),
        change: "src/lib.rs".into(),
        changed_files: vec!["src/lib.rs".into()],
        total_tests: 50,
        selected: 50,
        selected_tests,
        full_run: false,
        full_run_reasons: Vec::new(),
        warnings: Vec::new(),
        plan,
        report_hash: String::new(),
        generated_at_unix: 0,
    };
    let rendered = report.render();
    assert!(
        rendered.len() <= test_impact::MAX_REPORT_RENDER_BYTES,
        "report render {} exceeds {}",
        rendered.len(),
        test_impact::MAX_REPORT_RENDER_BYTES
    );
    assert!(
        rendered.ends_with("[report render truncated]\n"),
        "report marker must be last"
    );
    assert!(std::str::from_utf8(rendered.as_bytes()).is_ok());

    println!("simulate-core-harness: all assertions passed");
    Ok(())
}
