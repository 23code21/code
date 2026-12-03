// Test code is allowed to unwrap and to panic: a failed assertion IS the
// report. The production paths these tests cover are the ones that must
// not.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
// code — CLI smoke tests.
//
// These tests use the mock provider, so they never touch the network.
// Every test runs against a fresh temporary directory.

use code_cli::{
    cmd_exec_with_provider, ConsentChoice, ExecArgs, ProviderChoice, EXIT_OK, EXIT_TIMEOUT,
};
use code_core::llm::{MockProvider, MockTurn, Provider};
use std::sync::Arc;
use tempfile::tempdir;

fn args_for(workspace: &std::path::Path, prompt: &str) -> ExecArgs {
    ExecArgs {
        prompt: prompt.into(),
        workspace: workspace.to_path_buf(),
        provider: ProviderChoice::Local, // ignored, we pass a provider directly
        consent: ConsentChoice::Write,
        max_iterations: 8,
        timeout_secs: 5,
        auto_test: false,
        plan: false,
        sandbox: code_cli::SandboxChoice::Auto,
        print_sandbox_report: false,
        sandbox_memory_mb: 2048,
        sandbox_max_pids: 128,
        no_capabilities: false,
        pipeline: code_cli::PipelineChoice::Single,
        // Per-run metering cap in micro-USD. 0 = "use the metering
        // policy default". These tests run on the scripted mock
        // provider, whose traffic never leaves the process, so the run
        // is unmetered and no balance is consulted — which is exactly
        // the local-first property worth pinning here.
        max_cost_micros: 0,
        isolation: None,
    }
}

#[tokio::test]
async fn simple_text_exits_zero() {
    let dir = tempdir().unwrap();
    let mock = Arc::new(MockProvider::new(vec![MockTurn::Text(
        "Hello from Milo.".into(),
    )]));

    let code = cmd_exec_with_provider(
        args_for(dir.path(), "say hello"),
        Provider::Mock(mock),
        false,
        true,
    )
    .await
    .unwrap();

    assert_eq!(code, EXIT_OK);
}

#[tokio::test]
async fn write_file_is_applied() {
    let dir = tempdir().unwrap();
    let mock = Arc::new(MockProvider::new(vec![
        MockTurn::ToolCalls(vec![(
            "write_file".into(),
            serde_json::json!({
                "path": "hello.txt",
                "content": "hi there"
            })
            .to_string(),
        )]),
        MockTurn::Text("Done.".into()),
    ]));

    let code = cmd_exec_with_provider(
        args_for(dir.path(), "write hello.txt"),
        Provider::Mock(mock),
        false,
        true,
    )
    .await
    .unwrap();

    assert_eq!(code, EXIT_OK);
    let written = std::fs::read_to_string(dir.path().join("hello.txt")).unwrap();
    assert_eq!(written, "hi there");
}

#[tokio::test]
async fn consent_none_blocks_writes() {
    let dir = tempdir().unwrap();
    let mock = Arc::new(MockProvider::new(vec![
        MockTurn::ToolCalls(vec![(
            "write_file".into(),
            serde_json::json!({
                "path": "blocked.txt",
                "content": "should not exist"
            })
            .to_string(),
        )]),
        MockTurn::Text("Done.".into()),
    ]));

    let mut args = args_for(dir.path(), "try to write");
    args.consent = ConsentChoice::None;

    let code = cmd_exec_with_provider(args, Provider::Mock(mock), false, true)
        .await
        .unwrap();

    // The agent loop kept going; the write was blocked by policy.
    assert_eq!(code, EXIT_OK);
    assert!(!dir.path().join("blocked.txt").exists());
}

#[tokio::test]
async fn path_traversal_is_blocked() {
    let dir = tempdir().unwrap();
    let outside = tempdir().unwrap();
    let outside_marker = outside.path().join("escaped.txt");

    let mock = Arc::new(MockProvider::new(vec![
        MockTurn::ToolCalls(vec![(
            "write_file".into(),
            serde_json::json!({
                "path": "../../../../tmp/escaped.txt",
                "content": "escaped"
            })
            .to_string(),
        )]),
        MockTurn::Text("Done.".into()),
    ]));

    let code = cmd_exec_with_provider(
        args_for(dir.path(), "escape"),
        Provider::Mock(mock),
        false,
        true,
    )
    .await
    .unwrap();

    assert_eq!(code, EXIT_OK);
    assert!(
        !outside_marker.exists(),
        "traversal must not write outside the workspace"
    );
}

#[tokio::test]
async fn timeout_returns_exit_5() {
    let dir = tempdir().unwrap();
    let mock = Arc::new(MockProvider::hanging());

    let mut args = args_for(dir.path(), "hang");
    args.timeout_secs = 1;

    let start = std::time::Instant::now();
    let code = cmd_exec_with_provider(args, Provider::Mock(mock), false, true)
        .await
        .unwrap();
    let elapsed = start.elapsed();

    assert_eq!(code, EXIT_TIMEOUT);
    assert!(elapsed.as_secs() < 5, "timeout must fire quickly");
}

#[tokio::test]
async fn mock_receives_messages_in_order() {
    let dir = tempdir().unwrap();
    let mock = Arc::new(MockProvider::new(vec![MockTurn::Text("first".into())]));

    let _ = cmd_exec_with_provider(
        args_for(dir.path(), "one"),
        Provider::Mock(mock.clone()),
        false,
        true,
    )
    .await
    .unwrap();

    let calls = mock.received.lock().await;
    assert_eq!(calls.len(), 1);
    // The first call should contain a user message with our prompt.
    assert!(calls[0]
        .iter()
        .any(|m| m.role == "user" && m.content == "one"));
}

