// The transport, tested directly, with the RAW answer printed.
//
// The live run says the extractor found no object in an answer that the
// error message renders as `{ \"logline\": ...` - and that escaping is RUST'S
// `Debug` for a `String`, not the model's own escaping. So the answer may
// well be valid JSON that the extractor failed to find.
//
// This test asks the gateway for one small JSON object through the REAL
// transport, with the REAL options, and prints the bytes.
//
// The bytes are printed as a Rust string, one character per line for the
// first sixty, so that a stray backslash or a missing brace is VISIBLE
// rather than inferred.

use crate::llm::{Message, Provider, StreamOptions};

#[tokio::test]
#[ignore = "needs a local Ollama gateway on 127.0.0.1:11434; run with --ignored"]
async fn the_transport_returns_a_json_object_when_asked_for_one() {
    let model = std::env::var("MILO_STUDIO_LIVE_MODEL")
        .ok()
        .filter(|v| !v.trim().is_empty())
        .unwrap_or_else(|| "qwen2.5-coder:7b".to_string());

    let provider = Provider::ollama_with("http://127.0.0.1:11434", model.clone());
    let (tx, mut rx) = tokio::sync::mpsc::channel(64);

    let messages = vec![Message::user(
        "Give a JSON object with the key \"logline\" and the value \"x\".".to_string(),
    )];

    let opts = StreamOptions::default()
        .with_max_tokens(512)
        .with_no_think()
        .with_json_mode();

    let provider_for_stream = provider.clone();
    let handle = tokio::spawn(async move {
        crate::llm::stream_chat_json_opts(provider_for_stream, messages, Vec::new(), tx, opts).await
    });

    let mut raw = String::new();
    while let Some(chunk) = rx.recv().await {
        if !chunk.delta.is_empty() {
            raw.push_str(&chunk.delta);
        }
    }
    let result = handle.await.expect("the stream task joins");
    assert!(result.is_ok(), "the transport failed: {:?}", result.err());

    eprintln!("--- the raw answer, one character per line ---");
    for (i, c) in raw.chars().take(120).enumerate() {
        eprintln!("{:>4} {:?}", i, c);
    }
    eprintln!("--- the answer as a string ---");
    eprintln!("{}", raw);
    eprintln!("--- does it parse? ---");
    match serde_json::from_str::<serde_json::Value>(raw.trim()) {
        Ok(v) => eprintln!("YES: {}", v),
        Err(e) => eprintln!("NO: {}", e),
    }
}
