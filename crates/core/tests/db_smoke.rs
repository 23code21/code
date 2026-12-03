// Test code is allowed to unwrap and to panic: a failed assertion IS the
// report. The production paths these tests cover are the ones that must
// not.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
// Smoke test for the persistence layer.
use code_core::crypto::random_salt;
use code_core::crypto::Vault;
use code_core::db::Db;
use tempfile::tempdir;

#[tokio::test]
async fn end_to_end() {
    let dir = tempdir().unwrap();
    let db_path = dir.path().join("code.db");
    let db = Db::open(&db_path).await.unwrap();

    let salt = random_salt();
    let vault = Vault::from_password("supersecret123", &salt).unwrap();

    // 1. Project + chat
    let project_id = db.create_project("Demo").await.unwrap();
    let chat_id = db
        .create_chat(Some(project_id), "First chat", &vault)
        .await
        .unwrap();

    // 2. Messages
    db.append_message(chat_id, "user", "hello milo", &vault)
        .await
        .unwrap();
    db.append_message(chat_id, "assistant", "hi", &vault)
        .await
        .unwrap();

    let msgs = db.messages_for_chat(chat_id, &vault).await.unwrap();
    assert_eq!(msgs.len(), 2);
    assert_eq!(msgs[0].content, "hello milo");

    // 3. List chats
    let chats = db.list_chats(&vault).await.unwrap();
    assert_eq!(chats.len(), 1);
    assert_eq!(chats[0].2, "First chat");

    // 4. Audit
    db.audit("login", Some("ok"), &vault).await.unwrap();

    db.close().await;
}

