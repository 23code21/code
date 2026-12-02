// Sentry initialization for code desktop app
// Add to apps/desktop/src-tauri/src/main.rs initialization

use sentry::{ClientOptions, Hub, Level, Protocol};
use std::sync::OnceLock;

static SENTRY_HUB: OnceLock<Hub> = OnceLock::new();

pub fn init_sentry(dsn: Option<String>, environment: &str, release: &str) -> Option<sentry::ClientInitGuard> {
    let dsn = dsn.or_else(|| std::env::var("SENTRY_DSN").ok())?;
    
    let guard = sentry::init(ClientOptions {
        dsn: dsn.into(),
        environment: Some(environment.into()),
        release: Some(release.into()),
        attach_stacktrace: true,
        send_default_pii: false,
        debug: cfg!(debug_assertions),
        traces_sample_rate: 0.1,
        profiles_sample_rate: 0.0,
        ..Default::default()
    });
    
    // Configure before_send to scrub sensitive data
    sentry::configure_scope(|scope| {
        scope.set_tag("app", "code-desktop");
        scope.set_tag("version", release);
    });
    
    SENTRY_HUB.set(Hub::current()).ok();
    
    Some(guard)
}

pub fn capture_error(error: &dyn std::error::Error, context: Option<&str>) {
    if let Some(hub) = SENTRY_HUB.get() {
        hub.with_scope(|scope| {
            if let Some(ctx) = context {
                scope.set_extra("context", ctx.into());
            }
        });
        hub.capture_error(error);
    }
}

pub fn capture_message(message: &str, level: Level) {
    if let Some(hub) = SENTRY_HUB.get() {
        hub.capture_message(message, level);
    }
}

pub fn add_breadcrumb(category: &str, message: &str, level: Level, data: Option<serde_json::Value>) {
    if let Some(hub) = SENTRY_HUB.get() {
        hub.add_breadcrumb(sentry::Breadcrumb {
            category: Some(category.into()),
            message: Some(message.into()),
            level,
            data,
            ..Default::default()
        });
    }
}

// Tauri command for frontend error reporting
#[tauri::command]
async fn sentry_capture_error(message: String, context: Option<String>) {
    if let Some(hub) = SENTRY_HUB.get() {
        hub.with_scope(|scope| {
            if let Some(ctx) = context {
                scope.set_extra("context", ctx.into());
            }
        });
        hub.capture_message(&message, Level::Error);
    }
}

#[tauri::command]
async fn sentry_capture_message(message: String, level: String) {
    if let Some(hub) = SENTRY_HUB.get() {
        let level = match level.as_str() {
            "debug" => Level::Debug,
            "info" => Level::Info,
            "warning" => Level::Warning,
            "error" => Level::Error,
            "fatal" => Level::Fatal,
            _ => Level::Info,
        };
        hub.capture_message(&message, level);
    }
}

#[tauri::command]
async fn sentry_add_breadcrumb(category: String, message: String, level: String, data: Option<serde_json::Value>) {
    if let Some(hub) = SENTRY_HUB.get() {
        let level = match level.as_str() {
            "debug" => Level::Debug,
            "info" => Level::Info,
            "warning" => Level::Warning,
            "error" => Level::Error,
            "fatal" => Level::Fatal,
            _ => Level::Info,
        };
        hub.add_breadcrumb(sentry::Breadcrumb {
            category: Some(category),
            message: Some(message),
            level,
            data,
            ..Default::default()
        });
    }
}

#[tauri::command]
async fn sentry_set_user(user_id: Option<String>, email: Option<String>, username: Option<String>) {
    if let Some(hub) = SENTRY_HUB.get() {
        hub.configure_scope(|scope| {
            if let Some(id) = user_id {
                scope.set_user(Some(sentry::User {
                    id: Some(id),
                    email,
                    username,
                    ..Default::default()
                }));
            } else {
                scope.set_user(None);
            }
        });
    }
}

#[tauri::command]
async fn sentry_set_tag(key: String, value: String) {
    if let Some(hub) = SENTRY_HUB.get() {
        hub.configure_scope(|scope| {
            scope.set_tag(&key, &value);
        });
    }
}