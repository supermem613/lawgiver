use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

use serde::{Deserialize, Serialize};

pub const REPEAT_DENY_ESCALATION_THRESHOLD: u32 = 3;

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SessionEntry {
    #[serde(default)]
    pub deny_counts: BTreeMap<String, u32>,
    #[serde(default)]
    pub edited_files: BTreeSet<String>,
    #[serde(default)]
    pub test_runs: Vec<TestRunRecord>,
    #[serde(default)]
    pub updated_at_unix: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct TestRunRecord {
    pub command: String,
    pub status: String,
    pub at_unix: u64,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SessionStore {
    #[serde(default)]
    pub sessions: BTreeMap<String, SessionEntry>,
}

pub fn now_unix() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

pub fn session_state_path(repo_root: &Path) -> PathBuf {
    repo_root.join(".lawgiver").join("session-state.json")
}

pub fn shadow_log_path(repo_root: &Path) -> PathBuf {
    repo_root.join(".lawgiver").join("shadow.jsonl")
}

pub fn load_session_store(repo_root: &Path) -> SessionStore {
    let path = session_state_path(repo_root);
    let Ok(raw) = fs::read_to_string(&path) else {
        return SessionStore::default();
    };
    serde_json::from_str(&raw).unwrap_or_default()
}

pub fn save_session_store(repo_root: &Path, store: &SessionStore) {
    let path = session_state_path(repo_root);
    if let Some(parent) = path.parent() {
        let _ = fs::create_dir_all(parent);
    }
    if let Ok(json) = serde_json::to_string_pretty(store) {
        let _ = fs::write(&path, json);
    }
}

pub fn reset_session(repo_root: &Path, session_id: &str) {
    let mut store = load_session_store(repo_root);
    store.sessions.insert(
        session_id.to_owned(),
        SessionEntry {
            updated_at_unix: now_unix(),
            ..SessionEntry::default()
        },
    );
    save_session_store(repo_root, &store);
}

pub fn record_denial(repo_root: &Path, session_id: &str, law_id: &str) -> u32 {
    let mut store = load_session_store(repo_root);
    let entry = store.sessions.entry(session_id.to_owned()).or_default();
    let count = entry.deny_counts.entry(law_id.to_owned()).or_insert(0);
    *count += 1;
    let current = *count;
    entry.updated_at_unix = now_unix();
    save_session_store(repo_root, &store);
    current
}

pub fn record_edited_file(repo_root: &Path, session_id: &str, rel_path: &str) {
    let mut store = load_session_store(repo_root);
    let entry = store.sessions.entry(session_id.to_owned()).or_default();
    entry.edited_files.insert(rel_path.replace('\\', "/"));
    entry.updated_at_unix = now_unix();
    save_session_store(repo_root, &store);
}

pub fn record_test_run(repo_root: &Path, session_id: &str, command: &str, status: &str) {
    let mut store = load_session_store(repo_root);
    let entry = store.sessions.entry(session_id.to_owned()).or_default();
    entry.test_runs.push(TestRunRecord {
        command: command.to_owned(),
        status: status.to_owned(),
        at_unix: now_unix(),
    });
    // Keep only the latest 64 test runs per session to bound state file growth.
    if entry.test_runs.len() > 64 {
        let drain_count = entry.test_runs.len() - 64;
        entry.test_runs.drain(0..drain_count);
    }
    entry.updated_at_unix = now_unix();
    save_session_store(repo_root, &store);
}

pub fn append_shadow_finding(repo_root: &Path, session_id: &str, event: &str, finding: &lawgiver_core::finding::Finding) {
    let path = shadow_log_path(repo_root);
    if let Some(parent) = path.parent() {
        let _ = fs::create_dir_all(parent);
    }
    let line = serde_json::json!({
        "atUnix": now_unix(),
        "sessionId": session_id,
        "event": event,
        "lawId": finding.law_id,
        "file": finding.file,
        "line": finding.line,
        "symbol": finding.symbol,
        "message": finding.message,
    });
    if let Ok(mut file) = fs::OpenOptions::new().create(true).append(true).open(&path) {
        use std::io::Write;
        let _ = writeln!(file, "{line}");
    }
}
