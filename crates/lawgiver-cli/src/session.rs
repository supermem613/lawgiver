use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::io::ErrorKind;
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

use lawgiver_core::schema::{
    legacy_default_schema_version, validate_schema_version, SESSION_STATE_SCHEMA_VERSION,
    SHADOW_LOG_SCHEMA_VERSION,
};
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

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SessionStore {
    #[serde(default = "legacy_default_schema_version", alias = "schema_version")]
    pub schema_version: u32,
    #[serde(default)]
    pub sessions: BTreeMap<String, SessionEntry>,
}

impl Default for SessionStore {
    fn default() -> Self {
        Self {
            schema_version: SESSION_STATE_SCHEMA_VERSION,
            sessions: BTreeMap::new(),
        }
    }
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

pub fn shadow_scan_log_path(repo_root: &Path) -> PathBuf {
    repo_root.join(".lawgiver").join("shadow-scan.jsonl")
}

pub fn load_session_store_checked(repo_root: &Path) -> Result<SessionStore, String> {
    let path = session_state_path(repo_root);
    let raw = match fs::read_to_string(&path) {
        Ok(raw) => raw,
        Err(err) if err.kind() == ErrorKind::NotFound => return Ok(SessionStore::default()),
        Err(err) => return Err(format!("failed to read `{}`: {err}", path.display())),
    };
    if !raw.trim_start().starts_with('{') {
        return Err(format!(
            "invalid session state JSON in `{}`: expected JSON object",
            path.display()
        ));
    }
    let store: SessionStore = serde_json::from_str(&raw)
        .map_err(|e| format!("invalid session state JSON in `{}`: {e}", path.display()))?;
    validate_schema_version(
        "session state",
        store.schema_version,
        SESSION_STATE_SCHEMA_VERSION,
    )
    .map_err(|e| format!("invalid session state `{}`: {e}", path.display()))?;
    Ok(store)
}

pub fn save_session_store(repo_root: &Path, store: &SessionStore) -> Result<(), String> {
    let path = session_state_path(repo_root);
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent)
            .map_err(|e| format!("failed to create `{}`: {e}", parent.display()))?;
    }
    let json = serde_json::to_string_pretty(store)
        .map_err(|e| format!("failed to serialize session state: {e}"))?;
    fs::write(&path, json).map_err(|e| format!("failed to write `{}`: {e}", path.display()))
}

pub fn reset_session(repo_root: &Path, session_id: &str) -> Result<(), String> {
    let mut store = load_session_store_checked(repo_root)?;
    store.schema_version = SESSION_STATE_SCHEMA_VERSION;
    store.sessions.insert(
        session_id.to_owned(),
        SessionEntry {
            updated_at_unix: now_unix(),
            ..SessionEntry::default()
        },
    );
    save_session_store(repo_root, &store)
}

pub fn record_denial(repo_root: &Path, session_id: &str, law_id: &str) -> Result<u32, String> {
    let mut store = load_session_store_checked(repo_root)?;
    store.schema_version = SESSION_STATE_SCHEMA_VERSION;
    let entry = store.sessions.entry(session_id.to_owned()).or_default();
    let count = entry.deny_counts.entry(law_id.to_owned()).or_insert(0);
    *count += 1;
    let current = *count;
    entry.updated_at_unix = now_unix();
    save_session_store(repo_root, &store)?;
    Ok(current)
}

pub fn record_edited_file(
    repo_root: &Path,
    session_id: &str,
    rel_path: &str,
) -> Result<(), String> {
    let mut store = load_session_store_checked(repo_root)?;
    store.schema_version = SESSION_STATE_SCHEMA_VERSION;
    let entry = store.sessions.entry(session_id.to_owned()).or_default();
    entry.edited_files.insert(rel_path.replace('\\', "/"));
    entry.updated_at_unix = now_unix();
    save_session_store(repo_root, &store)
}

pub fn record_test_run(
    repo_root: &Path,
    session_id: &str,
    command: &str,
    status: &str,
) -> Result<(), String> {
    let mut store = load_session_store_checked(repo_root)?;
    store.schema_version = SESSION_STATE_SCHEMA_VERSION;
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
    save_session_store(repo_root, &store)
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct ShadowLogHeader {
    #[serde(default = "legacy_default_schema_version", alias = "schema_version")]
    schema_version: u32,
}

pub fn validate_shadow_log(repo_root: &Path) -> Result<(), String> {
    let path = shadow_log_path(repo_root);
    let mut file = match fs::File::open(&path) {
        Ok(file) => file,
        Err(err) if err.kind() == ErrorKind::NotFound => return Ok(()),
        Err(err) => return Err(format!("failed to read `{}`: {err}", path.display())),
    };
    file.lock_shared()
        .map_err(|e| format!("failed to lock `{}`: {e}", path.display()))?;
    let mut raw = String::new();
    use std::io::Read;
    file.read_to_string(&mut raw)
        .map_err(|e| format!("failed to read `{}`: {e}", path.display()))?;
    validate_shadow_log_contents(&path, &raw)
}

pub fn validate_shadow_scan_log(repo_root: &Path) -> Result<(), String> {
    let path = shadow_scan_log_path(repo_root);
    let mut file = match fs::File::open(&path) {
        Ok(file) => file,
        Err(err) if err.kind() == ErrorKind::NotFound => return Ok(()),
        Err(err) => return Err(format!("failed to read `{}`: {err}", path.display())),
    };
    file.lock_shared()
        .map_err(|e| format!("failed to lock `{}`: {e}", path.display()))?;
    let mut raw = String::new();
    use std::io::Read;
    file.read_to_string(&mut raw)
        .map_err(|e| format!("failed to read `{}`: {e}", path.display()))?;
    validate_shadow_log_contents(&path, &raw)
}

fn validate_shadow_log_contents(path: &Path, raw: &str) -> Result<(), String> {
    for (idx, line) in raw.lines().enumerate() {
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        let line_no = idx + 1;
        if !trimmed.starts_with('{') {
            return Err(format!(
                "invalid shadow log record in `{}` line {line_no}: expected JSON object",
                path.display()
            ));
        }
        let header: ShadowLogHeader = serde_json::from_str(trimmed).map_err(|e| {
            format!(
                "invalid shadow log record in `{}` line {line_no}: {e}",
                path.display()
            )
        })?;
        validate_schema_version(
            "shadow log",
            header.schema_version,
            SHADOW_LOG_SCHEMA_VERSION,
        )
        .map_err(|e| {
            format!(
                "invalid shadow log `{}` line {line_no}: {e}",
                path.display()
            )
        })?;
    }
    Ok(())
}

pub fn append_shadow_findings(
    repo_root: &Path,
    session_id: &str,
    event: &str,
    findings: &[&lawgiver_core::finding::Finding],
) -> Result<(), String> {
    if findings.is_empty() {
        return Ok(());
    }
    let path = shadow_log_path(repo_root);
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent)
            .map_err(|e| format!("failed to create `{}`: {e}", parent.display()))?;
    }
    // Serialize the whole batch up front so lock hold time is minimal and writes are atomic per batch.
    let at_unix = now_unix();
    let mut batch_buf = String::new();
    for finding in findings {
        let line = serde_json::json!({
            "schemaVersion": SHADOW_LOG_SCHEMA_VERSION,
            "atUnix": at_unix,
            "sessionId": session_id,
            "event": event,
            "lawId": finding.law_id,
            "file": finding.file,
            "line": finding.line,
            "symbol": finding.symbol,
            "message": finding.message,
        });
        batch_buf.push_str(&line.to_string());
        batch_buf.push('\n');
    }

    let mut file = fs::OpenOptions::new()
        .read(true)
        .write(true)
        .create(true)
        .truncate(false)
        .open(&path)
        .map_err(|e| format!("failed to open `{}`: {e}", path.display()))?;
    file.lock()
        .map_err(|e| format!("failed to lock `{}`: {e}", path.display()))?;

    use std::io::{Read, Seek, SeekFrom, Write};
    let mut raw = String::new();
    file.read_to_string(&mut raw)
        .map_err(|e| format!("failed to read `{}`: {e}", path.display()))?;
    validate_shadow_log_contents(&path, &raw)?;

    let payload = if !raw.is_empty() && !raw.ends_with('\n') {
        format!("\n{batch_buf}")
    } else {
        batch_buf
    };
    file.seek(SeekFrom::End(0))
        .map_err(|e| format!("failed to seek `{}`: {e}", path.display()))?;
    file.write_all(payload.as_bytes())
        .map_err(|e| format!("failed to write `{}`: {e}", path.display()))?;
    file.flush()
        .map_err(|e| format!("failed to flush `{}`: {e}", path.display()))
}

pub fn append_shadow_scan_findings(
    repo_root: &Path,
    findings: &[&lawgiver_core::finding::Finding],
) -> Result<(), String> {
    if findings.is_empty() {
        return Ok(());
    }
    let path = shadow_scan_log_path(repo_root);
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent)
            .map_err(|e| format!("failed to create `{}`: {e}", parent.display()))?;
    }

    let at_unix = now_unix();
    let mut batch_buf = String::new();
    for finding in findings {
        let line = serde_json::json!({
            "schemaVersion": SHADOW_LOG_SCHEMA_VERSION,
            "atUnix": at_unix,
            "sessionId": "scan",
            "event": "scan",
            "source": "scan",
            "lawId": finding.law_id,
            "file": finding.file,
            "line": finding.line,
            "symbol": finding.symbol,
            "message": finding.message,
        });
        batch_buf.push_str(&line.to_string());
        batch_buf.push('\n');
    }

    let mut file = fs::OpenOptions::new()
        .read(true)
        .write(true)
        .create(true)
        .truncate(false)
        .open(&path)
        .map_err(|e| format!("failed to open `{}`: {e}", path.display()))?;
    file.lock()
        .map_err(|e| format!("failed to lock `{}`: {e}", path.display()))?;

    use std::io::{Read, Seek, SeekFrom, Write};
    let mut raw = String::new();
    file.read_to_string(&mut raw)
        .map_err(|e| format!("failed to read `{}`: {e}", path.display()))?;
    validate_shadow_log_contents(&path, &raw)?;
    let payload = if !raw.is_empty() && !raw.ends_with('\n') {
        format!("\n{batch_buf}")
    } else {
        batch_buf
    };
    file.seek(SeekFrom::End(0))
        .map_err(|e| format!("failed to seek `{}`: {e}", path.display()))?;
    file.write_all(payload.as_bytes())
        .map_err(|e| format!("failed to write `{}`: {e}", path.display()))?;
    file.flush()
        .map_err(|e| format!("failed to flush `{}`: {e}", path.display()))
}

#[cfg(test)]
mod tests {
    use super::*;
    use lawgiver_core::finding::{Finding, LawLayer, Severity};

    fn sample_finding(idx: usize) -> Finding {
        Finding {
            law_id: format!("demo/shadow-{idx}"),
            severity: Severity::Shadow,
            file: "<hook>".into(),
            line: (idx + 1) as i64,
            column: 1,
            symbol: format!("sym-{idx}"),
            message: format!("shadow finding {idx}"),
            fix: None,
            context: None,
            decision: None,
            layer: LawLayer::Repo,
        }
    }

    #[test]
    fn shadow_log_rejects_non_object_json_records() {
        let dir = tempfile::tempdir().expect("tempdir");
        let path = shadow_log_path(dir.path());
        fs::create_dir_all(path.parent().expect("parent")).expect("mkdir");
        fs::write(&path, "[1]\n").expect("write array record");

        let err = validate_shadow_log(dir.path()).expect_err("array must fail validation");
        assert!(
            err.contains("expected JSON object"),
            "unexpected err: {err}"
        );

        let f = sample_finding(0);
        let append_err =
            append_shadow_findings(dir.path(), "s1", "PreToolUse", &[&f]).expect_err("append err");
        assert!(
            append_err.contains("expected JSON object"),
            "unexpected append err: {append_err}"
        );
        assert_eq!(
            fs::read_to_string(&path).expect("re-read"),
            "[1]\n",
            "incompatible shadow log must remain untouched"
        );
    }

    #[test]
    fn shadow_log_concurrent_batch_appends_never_interleave() {
        let dir = tempfile::tempdir().expect("tempdir");
        let root = dir.path().to_path_buf();
        let threads = 8usize;
        let batches_per_thread = 10usize;
        let findings_per_batch = 2usize;

        let mut handles = Vec::new();
        for t in 0..threads {
            let repo_root = root.clone();
            handles.push(std::thread::spawn(move || {
                for b in 0..batches_per_thread {
                    let f1 = sample_finding(t * 100 + b * 2);
                    let f2 = sample_finding(t * 100 + b * 2 + 1);
                    append_shadow_findings(
                        &repo_root,
                        &format!("session-{t}"),
                        "PreToolUse",
                        &[&f1, &f2],
                    )
                    .expect("concurrent append");
                }
            }));
        }
        for handle in handles {
            handle.join().expect("thread join");
        }

        validate_shadow_log(&root).expect("concurrent shadow log must stay valid");
        let raw = fs::read_to_string(shadow_log_path(&root)).expect("read shadow log");
        let lines: Vec<&str> = raw.lines().filter(|l| !l.trim().is_empty()).collect();
        assert_eq!(
            lines.len(),
            threads * batches_per_thread * findings_per_batch
        );
        for line in lines {
            let val: serde_json::Value = serde_json::from_str(line).expect("valid json line");
            assert!(val.is_object(), "each line must be a JSON object");
            assert_eq!(val["schemaVersion"], SHADOW_LOG_SCHEMA_VERSION);
        }
    }
}
