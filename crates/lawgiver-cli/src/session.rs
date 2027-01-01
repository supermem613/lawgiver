use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::fs;
use std::io::ErrorKind;
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

use lawgiver_core::schema::{
    legacy_default_schema_version, validate_schema_version, SESSION_STATE_SCHEMA_VERSION,
    SHADOW_LOG_SCHEMA_VERSION,
};
use lawgiver_extract::hook::SessionEvent;
use lawgiver_laws::config::default_user_dir;
use serde::{Deserialize, Serialize};

pub const REPEAT_DENY_ESCALATION_THRESHOLD: u32 = 3;
const SHARED_SESSION_FILE: &str = "session-state.json";

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SessionEntry {
    #[serde(default)]
    pub deny_counts: BTreeMap<String, u32>,
    #[serde(default)]
    pub edited_files: BTreeSet<String>,
    #[serde(default)]
    pub test_runs: Vec<TestRunRecord>,
    #[serde(default, skip_serializing_if = "VecDeque::is_empty")]
    pub events: VecDeque<SessionEvent>,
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

/// Hook state is per user and canonical worktree, independent of project policy files.
pub fn resolve_runtime_state_dir(repo_root: &Path) -> PathBuf {
    let root = repo_root.canonicalize();
    runtime_state_dir(root.as_deref().unwrap_or(repo_root))
}

fn runtime_state_dir(root: &Path) -> PathBuf {
    let norm = root.to_string_lossy().replace('\\', "/");
    let hash = blake3::hash(norm.as_bytes()).to_hex();
    let short_hash = &hash.as_str()[..16];
    let mut user_dir = default_user_dir();
    if !user_dir.is_absolute() {
        // Ask the OS for the account profile when the environment omits it.
        if let Some(home) = std::env::home_dir() {
            user_dir = home.join(".lawgiver");
        }
    }
    user_dir.join("state").join(short_hash)
}

pub(crate) fn has_worktree_marker(root: &Path) -> bool {
    root.join(".git").exists() || root.join(".sd").join("meta.json").is_file()
}

fn check_runtime_path(repo_root: &Path, path: &Path) -> Result<(), String> {
    check_resolved_path(&resolve_root(repo_root)?, path)
}

fn resolve_root(repo_root: &Path) -> Result<PathBuf, String> {
    repo_root
        .canonicalize()
        .map_err(|e| format!("failed to resolve `{}`: {e}", repo_root.display()))
}

fn check_resolved_path(root: &Path, path: &Path) -> Result<(), String> {
    if !path.is_absolute() {
        return Err("hook state requires an absolute user home directory".into());
    }
    // Check the nearest existing ancestor before creating any directories.
    for ancestor in path.ancestors() {
        match ancestor.canonicalize() {
            Ok(actual) => {
                // The ancestor walk also checks root when the state is under it.
                if !actual.ancestors().any(has_worktree_marker)
                    && (!actual.starts_with(root) || is_home_state(root, &actual))
                {
                    return Ok(());
                }
                return Err(format!(
                    "hook state must be outside the worktree: `{}`",
                    path.display()
                ));
            }
            Err(e) if e.kind() == ErrorKind::NotFound => continue,
            Err(e) => return Err(format!("failed to resolve `{}`: {e}", ancestor.display())),
        }
    }
    Err(format!(
        "cannot resolve hook state path `{}`",
        path.display()
    ))
}

fn is_home_state(root: &Path, actual: &Path) -> bool {
    let home_state = root.join(".lawgiver").join("state");
    (actual.starts_with(&home_state) || home_state.starts_with(actual))
        && default_user_dir()
            .parent()
            .and_then(|home| home.canonicalize().ok())
            .as_deref()
            == Some(root)
}

/// The state directory and the file of one session in it.
fn checked_session_path(repo_root: &Path, session_id: &str) -> Result<(PathBuf, PathBuf), String> {
    let root = resolve_root(repo_root)?;
    let dir = runtime_state_dir(&root);
    let path = session_file(&dir, session_id);
    check_resolved_path(&root, &path)?;
    Ok((dir, path))
}

/// One file per session keeps the cost of a hook call independent of earlier sessions. Windows took
/// 121 ms to read a 1 MB file that the previous call had replaced. Hosts choose the session id, so
/// hash it instead of using it as a file name.
fn session_file(dir: &Path, session_id: &str) -> PathBuf {
    let hash = blake3::hash(session_id.as_bytes()).to_hex();
    dir.join("sessions")
        .join(format!("{}.json", &hash.as_str()[..32]))
}

pub fn session_state_path(repo_root: &Path, session_id: &str) -> PathBuf {
    session_file(&resolve_runtime_state_dir(repo_root), session_id)
}

/// Versions before 1.2.2 kept all sessions in this file. It is read for a session that has no file
/// of its own yet, and never written.
pub fn shared_session_state_path(repo_root: &Path) -> PathBuf {
    resolve_runtime_state_dir(repo_root).join(SHARED_SESSION_FILE)
}

pub fn shadow_log_path(repo_root: &Path) -> PathBuf {
    resolve_runtime_state_dir(repo_root).join("shadow.jsonl")
}

pub fn shadow_scan_log_path(repo_root: &Path) -> PathBuf {
    repo_root.join(".lawgiver").join("shadow-scan.jsonl")
}

pub fn default_hook_audit_path() -> PathBuf {
    default_user_dir().join("hook-audit.jsonl")
}

pub struct HookAuditEntry<'a> {
    pub session_id: &'a str,
    pub repo_root: &'a Path,
    pub event: &'a str,
    pub tool: &'a str,
    pub decision: &'a str,
    pub approved_by: Option<&'a str>,
    pub findings: &'a [lawgiver_core::finding::Finding],
    pub duration_ms: u64,
}

/// Appends one compact JSONL audit record when `[hooks] audit_log = true` is enabled
/// in the selected hook config. Stores decision metadata and law IDs only; omits raw finding symbols
/// and tool arguments so sensitive values are never written to disk.
pub fn append_hook_audit_entry(
    custom_path: Option<&str>,
    entry: &HookAuditEntry<'_>,
) -> Result<(), String> {
    let path = match custom_path {
        Some(raw) if !raw.trim().is_empty() => {
            let trimmed = raw.trim();
            if let Some(rest) = trimmed
                .strip_prefix("~/")
                .or_else(|| trimmed.strip_prefix("~\\"))
            {
                default_user_dir()
                    .parent()
                    .map(|home| home.join(rest))
                    .unwrap_or_else(|| PathBuf::from(trimmed))
            } else {
                PathBuf::from(trimmed)
            }
        }
        _ => default_hook_audit_path(),
    };
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent)
            .map_err(|e| format!("failed to create `{}`: {e}", parent.display()))?;
    }
    let finding_summaries: Vec<serde_json::Value> = entry
        .findings
        .iter()
        .map(|f| {
            serde_json::json!({
                "lawId": f.law_id,
                "severity": f.severity,
            })
        })
        .collect();
    let line = serde_json::json!({
        "atUnix": now_unix(),
        "sessionId": entry.session_id,
        "repo": entry.repo_root.to_string_lossy().replace('\\', "/"),
        "event": entry.event,
        "tool": entry.tool,
        "decision": entry.decision,
        "approvedBy": entry.approved_by,
        "durationMs": entry.duration_ms,
        "findings": finding_summaries,
    });
    let mut file = fs::OpenOptions::new()
        .create(true)
        .append(true)
        .open(&path)
        .map_err(|e| format!("failed to open `{}`: {e}", path.display()))?;
    use std::io::Write;
    writeln!(file, "{}", line).map_err(|e| format!("failed to write `{}`: {e}", path.display()))
}

pub(crate) fn load_session(
    repo_root: &Path,
    session_id: &str,
) -> Result<Option<SessionEntry>, String> {
    let (dir, path) = checked_session_path(repo_root, session_id)?;
    read_session(&dir, &path, session_id)
}

fn read_session(dir: &Path, path: &Path, session_id: &str) -> Result<Option<SessionEntry>, String> {
    let store = match read_session_store(path)? {
        Some(store) => Some(store),
        None => read_session_store(&dir.join(SHARED_SESSION_FILE))?,
    };
    Ok(store.and_then(|mut store| store.sessions.remove(session_id)))
}

/// Validate every session file of a worktree. Returns the number of files and the errors.
pub fn validate_session_state(repo_root: &Path) -> (usize, Vec<String>) {
    let shared = shared_session_state_path(repo_root);
    let sessions = shared.with_file_name("sessions");
    let mut paths = Vec::new();
    if shared.is_file() {
        paths.push(shared);
    }
    match fs::read_dir(&sessions) {
        Ok(entries) => {
            for entry in entries {
                match entry {
                    Ok(entry) => paths.push(entry.path()),
                    Err(err) => {
                        let err = format!("failed to read `{}`: {err}", sessions.display());
                        return (paths.len(), vec![err]);
                    }
                }
            }
        }
        Err(err) if err.kind() == ErrorKind::NotFound => {}
        Err(err) => {
            let err = format!("failed to read `{}`: {err}", sessions.display());
            return (paths.len(), vec![err]);
        }
    }
    paths.retain(|path| path.extension().is_some_and(|ext| ext == "json"));
    let errors = paths
        .iter()
        .filter_map(|path| {
            check_runtime_path(repo_root, path)
                .and_then(|()| read_session_store(path))
                .err()
        })
        .collect();
    (paths.len(), errors)
}

fn read_session_store(path: &Path) -> Result<Option<SessionStore>, String> {
    let raw = match fs::read_to_string(path) {
        Ok(raw) => raw,
        Err(err) if err.kind() == ErrorKind::NotFound => return Ok(None),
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
    Ok(Some(store))
}

/// Read, change and replace the state of one session under the worktree's lock.
fn update_session<T>(
    repo_root: &Path,
    session_id: &str,
    update: impl FnOnce(&mut SessionEntry) -> Result<T, String>,
) -> Result<(T, SessionEntry), String> {
    let (dir, path) = checked_session_path(repo_root, session_id)?;
    // Lock a stable file because the JSON file is replaced on every update.
    let lock_path = dir.join(SHARED_SESSION_FILE).with_extension("json.lock");
    let open = || {
        fs::File::options()
            .create(true)
            .truncate(false)
            .read(true)
            .write(true)
            .open(&lock_path)
    };
    let lock = match open() {
        Err(err) if err.kind() == ErrorKind::NotFound => {
            fs::create_dir_all(&dir)
                .map_err(|e| format!("failed to create `{}`: {e}", dir.display()))?;
            open()
        }
        result => result,
    }
    .map_err(|e| format!("failed to open lock for `{}`: {e}", path.display()))?;
    lock.lock()
        .map_err(|e| format!("failed to lock `{}`: {e}", path.display()))?;
    let mut entry = read_session(&dir, &path, session_id)?.unwrap_or_default();
    let result = update(&mut entry)?;
    entry.updated_at_unix = now_unix();
    let mut store = SessionStore::default();
    store.sessions.insert(session_id.to_owned(), entry);
    write_session_store(&path, &store)?;
    let entry = store.sessions.remove(session_id).unwrap_or_default();
    Ok((result, entry))
}

fn write_session_store(path: &Path, store: &SessionStore) -> Result<(), String> {
    use std::io::Write;

    let parent = path.parent().expect("session state has a parent directory");
    fs::create_dir_all(parent)
        .map_err(|e| format!("failed to create `{}`: {e}", parent.display()))?;
    let mut tmp = tempfile::NamedTempFile::new_in(parent).map_err(|e| {
        format!(
            "failed to create temporary file in `{}`: {e}",
            parent.display()
        )
    })?;
    let json =
        serde_json::to_vec(store).map_err(|e| format!("failed to serialize session state: {e}"))?;
    tmp.write_all(&json)
        .map_err(|e| format!("failed to write `{}`: {e}", path.display()))?;
    tmp.persist(path)
        .map_err(|e| format!("failed to replace `{}`: {e}", path.display()))?;
    Ok(())
}

pub fn reset_session(repo_root: &Path, session_id: &str) -> Result<(), String> {
    update_session(repo_root, session_id, |entry| {
        *entry = SessionEntry::default();
        Ok(())
    })
    .map(|((), _)| ())
}

pub(crate) fn record_denials(
    repo_root: &Path,
    session_id: &str,
    law_ids: &[&str],
) -> Result<Vec<u32>, String> {
    update_session(repo_root, session_id, |entry| {
        Ok(law_ids
            .iter()
            .map(|&law_id| {
                let count = entry.deny_counts.entry(law_id.to_owned()).or_default();
                *count += 1;
                *count
            })
            .collect())
    })
    .map(|(counts, _)| counts)
}

pub fn record_edited_file(
    repo_root: &Path,
    session_id: &str,
    rel_path: &str,
) -> Result<(), String> {
    update_session(repo_root, session_id, |entry| {
        entry.edited_files.insert(rel_path.replace('\\', "/"));
        // A legacy edit has no sequence, so previous command order is no longer proof.
        entry.events.clear();
        Ok(())
    })
    .map(|((), _)| ())
}

pub(crate) fn observe_session(
    repo_root: &Path,
    session_id: &str,
    observe: impl FnOnce(&mut SessionEntry) -> Result<(), String>,
) -> Result<SessionEntry, String> {
    update_session(repo_root, session_id, observe).map(|((), entry)| entry)
}

impl SessionEntry {
    pub(crate) fn push_event(&mut self, mut event: SessionEvent) -> Result<(), String> {
        // 20 recent sessions had at most 472 edit/command calls (944 start/end events).
        // Keep a rolling window, never reuse an evicted sequence number.
        const HISTORY: usize = 1024;
        event.sequence = self
            .events
            .back()
            .map_or(0, |e| e.sequence)
            .checked_add(1)
            .ok_or("session event sequence overflow")?;
        while self.events.len() >= HISTORY {
            self.events.pop_front();
        }
        self.events.push_back(event);
        Ok(())
    }

    pub(crate) fn record_command(&mut self, command: &str, status: &str) {
        self.test_runs.push(TestRunRecord {
            command: command.to_owned(),
            status: status.to_owned(),
            at_unix: now_unix(),
        });
        if self.test_runs.len() > 64 {
            let drain_count = self.test_runs.len() - 64;
            self.test_runs.drain(0..drain_count);
        }
    }
}

pub fn record_test_run(
    repo_root: &Path,
    session_id: &str,
    command: &str,
    status: &str,
) -> Result<(), String> {
    update_session(repo_root, session_id, |entry| {
        entry.record_command(command, status);
        Ok(())
    })
    .map(|((), _)| ())
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct ShadowLogHeader {
    #[serde(default = "legacy_default_schema_version", alias = "schema_version")]
    schema_version: u32,
}

pub fn validate_shadow_log(repo_root: &Path) -> Result<(), String> {
    let path = shadow_log_path(repo_root);
    check_runtime_path(repo_root, &path)?;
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
    check_runtime_path(repo_root, &path)?;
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

    #[test]
    fn runtime_state_stays_outside_checkout_when_lawgiver_dir_exists() {
        let dir = tempfile::tempdir().expect("tempdir");
        fs::create_dir(dir.path().join(".lawgiver")).expect("create repo lawgiver dir");

        let path = session_state_path(dir.path(), "s1");

        assert!(
            !path.starts_with(dir.path()),
            "session state must not become an opened repository file"
        );
        assert!(
            path.starts_with(default_user_dir().join("state")),
            "session state must live in the per-user state directory"
        );
    }

    #[test]
    fn concurrent_sessions_keep_each_others_updates() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path();
        let start = std::sync::Barrier::new(2);
        std::thread::scope(|scope| {
            for id in ["first", "second"] {
                let start = &start;
                scope.spawn(move || {
                    start.wait();
                    record_test_run(root, id, "cargo test", "ok").unwrap();
                });
            }
        });
        for id in ["first", "second"] {
            let entry = load_session(root, id).unwrap().unwrap();
            assert_eq!(entry.test_runs[0].command, "cargo test");
        }
    }

    #[test]
    fn a_session_update_writes_only_its_own_file() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path();
        record_test_run(root, "first", "cargo test", "ok").unwrap();
        let first = session_state_path(root, "first");
        let before = fs::read_to_string(&first).unwrap();

        assert_eq!(record_denials(root, "../second", &["a/b"]).unwrap(), [1]);
        assert_eq!(record_denials(root, "../second", &["a/b"]).unwrap(), [2]);

        assert_eq!(fs::read_to_string(&first).unwrap(), before);
        let second = session_state_path(root, "../second");
        assert_eq!(second.parent(), first.parent());
        let store: serde_json::Value =
            serde_json::from_str(&fs::read_to_string(&second).unwrap()).unwrap();
        assert_eq!(store["schemaVersion"], SESSION_STATE_SCHEMA_VERSION);
        let sessions: Vec<_> = store["sessions"].as_object().unwrap().keys().collect();
        assert_eq!(sessions, ["../second"]);
    }

    #[test]
    fn a_session_continues_from_the_shared_file_and_leaves_it_unchanged() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path();
        let shared = shared_session_state_path(root);
        fs::create_dir_all(shared.parent().unwrap()).unwrap();
        let raw = r#"{"sessions":{"old":{"denyCounts":{"a/b":2}},"other":{}}}"#;
        fs::write(&shared, raw).unwrap();

        assert_eq!(
            load_session(root, "old").unwrap().unwrap().deny_counts["a/b"],
            2
        );
        assert_eq!(record_denials(root, "old", &["a/b"]).unwrap(), [3]);
        assert_eq!(record_denials(root, "old", &["a/b"]).unwrap(), [4]);
        assert_eq!(record_denials(root, "new", &["a/b"]).unwrap(), [1]);
        reset_session(root, "old").unwrap();
        assert!(load_session(root, "old")
            .unwrap()
            .unwrap()
            .deny_counts
            .is_empty());
        assert_eq!(fs::read_to_string(&shared).unwrap(), raw);
    }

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
