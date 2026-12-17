use std::fs::{self, File, OpenOptions};
use std::io::{ErrorKind, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Instant, SystemTime, UNIX_EPOCH};

use lawgiver_core::finding::Finding;
use lawgiver_core::schema::{
    legacy_default_schema_version, validate_schema_version, APPROVALS_SCHEMA_VERSION,
};
use lawgiver_datalog::eval::glob_matches;
use lawgiver_laws::config::default_user_dir;
use serde::{Deserialize, Serialize};

use crate::args::{ApproveOpts, GlobalOpts};
use crate::commands::{write_err, write_ok};
use crate::perf::PerfCollector;
use crate::session::now_unix;
use crate::RunOutcome;

pub const DEFAULT_APPROVAL_TTL_SECS: u64 = 300;
pub const MAX_APPROVAL_TTL_SECS: u64 = 86_400;

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ApprovalRecord {
    pub id: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub law_id: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub command_pattern: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub path_pattern: Option<String>,
    pub created_at_unix: u64,
    pub expires_at_unix: u64,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub uses_remaining: Option<u32>,
    #[serde(default)]
    pub used_count: u32,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
struct ApprovalsStore {
    #[serde(default = "legacy_default_schema_version", alias = "schema_version")]
    schema_version: u32,
    #[serde(default)]
    approvals: Vec<ApprovalRecord>,
}

#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
struct ApproveOutput {
    action: &'static str,
    #[serde(skip_serializing_if = "Option::is_none")]
    created: Option<ApprovalRecord>,
    #[serde(skip_serializing_if = "Option::is_none")]
    revoked: Option<usize>,
    active: Vec<ApprovalRecord>,
}

pub fn approvals_path(repo_root: &Path) -> PathBuf {
    repo_root.join(".lawgiver").join("approvals.json")
}

pub fn global_approvals_path() -> PathBuf {
    default_user_dir().join("approvals.json")
}

pub fn load_approvals_checked(repo_root: &Path) -> Result<Vec<ApprovalRecord>, String> {
    load_approvals_from_path(&approvals_path(repo_root))
}

fn load_approvals_from_path_with_meta(path: &Path) -> Result<(Vec<ApprovalRecord>, bool), String> {
    let raw = match fs::read_to_string(path) {
        Ok(raw) => raw,
        Err(err) if err.kind() == ErrorKind::NotFound => return Ok((Vec::new(), false)),
        Err(err) => {
            return Err(format!("failed to read `{}`: {err}", path.display()));
        }
    };
    let trimmed = raw.trim_start();
    if trimmed.starts_with('[') {
        // Accept legacy unversioned array files and flag for locked upgrade to v1 envelope.
        let records = serde_json::from_str::<Vec<ApprovalRecord>>(&raw)
            .map_err(|e| format!("invalid approvals array in `{}`: {e}", path.display()))?;
        return Ok((records, true));
    }
    if trimmed.starts_with('{') {
        let store: ApprovalsStore = serde_json::from_str(&raw)
            .map_err(|e| format!("invalid approvals object in `{}`: {e}", path.display()))?;
        validate_schema_version("approvals", store.schema_version, APPROVALS_SCHEMA_VERSION)
            .map_err(|e| format!("invalid approvals `{}`: {e}", path.display()))?;
        return Ok((store.approvals, false));
    }
    Err(format!(
        "invalid approvals JSON in `{}`: expected object or array",
        path.display()
    ))
}

fn load_approvals_from_path(path: &Path) -> Result<Vec<ApprovalRecord>, String> {
    Ok(load_approvals_from_path_with_meta(path)?.0)
}

fn filter_active_approvals(records: Vec<ApprovalRecord>) -> Vec<ApprovalRecord> {
    let now = now_unix();
    records
        .into_iter()
        .filter(|r| r.expires_at_unix > now && r.uses_remaining.is_none_or(|u| u > 0))
        .collect()
}

pub fn load_active_approvals_checked(repo_root: &Path) -> Result<Vec<ApprovalRecord>, String> {
    Ok(filter_active_approvals(load_approvals_checked(repo_root)?))
}

fn load_active_approvals_from_path(path: &Path) -> Result<Vec<ApprovalRecord>, String> {
    Ok(filter_active_approvals(load_approvals_from_path(path)?))
}

pub fn save_approvals(repo_root: &Path, records: &[ApprovalRecord]) -> Result<(), String> {
    save_approvals_to_path(&approvals_path(repo_root), records)
}

static TMP_FILE_COUNTER: AtomicU64 = AtomicU64::new(0);

fn create_exclusive_temp_file(target: &Path) -> Result<(PathBuf, File), String> {
    let parent = target.parent().unwrap_or_else(|| Path::new("."));
    let stem = target
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("approvals.json");
    let pid = std::process::id();
    for _ in 0..32 {
        let seq = TMP_FILE_COUNTER.fetch_add(1, Ordering::Relaxed);
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0);
        let candidate = parent.join(format!(".{stem}.{pid}.{nanos:x}.{seq}.tmp"));
        match OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&candidate)
        {
            Ok(file) => return Ok((candidate, file)),
            Err(err) if err.kind() == ErrorKind::AlreadyExists => continue,
            Err(err) => {
                return Err(format!(
                    "failed to create temp file {}: {err}",
                    candidate.display()
                ));
            }
        }
    }
    Err(format!(
        "failed to allocate unique temp file beside {}",
        target.display()
    ))
}

fn save_approvals_to_path(path: &Path, records: &[ApprovalRecord]) -> Result<(), String> {
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent)
            .map_err(|e| format!("failed to create {}: {e}", parent.display()))?;
    }
    let store = ApprovalsStore {
        schema_version: APPROVALS_SCHEMA_VERSION,
        approvals: records.to_vec(),
    };
    let json = serde_json::to_string_pretty(&store)
        .map_err(|e| format!("failed to serialize approvals: {e}"))?;
    let (tmp_path, mut tmp_file) = create_exclusive_temp_file(path)?;
    let write_res = tmp_file
        .write_all(json.as_bytes())
        .and_then(|()| tmp_file.sync_all());
    drop(tmp_file);
    if let Err(err) = write_res {
        let _ = fs::remove_file(&tmp_path);
        return Err(format!("failed to write {}: {err}", tmp_path.display()));
    }
    if let Err(err) = fs::rename(&tmp_path, path) {
        let _ = fs::remove_file(&tmp_path);
        return Err(format!("failed to replace {}: {err}", path.display()));
    }
    Ok(())
}

/// Attempts to consume a single active approval matching all `blocking_findings` and the
/// observed hook commands/paths. When any finding belongs to a `@locked true` user law,
/// only user-global approvals (`~/.lawgiver/approvals.json`) are consulted so a repository
/// cannot weaken locked user policy with a local `.lawgiver/approvals.json`.
/// Returns `Some(approval_id)` only after the updated store is persisted cleanly.
pub fn consume_matching_approval(
    repo_root: &Path,
    blocking_findings: &[&Finding],
    locked_law_ids: &std::collections::BTreeSet<&str>,
    commands: &[String],
    paths: &[String],
) -> Option<String> {
    if blocking_findings.is_empty() {
        return None;
    }
    let any_locked = blocking_findings
        .iter()
        .any(|f| locked_law_ids.contains(f.law_id.as_str()));
    let local_path = approvals_path(repo_root);
    if !any_locked {
        if let Some(id) =
            consume_matching_approval_at(&local_path, blocking_findings, commands, paths)
        {
            return Some(id);
        }
    }
    let global_path = global_approvals_path();
    if any_locked || global_path != local_path {
        return consume_matching_approval_at(&global_path, blocking_findings, commands, paths);
    }
    None
}

struct ApprovalsLock {
    _file: File,
}

fn acquire_approvals_lock(store_path: &Path) -> Result<ApprovalsLock, String> {
    if let Some(parent) = store_path.parent() {
        fs::create_dir_all(parent)
            .map_err(|e| format!("failed to create {}: {e}", parent.display()))?;
    }
    let lock_path = store_path.with_extension("json.lock");
    let file = OpenOptions::new()
        .read(true)
        .write(true)
        .create(true)
        .truncate(false)
        .open(&lock_path)
        .map_err(|e| format!("failed to open lock {}: {e}", lock_path.display()))?;
    // OS-backed exclusive advisory/mandatory file lock (released automatically by kernel on drop/exit).
    file.lock()
        .map_err(|e| format!("failed to lock {}: {e}", lock_path.display()))?;
    Ok(ApprovalsLock { _file: file })
}

fn consume_matching_approval_at(
    path: &Path,
    blocking_findings: &[&Finding],
    commands: &[String],
    paths: &[String],
) -> Option<String> {
    if !path.is_file() {
        return None;
    }
    let _lock = acquire_approvals_lock(path).ok()?;
    let Ok(mut active) = load_active_approvals_from_path(path) else {
        return None;
    };
    if active.is_empty() {
        return None;
    }

    let matched_idx = active.iter().position(|rec| {
        let laws_ok = blocking_findings
            .iter()
            .all(|f| match rec.law_id.as_deref() {
                None | Some("*") => true,
                Some(pat) => f.law_id == pat || glob_matches(&f.law_id, pat),
            });
        let cmd_ok = match rec.command_pattern.as_deref() {
            None | Some("*") => true,
            Some(pat) => commands
                .iter()
                .any(|c| c.contains(pat) || glob_matches(c, pat)),
        };
        let path_ok = match rec.path_pattern.as_deref() {
            None | Some("*") => true,
            Some(pat) => paths
                .iter()
                .any(|p| p == pat || p.contains(pat) || glob_matches(p, pat)),
        };
        laws_ok && cmd_ok && path_ok
    })?;

    let approved_id = active[matched_idx].id.clone();
    active[matched_idx].used_count += 1;
    if let Some(rem) = active[matched_idx].uses_remaining.as_mut() {
        *rem = rem.saturating_sub(1);
    }
    let now = now_unix();
    active.retain(|r| r.expires_at_unix > now && r.uses_remaining.is_none_or(|u| u > 0));
    if save_approvals_to_path(path, &active).is_err() {
        return None;
    }
    Some(approved_id)
}

pub fn run<W: Write>(
    opts: ApproveOpts,
    global: &GlobalOpts,
    cwd: &Path,
    started: Instant,
    stdout: &mut W,
) -> RunOutcome {
    let perf = PerfCollector::new(global.perf, started);
    let store_path = if opts.global {
        global_approvals_path()
    } else {
        approvals_path(cwd)
    };

    if opts.list {
        let (records, needs_legacy_upgrade) = match load_approvals_from_path_with_meta(&store_path) {
            Ok(res) => res,
            Err(err) => {
                return write_err(
                    "approve",
                    "invalid_approvals",
                    err,
                    None,
                    started,
                    perf.finish(),
                    stdout,
                );
            }
        };
        let active = if needs_legacy_upgrade {
            let _lock = match acquire_approvals_lock(&store_path) {
                Ok(lock) => lock,
                Err(err) => {
                    return write_err(
                        "approve",
                        "io_error",
                        err,
                        None,
                        started,
                        perf.finish(),
                        stdout,
                    );
                }
            };
            let (locked_records, still_legacy) =
                match load_approvals_from_path_with_meta(&store_path) {
                    Ok(res) => res,
                    Err(err) => {
                        return write_err(
                            "approve",
                            "invalid_approvals",
                            err,
                            None,
                            started,
                            perf.finish(),
                            stdout,
                        );
                    }
                };
            let filtered = filter_active_approvals(locked_records);
            if still_legacy {
                let _ = save_approvals_to_path(&store_path, &filtered);
            }
            filtered
        } else {
            filter_active_approvals(records)
        };
        return write_ok(
            "approve",
            ApproveOutput {
                action: "list",
                created: None,
                revoked: None,
                active,
            },
            started,
            perf.finish(),
            0,
            stdout,
        );
    }

    if opts.revoke.is_none()
        && opts.law.is_none()
        && opts.command.is_none()
        && opts.path.is_none()
    {
        return write_err(
            "approve",
            "invalid_args",
            "Specify at least one scope filter (-l <law>, -c <command>, or -p <path>), or pass -L to list or -x <id> to revoke.",
            Some("Example: lawgiver approve -l hooks/no-force-push -c \"git push\" -t 300 -u 1".into()),
            started,
            perf.finish(),
            stdout,
        );
    }

    let _lock = match acquire_approvals_lock(&store_path) {
        Ok(lock) => lock,
        Err(err) => {
            return write_err(
                "approve",
                "io_error",
                err,
                None,
                started,
                perf.finish(),
                stdout,
            );
        }
    };

    let mut active = match load_active_approvals_from_path(&store_path) {
        Ok(records) => records,
        Err(err) => {
            return write_err(
                "approve",
                "invalid_approvals",
                err,
                None,
                started,
                perf.finish(),
                stdout,
            );
        }
    };

    if let Some(target) = opts.revoke.as_deref() {
        let before = active.len();
        if target == "all" || target == "*" {
            active.clear();
        } else {
            active.retain(|r| r.id != target);
        }
        let removed = before.saturating_sub(active.len());
        if let Err(err) = save_approvals_to_path(&store_path, &active) {
            return write_err(
                "approve",
                "io_error",
                err,
                None,
                started,
                perf.finish(),
                stdout,
            );
        }
        return write_ok(
            "approve",
            ApproveOutput {
                action: "revoke",
                created: None,
                revoked: Some(removed),
                active,
            },
            started,
            perf.finish(),
            0,
            stdout,
        );
    }

    let ttl = opts.ttl_secs.clamp(1, MAX_APPROVAL_TTL_SECS);
    let now = now_unix();
    let id = make_approval_id(now, active.len());
    let record = ApprovalRecord {
        id,
        law_id: opts.law,
        command_pattern: opts.command,
        path_pattern: opts.path,
        created_at_unix: now,
        expires_at_unix: now.saturating_add(ttl),
        uses_remaining: if opts.uses == 0 {
            None
        } else {
            Some(opts.uses)
        },
        used_count: 0,
    };
    active.push(record.clone());
    if let Err(err) = save_approvals_to_path(&store_path, &active) {
        return write_err(
            "approve",
            "io_error",
            err,
            None,
            started,
            perf.finish(),
            stdout,
        );
    }

    write_ok(
        "approve",
        ApproveOutput {
            action: "grant",
            created: Some(record),
            revoked: None,
            active,
        },
        started,
        perf.finish(),
        0,
        stdout,
    )
}

fn make_approval_id(now: u64, seq: usize) -> String {
    let pid = std::process::id();
    format!("apr-{now:x}-{pid:x}-{seq}")
}
