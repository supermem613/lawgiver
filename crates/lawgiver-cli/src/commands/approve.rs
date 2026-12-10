use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::time::Instant;

use lawgiver_core::finding::Finding;
use lawgiver_datalog::eval::glob_matches;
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

pub fn load_active_approvals(repo_root: &Path) -> Vec<ApprovalRecord> {
    let path = approvals_path(repo_root);
    let Ok(raw) = fs::read_to_string(&path) else {
        return Vec::new();
    };
    let records: Vec<ApprovalRecord> = serde_json::from_str(&raw).unwrap_or_default();
    let now = now_unix();
    records
        .into_iter()
        .filter(|r| r.expires_at_unix > now && r.uses_remaining.is_none_or(|u| u > 0))
        .collect()
}

pub fn save_approvals(repo_root: &Path, records: &[ApprovalRecord]) -> Result<(), String> {
    let path = approvals_path(repo_root);
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent).map_err(|e| format!("failed to create {}: {e}", parent.display()))?;
    }
    let json = serde_json::to_string_pretty(records)
        .map_err(|e| format!("failed to serialize approvals: {e}"))?;
    fs::write(&path, json).map_err(|e| format!("failed to write {}: {e}", path.display()))
}

/// Attempts to consume a single active approval matching all `blocking_findings` and the
/// observed hook commands/paths. Returns `Some(approval_id)` if approved and consumed.
pub fn consume_matching_approval(
    repo_root: &Path,
    blocking_findings: &[&Finding],
    commands: &[String],
    paths: &[String],
) -> Option<String> {
    if blocking_findings.is_empty() {
        return None;
    }
    let mut active = load_active_approvals(repo_root);
    if active.is_empty() {
        return None;
    }

    let matched_idx = active.iter().position(|rec| {
        let laws_ok = blocking_findings.iter().all(|f| match rec.law_id.as_deref() {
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
    let _ = save_approvals(repo_root, &active);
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
    let mut active = load_active_approvals(cwd);

    if opts.list {
        let _ = save_approvals(cwd, &active);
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

    if let Some(target) = opts.revoke.as_deref() {
        let before = active.len();
        if target == "all" || target == "*" {
            active.clear();
        } else {
            active.retain(|r| r.id != target);
        }
        let removed = before.saturating_sub(active.len());
        if let Err(err) = save_approvals(cwd, &active) {
            return write_err("approve", "io_error", err, None, started, perf.finish(), stdout);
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

    if opts.law.is_none() && opts.command.is_none() && opts.path.is_none() {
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
        uses_remaining: if opts.uses == 0 { None } else { Some(opts.uses) },
        used_count: 0,
    };
    active.push(record.clone());
    if let Err(err) = save_approvals(cwd, &active) {
        return write_err("approve", "io_error", err, None, started, perf.finish(), stdout);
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
