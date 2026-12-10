use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::time::Instant;

use serde::Serialize;
use serde_json::{json, Value};

use crate::args::{GlobalOpts, SyncAgent, SyncOpts};
use crate::commands::{write_err, write_ok};
use crate::perf::PerfCollector;
use crate::RunOutcome;

#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
struct SyncFileResult {
    agent: &'static str,
    path: String,
    action: &'static str,
}

#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
struct SyncOutput {
    dry_run: bool,
    files: Vec<SyncFileResult>,
}

pub fn run<W: Write>(
    opts: SyncOpts,
    global: &GlobalOpts,
    cwd: &Path,
    started: Instant,
    stdout: &mut W,
) -> RunOutcome {
    let perf = PerfCollector::new(global.perf, started);
    let agents: Vec<SyncAgent> = match opts.agent {
        SyncAgent::All => vec![SyncAgent::Copilot, SyncAgent::Claude, SyncAgent::Codex],
        other => vec![other],
    };

    let mut results = Vec::new();
    for agent in agents {
        let res = match agent {
            SyncAgent::Claude => sync_claude(cwd, opts.dry_run),
            SyncAgent::Codex => sync_codex(cwd, opts.dry_run),
            SyncAgent::Copilot => sync_copilot(cwd, opts.dry_run),
            SyncAgent::All => unreachable!(),
        };
        match res {
            Ok(item) => results.push(item),
            Err(err) => {
                return write_err("sync", "io_error", err, None, started, perf.finish(), stdout);
            }
        }
    }

    write_ok(
        "sync",
        SyncOutput {
            dry_run: opts.dry_run,
            files: results,
        },
        started,
        perf.finish(),
        0,
        stdout,
    )
}

fn sync_claude(cwd: &Path, dry_run: bool) -> Result<SyncFileResult, String> {
    let path = cwd.join(".claude").join("settings.json");
    let mut root: Value = if path.is_file() {
        let raw = fs::read_to_string(&path)
            .map_err(|e| format!("failed to read {}: {e}", path.display()))?;
        serde_json::from_str(&raw).unwrap_or_else(|_| json!({}))
    } else {
        json!({})
    };

    let hook_cmd = "lawgiver hook -f claude";
    let hook_entry = json!([{
        "matcher": ".*",
        "hooks": [{ "type": "command", "command": hook_cmd }]
    }]);

    let hooks_obj = root
        .as_object_mut()
        .ok_or_else(|| format!("{} must contain a JSON object", path.display()))?
        .entry("hooks")
        .or_insert_with(|| json!({}));

    if let Some(map) = hooks_obj.as_object_mut() {
        for event in [
            "PreToolUse",
            "PermissionRequest",
            "PostToolUse",
            "PostToolUseFailure",
            "SessionStart",
            "Stop",
        ] {
            map.insert(event.into(), hook_entry.clone());
        }
    }

    write_sync_json("claude", &path, &root, dry_run)
}

fn sync_codex(cwd: &Path, dry_run: bool) -> Result<SyncFileResult, String> {
    let path = cwd.join(".codex").join("hooks.json");
    let mut root: Value = if path.is_file() {
        let raw = fs::read_to_string(&path)
            .map_err(|e| format!("failed to read {}: {e}", path.display()))?;
        serde_json::from_str(&raw).unwrap_or_else(|_| json!({}))
    } else {
        json!({})
    };

    let hook_cmd = "lawgiver hook -f codex";
    let hook_entry = json!([{
        "matcher": ".*",
        "hooks": [{ "type": "command", "command": hook_cmd }]
    }]);

    let hooks_obj = root
        .as_object_mut()
        .ok_or_else(|| format!("{} must contain a JSON object", path.display()))?
        .entry("hooks")
        .or_insert_with(|| json!({}));

    if let Some(map) = hooks_obj.as_object_mut() {
        for event in [
            "PreToolUse",
            "PostToolUse",
            "PostToolUseFailure",
            "SessionStart",
            "Stop",
        ] {
            map.insert(event.into(), hook_entry.clone());
        }
    }

    write_sync_json("codex", &path, &root, dry_run)
}

fn sync_copilot(cwd: &Path, dry_run: bool) -> Result<SyncFileResult, String> {
    let path = cwd.join(".github").join("hooks").join("lawgiver.json");
    let cmd = "lawgiver hook -f copilot";
    let entry = json!([{
        "type": "command",
        "bash": cmd,
        "powershell": cmd
    }]);
    let root = json!({
        "version": 1,
        "hooks": {
            "preToolUse": entry,
            "postToolUse": entry,
            "sessionStart": entry,
            "agentStop": entry
        }
    });
    write_sync_json("copilot", &path, &root, dry_run)
}

fn write_sync_json(
    agent: &'static str,
    path: &PathBuf,
    value: &Value,
    dry_run: bool,
) -> Result<SyncFileResult, String> {
    let existed = path.is_file();
    let rendered = serde_json::to_string_pretty(value)
        .map_err(|e| format!("failed to serialize JSON for {}: {e}", path.display()))?;
    let action = if dry_run {
        if existed { "would_update" } else { "would_create" }
    } else {
        if let Some(parent) = path.parent() {
            fs::create_dir_all(parent)
                .map_err(|e| format!("failed to create {}: {e}", parent.display()))?;
        }
        fs::write(path, format!("{rendered}\n"))
            .map_err(|e| format!("failed to write {}: {e}", path.display()))?;
        if existed { "updated" } else { "created" }
    };
    Ok(SyncFileResult {
        agent,
        path: path.to_string_lossy().to_string(),
        action,
    })
}
