use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::time::Instant;

use serde::Serialize;
use serde_json::{json, Value};

use crate::args::{GlobalOpts, HookInstallAgent, HookInstallOpts};
use crate::commands::{write_err, write_ok};
use crate::perf::PerfCollector;
use crate::RunOutcome;

#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct HookInstallFileResult {
    pub agent: &'static str,
    pub path: String,
    pub action: &'static str,
}

#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
struct HookInstallOutput {
    dry_run: bool,
    files: Vec<HookInstallFileResult>,
}

pub fn run<W: Write>(
    opts: HookInstallOpts,
    global: &GlobalOpts,
    cwd: &Path,
    started: Instant,
    stdout: &mut W,
) -> RunOutcome {
    let perf = PerfCollector::new(global.perf, started);
    match install_agent_hooks(opts.agent, opts.dry_run, cwd) {
        Ok(files) => write_ok(
            "hook-install",
            HookInstallOutput {
                dry_run: opts.dry_run,
                files,
            },
            started,
            perf.finish(),
            0,
            stdout,
        ),
        Err(err) => write_err(
            "hook-install",
            "io_error",
            err,
            None,
            started,
            perf.finish(),
            stdout,
        ),
    }
}

pub fn install_agent_hooks(
    agent: HookInstallAgent,
    dry_run: bool,
    cwd: &Path,
) -> Result<Vec<HookInstallFileResult>, String> {
    let agents: Vec<HookInstallAgent> = match agent {
        HookInstallAgent::All => vec![
            HookInstallAgent::Copilot,
            HookInstallAgent::Claude,
            HookInstallAgent::Codex,
        ],
        other => vec![other],
    };

    let mut results = Vec::new();
    for target in agents {
        let item = match target {
            HookInstallAgent::Claude => install_claude(cwd, dry_run)?,
            HookInstallAgent::Codex => install_codex(cwd, dry_run)?,
            HookInstallAgent::Copilot => install_copilot(cwd, dry_run)?,
            HookInstallAgent::All => unreachable!(),
        };
        results.push(item);
    }
    Ok(results)
}

fn install_claude(cwd: &Path, dry_run: bool) -> Result<HookInstallFileResult, String> {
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

    write_hook_json("claude", &path, &root, dry_run)
}

fn install_codex(cwd: &Path, dry_run: bool) -> Result<HookInstallFileResult, String> {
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

    write_hook_json("codex", &path, &root, dry_run)
}

fn install_copilot(cwd: &Path, dry_run: bool) -> Result<HookInstallFileResult, String> {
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
    write_hook_json("copilot", &path, &root, dry_run)
}

fn write_hook_json(
    agent: &'static str,
    path: &PathBuf,
    value: &Value,
    dry_run: bool,
) -> Result<HookInstallFileResult, String> {
    let existed = path.is_file();
    let rendered = serde_json::to_string_pretty(value)
        .map_err(|e| format!("failed to serialize JSON for {}: {e}", path.display()))?;
    let action = if dry_run {
        if existed {
            "would_update"
        } else {
            "would_create"
        }
    } else {
        if let Some(parent) = path.parent() {
            fs::create_dir_all(parent)
                .map_err(|e| format!("failed to create {}: {e}", parent.display()))?;
        }
        fs::write(path, format!("{rendered}\n"))
            .map_err(|e| format!("failed to write {}: {e}", path.display()))?;
        if existed {
            "updated"
        } else {
            "created"
        }
    };
    Ok(HookInstallFileResult {
        agent,
        path: path.to_string_lossy().to_string(),
        action,
    })
}
