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

const COPILOT_EXTENSION_ENTRY: &str =
    include_str!("../../../../integrations/copilot-extension/extension.mjs");
const COPILOT_EXTENSION_BRIDGE: &str =
    include_str!("../../../../integrations/copilot-extension/copilot-lawgiver-bridge.mjs");
const COPILOT_EXTENSION_PACKAGE: &str =
    include_str!("../../../../integrations/copilot-extension/package.json");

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
    global: bool,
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
    match install_agent_hooks_with_options(
        opts.agent,
        opts.dry_run,
        opts.global,
        opts.json_hooks,
        cwd,
    ) {
        Ok(files) => write_ok(
            "hook-install",
            HookInstallOutput {
                dry_run: opts.dry_run,
                global: opts.global,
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
    install_agent_hooks_with_options(agent, dry_run, false, false, cwd)
}

pub fn install_agent_hooks_with_options(
    agent: HookInstallAgent,
    dry_run: bool,
    global: bool,
    json_hook: bool,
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
        match target {
            HookInstallAgent::Claude => {
                let base = if global {
                    resolve_user_home_dir()?
                } else {
                    cwd.to_path_buf()
                };
                results.push(install_claude(&base, dry_run)?);
            }
            HookInstallAgent::Codex => {
                let base = if global {
                    resolve_user_home_dir()?
                } else {
                    cwd.to_path_buf()
                };
                results.push(install_codex(&base, dry_run)?);
            }
            HookInstallAgent::Copilot => {
                if global {
                    let copilot_home = resolve_copilot_home_dir()?;
                    if json_hook {
                        results.push(install_copilot_json(
                            &copilot_home.join("hooks").join("lawgiver.json"),
                            dry_run,
                        )?);
                    } else {
                        results.extend(install_copilot_extension(
                            &copilot_home.join("extensions").join("lawgiver"),
                            dry_run,
                        )?);
                    }
                } else {
                    results.push(install_copilot_json(
                        &cwd.join(".github").join("hooks").join("lawgiver.json"),
                        dry_run,
                    )?);
                }
            }
            HookInstallAgent::All => unreachable!(),
        }
    }
    Ok(results)
}

fn resolve_user_home_dir() -> Result<PathBuf, String> {
    #[cfg(windows)]
    {
        if let Ok(profile) = std::env::var("USERPROFILE") {
            if !profile.trim().is_empty() {
                return Ok(PathBuf::from(profile));
            }
        }
    }
    if let Ok(home) = std::env::var("HOME") {
        if !home.trim().is_empty() {
            return Ok(PathBuf::from(home));
        }
    }
    if let Ok(profile) = std::env::var("USERPROFILE") {
        if !profile.trim().is_empty() {
            return Ok(PathBuf::from(profile));
        }
    }
    lawgiver_laws::config::default_user_dir()
        .parent()
        .map(Path::to_path_buf)
        .ok_or_else(|| "Unable to determine user home directory.".into())
}

fn resolve_copilot_home_dir() -> Result<PathBuf, String> {
    if let Ok(copilot_home) = std::env::var("COPILOT_HOME") {
        if !copilot_home.trim().is_empty() {
            return Ok(PathBuf::from(copilot_home));
        }
    }
    Ok(resolve_user_home_dir()?.join(".copilot"))
}

fn install_copilot_extension(
    ext_dir: &Path,
    dry_run: bool,
) -> Result<Vec<HookInstallFileResult>, String> {
    let files = [
        ("extension.mjs", COPILOT_EXTENSION_ENTRY),
        ("copilot-lawgiver-bridge.mjs", COPILOT_EXTENSION_BRIDGE),
        ("package.json", COPILOT_EXTENSION_PACKAGE),
    ];
    let mut results = Vec::with_capacity(files.len());
    for (name, content) in files {
        let path = ext_dir.join(name);
        results.push(write_hook_text("copilot", &path, content, dry_run)?);
    }
    Ok(results)
}

fn merge_hook_event_entry(
    map: &mut serde_json::Map<String, Value>,
    event: &str,
    format: &str,
    matcher_entry: Value,
) -> Result<(), String> {
    let slot = map.entry(event.to_string()).or_insert_with(|| json!([]));
    let arr = slot
        .as_array_mut()
        .ok_or_else(|| format!("hooks.{event} must be a JSON array"))?;
    let expected_matcher = matcher_entry.get("matcher").and_then(Value::as_str);
    let expected = &matcher_entry["hooks"][0];
    let previous = format!("lawgiver hook -f {format}");
    let mut already_present = false;
    for item in arr.iter_mut() {
        let same_matcher = item.get("matcher").and_then(Value::as_str) == expected_matcher;
        if let Some(hooks) = item.get_mut("hooks").and_then(Value::as_array_mut) {
            for hook in hooks {
                if hook["type"] != "command" {
                    continue;
                }
                if hook["command"] == previous {
                    hook["command"] = expected["command"].clone();
                    if let Some(windows) = expected.get("command_windows") {
                        hook["command_windows"] = windows.clone();
                    }
                    already_present |= same_matcher;
                } else if same_matcher && hook["command"] == expected["command"] {
                    already_present = true;
                }
            }
        }
    }
    if !already_present {
        arr.push(matcher_entry);
    }
    Ok(())
}

fn install_claude(cwd: &Path, dry_run: bool) -> Result<HookInstallFileResult, String> {
    let path = cwd.join(".claude").join("settings.json");
    let mut root: Value = if path.is_file() {
        let raw = fs::read_to_string(&path)
            .map_err(|e| format!("failed to read {}: {e}", path.display()))?;
        serde_json::from_str(&raw)
            .map_err(|e| format!("invalid JSON in {}: {e}", path.display()))?
    } else {
        json!({})
    };

    let laws_dir = cwd
        .join(".claude")
        .join("hooks")
        .join("lawgiver")
        .join("laws");
    let hook_cmd = hook_command("claude", &laws_dir, false);
    let hook_entry = json!({
        "matcher": ".*",
        "hooks": [{ "type": "command", "command": hook_cmd }]
    });

    let hooks_obj = root
        .as_object_mut()
        .ok_or_else(|| format!("{} must contain a JSON object", path.display()))?
        .entry("hooks")
        .or_insert_with(|| json!({}));

    let map = hooks_obj
        .as_object_mut()
        .ok_or_else(|| format!("{}: `hooks` must be a JSON object", path.display()))?;
    for event in [
        "PreToolUse",
        "PermissionRequest",
        "PostToolUse",
        "PostToolUseFailure",
        "SessionStart",
        "Stop",
    ] {
        merge_hook_event_entry(map, event, "claude", hook_entry.clone())?;
    }

    write_hook_json("claude", &path, &root, dry_run)
}

fn install_codex(cwd: &Path, dry_run: bool) -> Result<HookInstallFileResult, String> {
    let path = cwd.join(".codex").join("hooks.json");
    let mut root: Value = if path.is_file() {
        let raw = fs::read_to_string(&path)
            .map_err(|e| format!("failed to read {}: {e}", path.display()))?;
        serde_json::from_str(&raw)
            .map_err(|e| format!("invalid JSON in {}: {e}", path.display()))?
    } else {
        json!({})
    };

    let laws_dir = cwd
        .join(".codex")
        .join("hooks")
        .join("lawgiver")
        .join("laws");
    let hook_cmd = hook_command("codex", &laws_dir, false);
    let command_windows = hook_command("codex", &laws_dir, true);
    let hook_entry = json!({
        "matcher": ".*",
        "hooks": [{ "type": "command", "command": hook_cmd, "command_windows": command_windows }]
    });

    let hooks_obj = root
        .as_object_mut()
        .ok_or_else(|| format!("{} must contain a JSON object", path.display()))?
        .entry("hooks")
        .or_insert_with(|| json!({}));

    let map = hooks_obj
        .as_object_mut()
        .ok_or_else(|| format!("{}: `hooks` must be a JSON object", path.display()))?;
    for event in [
        "PreToolUse",
        "PostToolUse",
        "PostToolUseFailure",
        "SessionStart",
        "Stop",
    ] {
        merge_hook_event_entry(map, event, "codex", hook_entry.clone())?;
    }

    write_hook_json("codex", &path, &root, dry_run)
}

fn install_copilot_json(path: &PathBuf, dry_run: bool) -> Result<HookInstallFileResult, String> {
    let laws_dir = path.with_file_name("lawgiver-laws");
    let entry = json!({
        "type": "command",
        "bash": hook_command("copilot", &laws_dir, false),
        "powershell": hook_command("copilot", &laws_dir, true)
    });
    let mut root: Value = if path.is_file() {
        let raw = fs::read_to_string(path)
            .map_err(|e| format!("failed to read {}: {e}", path.display()))?;
        serde_json::from_str(&raw)
            .map_err(|e| format!("invalid JSON in {}: {e}", path.display()))?
    } else {
        json!({ "version": 1 })
    };
    let hooks = root
        .as_object_mut()
        .ok_or_else(|| format!("{} must contain a JSON object", path.display()))?
        .entry("hooks")
        .or_insert_with(|| json!({}))
        .as_object_mut()
        .ok_or_else(|| format!("{}: `hooks` must be a JSON object", path.display()))?;
    for event in ["preToolUse", "postToolUse", "sessionStart", "agentStop"] {
        let entries = hooks
            .entry(event)
            .or_insert_with(|| json!([]))
            .as_array_mut()
            .ok_or_else(|| format!("hooks.{event} must be a JSON array"))?;
        let mut present = false;
        for hook in entries.iter_mut().filter(|hook| hook["type"] == "command") {
            for shell in ["bash", "powershell"] {
                if hook[shell] == "lawgiver hook -f copilot" {
                    hook[shell] = entry[shell].clone();
                }
                present |= hook[shell] == entry[shell];
            }
        }
        if !present {
            entries.push(entry.clone());
        }
    }
    write_hook_json("copilot", path, &root, dry_run)
}

fn hook_command(format: &str, laws_dir: &Path, powershell: bool) -> String {
    let path = laws_dir.to_string_lossy();
    let quoted = if powershell {
        path.replace('\'', "''")
    } else {
        path.replace('\'', "'\\''")
    };
    format!("lawgiver hook -f {format} -p '{quoted}'")
}

fn write_hook_text(
    agent: &'static str,
    path: &Path,
    content: &str,
    dry_run: bool,
) -> Result<HookInstallFileResult, String> {
    let existed = path.is_file();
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
        fs::write(path, content).map_err(|e| format!("failed to write {}: {e}", path.display()))?;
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
