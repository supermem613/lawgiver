use std::collections::BTreeMap;
use std::fs;
use std::io::{BufRead, BufReader, Read, Write};
use std::path::{Path, PathBuf};
use std::time::Instant;

use lawgiver_core::facts::{
    FactValue, RawFact, RawValue, REL_GIT_CHANGED_FILE, REL_GIT_CHANGED_LINE, REL_HOOK_COMMAND,
    REL_HOOK_EVENT, REL_HOOK_PATH, REL_SESSION_EDITED, REL_SESSION_TEST_RUN, REL_SHELL_CMD,
};
use lawgiver_core::finding::{Finding, HookDecision, Severity};
use lawgiver_datalog::eval::{evaluate_law_with_cache, EvalCache};
use lawgiver_extract::extract_git_diff_facts;
use lawgiver_extract::hook::{extract_hook_calls, ExtractedHookCall};
use lawgiver_laws::dedup::deduplicate_findings;
use lawgiver_laws::loader::{load_workspace_laws, LoadOptions, LoadedWorkspaceLaws};
use serde::Serialize;

use crate::args::{GlobalOpts, HookFormat, HookOpts};
use crate::commands::approve::consume_matching_approval;
use crate::commands::{raw_to_finding, write_err};
use crate::envelope::elapsed_ms;
use crate::perf::{duration_ms, LawTiming, PerfCollector, PerfTrace};
use crate::session::{
    append_shadow_findings, load_session_store_checked, record_denial, record_edited_file,
    record_test_run, reset_session, REPEAT_DENY_ESCALATION_THRESHOLD,
};
use crate::RunOutcome;

#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
struct CallDecision {
    permission_decision: &'static str,
    #[serde(skip_serializing_if = "Option::is_none")]
    permission_decision_reason: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    additional_context: Option<String>,
}

#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
struct PermissionDecision {
    kind: &'static str,
    #[serde(skip_serializing_if = "Option::is_none")]
    feedback: Option<String>,
}

/// Claude Code / Codex CLI `hookSpecificOutput` envelope for `PreToolUse`.
#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
struct ClaudePreToolEnvelope {
    hook_specific_output: ClaudePreToolOutput,
}

#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
struct ClaudePreToolOutput {
    hook_event_name: &'static str,
    #[serde(skip_serializing_if = "Option::is_none")]
    permission_decision: Option<&'static str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    permission_decision_reason: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    additional_context: Option<String>,
}

/// Claude Code / Codex CLI `hookSpecificOutput` envelope for `PermissionRequest`.
#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
struct ClaudePermEnvelope {
    hook_specific_output: ClaudePermOutput,
}

#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
struct ClaudePermOutput {
    hook_event_name: &'static str,
    decision: ClaudePermDecision,
}

#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
struct ClaudePermDecision {
    behavior: &'static str,
    #[serde(skip_serializing_if = "Option::is_none")]
    message: Option<String>,
}

#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
struct HookData {
    decision: &'static str,
    #[serde(skip_serializing_if = "Option::is_none")]
    reason: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    additional_context: Option<String>,
    findings: Vec<Finding>,
    #[serde(skip_serializing_if = "BTreeMap::is_empty")]
    decisions: BTreeMap<String, CallDecision>,
}

/// Diagnostic JSON envelope for `lawgiver hook -f json`.
#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
struct HookEnvelope {
    ok: bool,
    command: &'static str,
    data: HookData,
    timing_ms: u64,
    #[serde(skip_serializing_if = "Option::is_none")]
    perf: Option<PerfTrace>,
}

#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
struct StopDecisionEnvelope {
    decision: &'static str,
    #[serde(skip_serializing_if = "Option::is_none")]
    reason: Option<String>,
}

fn is_permission_request(is_batch: bool, calls: &[ExtractedHookCall]) -> bool {
    !is_batch
        && calls
            .first()
            .is_some_and(|c| c.event_name == "PermissionRequest")
}

fn is_stop_event(is_batch: bool, calls: &[ExtractedHookCall]) -> bool {
    !is_batch && calls.first().is_some_and(|c| c.event_name == "Stop")
}

fn write_copilot_error_denial<W: Write>(
    is_batch: bool,
    calls: &[ExtractedHookCall],
    reason: String,
    stdout: &mut W,
) -> RunOutcome {
    if is_permission_request(is_batch, calls) {
        let host = PermissionDecision {
            kind: "reject",
            feedback: Some(reason),
        };
        let _ = writeln!(
            stdout,
            "{}",
            serde_json::to_string(&host).unwrap_or_else(|_| "{\"kind\":\"reject\"}".into())
        );
        let _ = stdout.flush();
        return RunOutcome { exit_code: 0 };
    }
    if is_batch {
        let mut denied_map: BTreeMap<&str, &str> = BTreeMap::new();
        for call in calls {
            if let Some(id) = call.id.as_deref() {
                denied_map.insert(id, &reason);
            }
        }
        if !denied_map.is_empty() {
            let _ = writeln!(
                stdout,
                "{}",
                serde_json::to_string(&denied_map).unwrap_or_else(|_| "{}".into())
            );
            let _ = stdout.flush();
            return RunOutcome { exit_code: 0 };
        }
    }
    let host = CallDecision {
        permission_decision: "deny",
        permission_decision_reason: Some(reason),
        additional_context: None,
    };
    let _ = writeln!(
        stdout,
        "{}",
        serde_json::to_string(&host).unwrap_or_else(|_| "{\"permissionDecision\":\"deny\"}".into())
    );
    let _ = stdout.flush();
    RunOutcome { exit_code: 0 }
}

fn write_claude_error_denial<W: Write>(
    is_batch: bool,
    calls: &[ExtractedHookCall],
    reason: String,
    stdout: &mut W,
) -> RunOutcome {
    if is_permission_request(is_batch, calls) {
        let host = ClaudePermEnvelope {
            hook_specific_output: ClaudePermOutput {
                hook_event_name: "PermissionRequest",
                decision: ClaudePermDecision {
                    behavior: "deny",
                    message: Some(reason),
                },
            },
        };
        let _ = writeln!(
            stdout,
            "{}",
            serde_json::to_string(&host).unwrap_or_else(|_| {
                "{\"hookSpecificOutput\":{\"hookEventName\":\"PermissionRequest\",\"decision\":{\"behavior\":\"deny\"}}}".into()
            })
        );
        let _ = stdout.flush();
        return RunOutcome { exit_code: 0 };
    }
    let host = ClaudePreToolEnvelope {
        hook_specific_output: ClaudePreToolOutput {
            hook_event_name: "PreToolUse",
            permission_decision: Some("deny"),
            permission_decision_reason: Some(reason),
            additional_context: None,
        },
    };
    let _ = writeln!(
        stdout,
        "{}",
        serde_json::to_string(&host).unwrap_or_else(|_| {
            "{\"hookSpecificOutput\":{\"hookEventName\":\"PreToolUse\",\"permissionDecision\":\"deny\"}}".into()
        })
    );
    let _ = stdout.flush();
    RunOutcome { exit_code: 0 }
}

fn write_host_error_denial<W: Write>(
    format: HookFormat,
    is_batch: bool,
    calls: &[ExtractedHookCall],
    reason: String,
    stdout: &mut W,
) -> RunOutcome {
    if is_stop_event(is_batch, calls) {
        let host = StopDecisionEnvelope {
            decision: "block",
            reason: Some(reason),
        };
        let _ = writeln!(
            stdout,
            "{}",
            serde_json::to_string(&host).unwrap_or_else(|_| "{\"decision\":\"block\"}".into())
        );
        let _ = stdout.flush();
        return RunOutcome { exit_code: 0 };
    }
    match format {
        HookFormat::Claude => write_claude_error_denial(is_batch, calls, reason, stdout),
        _ => write_copilot_error_denial(is_batch, calls, reason, stdout),
    }
}

struct HookErrorTarget<'a> {
    format: HookFormat,
    is_batch: bool,
    calls: &'a [ExtractedHookCall],
}

fn write_hook_runtime_error<W: Write>(
    target: HookErrorTarget<'_>,
    code: &'static str,
    err: String,
    started: Instant,
    perf: Option<PerfTrace>,
    stdout: &mut W,
) -> RunOutcome {
    match target.format {
        HookFormat::Copilot | HookFormat::Claude => {
            write_host_error_denial(target.format, target.is_batch, target.calls, err, stdout)
        }
        HookFormat::Json => write_err("hook", code, err, None, started, perf, stdout),
    }
}

pub fn run<W: Write>(
    opts: HookOpts,
    global: &GlobalOpts,
    cwd: &Path,
    started: Instant,
    stdout: &mut W,
) -> RunOutcome {
    if opts.stream {
        return run_stream(opts, global, cwd, stdout);
    }

    let mut perf = PerfCollector::new(global.perf, started);

    // 1. Read hook payload JSON.
    let phase_start = Instant::now();
    let payload = match &opts.input {
        Some(path) => {
            let p = PathBuf::from(path);
            let full = if p.is_absolute() { p } else { cwd.join(p) };
            match fs::read_to_string(&full) {
                Ok(s) => s,
                Err(err) => {
                    return write_err(
                        "hook",
                        "io_error",
                        format!("Failed to read hook payload `{}`: {err}", full.display()),
                        None,
                        started,
                        perf.finish(),
                        stdout,
                    );
                }
            }
        }
        None => {
            let mut buf = String::new();
            if let Err(err) = std::io::stdin().read_to_string(&mut buf) {
                return write_err(
                    "hook",
                    "io_error",
                    format!("Failed to read hook payload from stdin: {err}"),
                    None,
                    started,
                    perf.finish(),
                    stdout,
                );
            }
            buf
        }
    };

    if payload.trim().is_empty() {
        return write_err(
            "hook",
            "empty_payload",
            "Hook payload is empty.",
            Some("Pipe Copilot CLI hook JSON on stdin or pass `-i <file>`.".into()),
            started,
            perf.finish(),
            stdout,
        );
    }

    let (is_batch, mut calls) = match extract_hook_calls(&payload, None) {
        Ok(v) => v,
        Err(err) => {
            return write_err(
                "hook",
                "invalid_json",
                format!("Invalid hook JSON payload: {err}"),
                Some("Pass valid JSON describing tool_name / tool_input / command / path.".into()),
                started,
                perf.finish(),
                stdout,
            );
        }
    };

    perf.counts.files_scanned = calls.len().max(1);
    perf.counts.total_facts = calls.iter().map(|c| c.db.total_facts()).sum();
    perf.counts.relations = calls
        .iter()
        .map(|c| c.db.relation_names().len())
        .max()
        .unwrap_or(0);
    perf.record_phase("extract_hook", phase_start.elapsed(), None);

    // 2. Load workspace + user laws from ~/.lawgiver/laws and <repo>/.lawgiver/laws.
    let phase_start = Instant::now();
    let workspace = match load_hook_laws(&opts, cwd) {
        Ok(w) => w,
        Err(err) => {
            return match opts.format {
                HookFormat::Copilot | HookFormat::Claude => write_host_error_denial(
                    opts.format,
                    is_batch,
                    &calls,
                    format!("Lawgiver hook law load failed (fail-closed): {err}"),
                    stdout,
                ),
                HookFormat::Json => write_err(
                    "hook",
                    "law_load_error",
                    err,
                    None,
                    started,
                    perf.finish(),
                    stdout,
                ),
            };
        }
    };
    perf.counts.active_laws = workspace.law_set.laws.len();
    perf.counts.deduped_laws =
        workspace.law_set.report.collapsed_by_id + workspace.law_set.report.collapsed_by_ast;
    perf.record_phase("load_laws", phase_start.elapsed(), None);

    let session_id = extract_session_id(&payload);
    if let Err(err) = apply_session_lifecycle(cwd, &session_id, &payload, &mut calls, &workspace) {
        return write_hook_runtime_error(
            HookErrorTarget {
                format: opts.format,
                is_batch,
                calls: &calls,
            },
            "session_state_error",
            err,
            started,
            perf.finish(),
            stdout,
        );
    }
    let mut eval_cache = EvalCache::new();
    let req = HookEvalRequest {
        cwd,
        session_id: &session_id,
        is_batch,
        calls: &calls,
        workspace: &workspace,
        format: opts.format,
        started,
    };
    evaluate_and_write(&req, &mut eval_cache, perf, stdout)
}

/// NDJSON stream mode (`lawgiver hook -S`): loads laws once, retains `EvalCache` (compiled
/// regexes + `ancestor_has` probes) across every stdin line, flushes one compact JSON line per
/// request, and exits cleanly with status 0 when stdin reaches EOF.
fn run_stream<W: Write>(
    opts: HookOpts,
    global: &GlobalOpts,
    cwd: &Path,
    stdout: &mut W,
) -> RunOutcome {
    let loaded = load_hook_laws(&opts, cwd);
    if let Err(ref err) = loaded {
        if opts.format == HookFormat::Json {
            let started = Instant::now();
            return write_err(
                "hook",
                "law_load_error",
                err.clone(),
                None,
                started,
                None,
                stdout,
            );
        }
    }

    let mut eval_cache = EvalCache::new();
    let stdin = std::io::stdin();
    let mut reader = BufReader::new(stdin.lock());
    let mut line = String::new();

    loop {
        line.clear();
        match reader.read_line(&mut line) {
            Ok(0) => break,
            Ok(_) => {}
            Err(err) => {
                let started = Instant::now();
                if opts.format == HookFormat::Json {
                    return write_err(
                        "hook",
                        "io_error",
                        format!("Failed reading hook stream from stdin: {err}"),
                        None,
                        started,
                        None,
                        stdout,
                    );
                }
                let _ = write_host_error_denial(
                    opts.format,
                    false,
                    &[],
                    format!("Lawgiver hook stream read failed (fail-closed): {err}"),
                    stdout,
                );
                break;
            }
        }

        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }

        let req_started = Instant::now();
        let mut perf = PerfCollector::new(global.perf, req_started);

        let extract_start = Instant::now();
        let (is_batch, mut calls) = match extract_hook_calls(trimmed, None) {
            Ok(v) => v,
            Err(err) => {
                match opts.format {
                    HookFormat::Copilot | HookFormat::Claude => {
                        let _ = write_host_error_denial(
                            opts.format,
                            false,
                            &[],
                            format!("Lawgiver hook invalid JSON payload (fail-closed): {err}"),
                            stdout,
                        );
                    }
                    HookFormat::Json => {
                        let _ = write_err(
                            "hook",
                            "invalid_json",
                            format!("Invalid hook JSON payload: {err}"),
                            Some("Send one valid JSON hook object per line.".into()),
                            req_started,
                            perf.finish(),
                            stdout,
                        );
                        let _ = stdout.flush();
                    }
                }
                continue;
            }
        };

        let workspace = match &loaded {
            Ok(w) => w,
            Err(err) => {
                let _ = write_host_error_denial(
                    opts.format,
                    is_batch,
                    &calls,
                    format!("Lawgiver hook law load failed (fail-closed): {err}"),
                    stdout,
                );
                continue;
            }
        };

        perf.counts.files_scanned = calls.len().max(1);
        perf.counts.total_facts = calls.iter().map(|c| c.db.total_facts()).sum();
        perf.counts.relations = calls
            .iter()
            .map(|c| c.db.relation_names().len())
            .max()
            .unwrap_or(0);
        perf.counts.active_laws = workspace.law_set.laws.len();
        perf.counts.deduped_laws =
            workspace.law_set.report.collapsed_by_id + workspace.law_set.report.collapsed_by_ast;
        perf.record_phase("extract_hook", extract_start.elapsed(), None);

        let session_id = extract_session_id(trimmed);
        if let Err(err) = apply_session_lifecycle(cwd, &session_id, trimmed, &mut calls, workspace)
        {
            let _ = write_hook_runtime_error(
                HookErrorTarget {
                    format: opts.format,
                    is_batch,
                    calls: &calls,
                },
                "session_state_error",
                err,
                req_started,
                perf.finish(),
                stdout,
            );
            let _ = stdout.flush();
            continue;
        }
        let req = HookEvalRequest {
            cwd,
            session_id: &session_id,
            is_batch,
            calls: &calls,
            workspace,
            format: opts.format,
            started: req_started,
        };
        let _ = evaluate_and_write(&req, &mut eval_cache, perf, stdout);
        let _ = stdout.flush();
    }

    RunOutcome { exit_code: 0 }
}

fn is_edit_tool_name(tool: &str) -> bool {
    matches!(
        tool.to_ascii_lowercase().as_str(),
        "edit"
            | "create"
            | "write"
            | "write_file"
            | "edit_file"
            | "str_replace"
            | "str_replace_editor"
            | "patch"
            | "apply_patch"
            | "multi_edit"
            | "multiedit"
            | "notebook_edit"
            | "notebookedit"
    )
}

fn post_tool_status_from_payload(raw_json: &str) -> &'static str {
    let Ok(val) = serde_json::from_str::<serde_json::Value>(raw_json) else {
        return "ok";
    };
    let check_obj = |obj: &serde_json::Value| -> bool {
        if obj.get("is_error").and_then(|v| v.as_bool()) == Some(true)
            || obj.get("isError").and_then(|v| v.as_bool()) == Some(true)
        {
            return true;
        }
        if let Some(code) = obj
            .get("exit_code")
            .or_else(|| obj.get("exitCode"))
            .and_then(|v| v.as_i64())
        {
            if code != 0 {
                return true;
            }
        }
        if let Some(s) = obj.get("status").and_then(|v| v.as_str()) {
            if matches!(s.to_ascii_lowercase().as_str(), "fail" | "failed" | "error") {
                return true;
            }
        }
        false
    };
    if check_obj(&val) {
        return "fail";
    }
    if let Some(resp) = val.get("tool_response").or_else(|| val.get("toolResponse")) {
        if check_obj(resp) {
            return "fail";
        }
    }
    "ok"
}

fn apply_session_lifecycle(
    cwd: &Path,
    session_id: &str,
    raw_json: &str,
    calls: &mut [ExtractedHookCall],
    workspace: &LoadedWorkspaceLaws,
) -> Result<(), String> {
    let post_status = post_tool_status_from_payload(raw_json);
    for call in calls.iter() {
        match call.event_name.as_str() {
            "SessionStart" => {
                reset_session(cwd, session_id)?;
            }
            "PostToolUse" => {
                let tool_is_edit = call
                    .db
                    .relation(REL_HOOK_EVENT)
                    .map(|rows| {
                        rows.iter().any(|row| {
                            matches!(row.get(1), Some(FactValue::Sym(sym)) if is_edit_tool_name(call.db.interner.resolve(*sym)))
                        })
                    })
                    .unwrap_or(false);
                if tool_is_edit {
                    if let Some(rows) = call.db.relation(REL_HOOK_PATH) {
                        for row in rows {
                            if let Some(FactValue::Sym(sym)) = row.get(1) {
                                let p = call.db.interner.resolve(*sym).to_owned();
                                record_edited_file(cwd, session_id, &p)?;
                            }
                        }
                    }
                }
                if let Some(rows) = call.db.relation(REL_HOOK_COMMAND) {
                    for row in rows {
                        if let Some(FactValue::Sym(sym)) = row.get(1) {
                            let cmd = call.db.interner.resolve(*sym).to_owned();
                            record_test_run(cwd, session_id, &cmd, post_status)?;
                        }
                    }
                }
            }
            "PostToolUseFailure" => {
                if let Some(rows) = call.db.relation(REL_HOOK_COMMAND) {
                    for row in rows {
                        if let Some(FactValue::Sym(sym)) = row.get(1) {
                            let cmd = call.db.interner.resolve(*sym).to_owned();
                            record_test_run(cwd, session_id, &cmd, "fail")?;
                        }
                    }
                }
            }
            _ => {}
        }
    }

    let store = load_session_store_checked(cwd)?;
    let session_entry = store.sessions.get(session_id);
    let need_git_diff = workspace.law_set.laws.iter().any(|l| {
        let refs = l.program.edb_relations();
        refs.contains(REL_GIT_CHANGED_FILE) || refs.contains(REL_GIT_CHANGED_LINE)
    });

    for call in calls.iter_mut() {
        if let Some(entry) = session_entry {
            for file in &entry.edited_files {
                call.db.insert_raw(&RawFact::new(
                    REL_SESSION_EDITED,
                    vec![RawValue::str(session_id), RawValue::str(file)],
                ));
            }
            for run in &entry.test_runs {
                call.db.insert_raw(&RawFact::new(
                    REL_SESSION_TEST_RUN,
                    vec![
                        RawValue::str(session_id),
                        RawValue::str(&run.command),
                        RawValue::str(&run.status),
                    ],
                ));
            }
        }
        if need_git_diff && call.event_name == "Stop" {
            extract_git_diff_facts(cwd, &mut call.db);
        }
    }
    Ok(())
}

fn extract_session_id(raw_json: &str) -> String {
    let Ok(val) = serde_json::from_str::<serde_json::Value>(raw_json) else {
        return "default".into();
    };
    for key in [
        "session_id",
        "sessionId",
        "conversation_id",
        "conversationId",
    ] {
        if let Some(s) = val.get(key).and_then(|v| v.as_str()) {
            let trimmed = s.trim();
            if !trimmed.is_empty() {
                return trimmed.to_owned();
            }
        }
    }
    "default".into()
}

fn load_hook_laws(opts: &HookOpts, cwd: &Path) -> Result<LoadedWorkspaceLaws, String> {
    let load_opts = LoadOptions {
        repo_root: cwd.to_path_buf(),
        config_path: opts.config.as_deref().map(|p| {
            let pb = PathBuf::from(p);
            if pb.is_absolute() {
                pb
            } else {
                cwd.join(pb)
            }
        }),
        user_dir: None,
        include_user_laws: !opts.no_user_laws,
        filter_laws: opts.laws.clone(),
    };
    load_workspace_laws(&load_opts).map_err(|e| e.to_string())
}

struct HookEvalRequest<'a> {
    cwd: &'a Path,
    session_id: &'a str,
    is_batch: bool,
    calls: &'a [ExtractedHookCall],
    workspace: &'a LoadedWorkspaceLaws,
    format: HookFormat,
    started: Instant,
}

fn effective_hook_decision(f: &Finding) -> HookDecision {
    if f.severity == Severity::Shadow {
        return HookDecision::Allow;
    }
    f.decision.unwrap_or(match f.severity {
        Severity::Error => HookDecision::Deny,
        Severity::Warning => HookDecision::Warn,
        Severity::Info | Severity::Shadow => HookDecision::Allow,
    })
}

fn collect_call_commands_and_paths(calls: &[ExtractedHookCall]) -> (Vec<String>, Vec<String>) {
    let mut cmds = Vec::new();
    let mut paths = Vec::new();
    for call in calls {
        if let Some(rows) = call.db.relation(REL_HOOK_COMMAND) {
            for row in rows {
                if let Some(FactValue::Sym(sym)) = row.get(1) {
                    cmds.push(call.db.interner.resolve(*sym).to_owned());
                }
            }
        }
        if let Some(rows) = call.db.relation(REL_SHELL_CMD) {
            for row in rows {
                if let Some(FactValue::Sym(sym)) = row.get(2) {
                    cmds.push(call.db.interner.resolve(*sym).to_owned());
                }
            }
        }
        if let Some(rows) = call.db.relation(REL_HOOK_PATH) {
            for row in rows {
                if let Some(FactValue::Sym(sym)) = row.get(1) {
                    paths.push(call.db.interner.resolve(*sym).to_owned());
                }
            }
        }
    }
    (cmds, paths)
}

fn evaluate_and_write<W: Write>(
    req: &HookEvalRequest<'_>,
    eval_cache: &mut EvalCache,
    mut perf: PerfCollector,
    stdout: &mut W,
) -> RunOutcome {
    let is_batch = req.is_batch;
    let calls = req.calls;
    let workspace = req.workspace;
    let started = req.started;

    // Evaluate laws independently per tool call so batched `toolCalls` preserve call IDs.
    let phase_start = Instant::now();
    let mut raw_findings = Vec::new();
    let mut law_totals: BTreeMap<String, (f64, usize)> = BTreeMap::new();
    let mut call_decisions: BTreeMap<String, CallDecision> = BTreeMap::new();

    for call in calls {
        let mut call_findings = Vec::new();
        for loaded in &workspace.law_set.laws {
            let l_start = if perf.enabled() {
                Some(Instant::now())
            } else {
                None
            };
            let raws = match evaluate_law_with_cache(&loaded.program, &call.db, eval_cache) {
                Ok(v) => v,
                Err(err) => {
                    let msg = format!("{}: {err}", loaded.program.id);
                    return match req.format {
                        HookFormat::Copilot | HookFormat::Claude => write_host_error_denial(
                            req.format,
                            is_batch,
                            calls,
                            format!("Lawgiver hook law evaluation failed (fail-closed): {msg}"),
                            stdout,
                        ),
                        HookFormat::Json => write_err(
                            "hook",
                            "law_eval_error",
                            msg,
                            None,
                            started,
                            perf.finish(),
                            stdout,
                        ),
                    };
                }
            };
            let found: Vec<Finding> = raws
                .into_iter()
                .map(|raw| raw_to_finding(loaded, raw))
                .collect();
            if let Some(t) = l_start {
                let entry = law_totals
                    .entry(loaded.program.id.clone())
                    .or_insert((0.0, 0));
                entry.0 += duration_ms(t.elapsed());
                entry.1 += found.len();
            }
            call_findings.extend(found);
        }

        if is_batch {
            if let Some(call_id) = &call.id {
                let deny_f = call_findings
                    .iter()
                    .find(|f| effective_hook_decision(f) == HookDecision::Deny);
                let ask_f = call_findings
                    .iter()
                    .find(|f| effective_hook_decision(f) == HookDecision::Ask);
                let dec = if let Some(f) = deny_f {
                    CallDecision {
                        permission_decision: "deny",
                        permission_decision_reason: Some(format_blocking_reason(f)),
                        additional_context: format_additional_context(f),
                    }
                } else if let Some(f) = ask_f {
                    CallDecision {
                        permission_decision: "ask",
                        permission_decision_reason: Some(format_blocking_reason(f)),
                        additional_context: format_additional_context(f),
                    }
                } else {
                    CallDecision {
                        permission_decision: "allow",
                        permission_decision_reason: None,
                        additional_context: None,
                    }
                };
                call_decisions.insert(call_id.clone(), dec);
            }
        }
        raw_findings.extend(call_findings);
    }

    let timings: Vec<LawTiming> = law_totals
        .into_iter()
        .map(|(law_id, (dur, count))| LawTiming {
            law_id,
            duration_ms: (dur * 100.0).round() / 100.0,
            findings: count,
        })
        .collect();
    perf.set_law_timings(timings);
    let (findings, _) = deduplicate_findings(raw_findings);
    perf.counts.findings = findings.len();
    perf.record_phase("evaluate_laws", phase_start.elapsed(), None);

    // Record shadow findings to `.lawgiver/shadow.jsonl` without blocking or prompting.
    let event_name = calls
        .first()
        .map(|c| c.event_name.as_str())
        .unwrap_or("PreToolUse");
    let shadow_findings: Vec<&Finding> = findings
        .iter()
        .filter(|f| f.severity == Severity::Shadow)
        .collect();
    if let Err(err) = append_shadow_findings(req.cwd, req.session_id, event_name, &shadow_findings)
    {
        return write_hook_runtime_error(
            HookErrorTarget {
                format: req.format,
                is_batch,
                calls,
            },
            "shadow_log_error",
            err,
            req.started,
            perf.finish(),
            stdout,
        );
    }

    let deny_findings: Vec<&Finding> = findings
        .iter()
        .filter(|f| effective_hook_decision(f) == HookDecision::Deny)
        .collect();
    let ask_findings: Vec<&Finding> = findings
        .iter()
        .filter(|f| effective_hook_decision(f) == HookDecision::Ask)
        .collect();
    let warn_findings: Vec<&Finding> = findings
        .iter()
        .filter(|f| effective_hook_decision(f) == HookDecision::Warn)
        .collect();

    // Check scoped time-boxed approvals before blocking or prompting.
    let mut actionable: Vec<&Finding> = Vec::new();
    actionable.extend(deny_findings.iter().copied());
    actionable.extend(ask_findings.iter().copied());
    let (observed_cmds, observed_paths) = collect_call_commands_and_paths(calls);
    let approved_by = if !actionable.is_empty() {
        consume_matching_approval(req.cwd, &actionable, &observed_cmds, &observed_paths)
    } else {
        None
    };
    if approved_by.is_some() {
        for dec in call_decisions.values_mut() {
            dec.permission_decision = "allow";
            dec.permission_decision_reason = None;
        }
    }

    let (decision, permission_decision, reason, additional_context, permission_feedback) =
        if let Some(apr_id) = approved_by {
            (
                "allow",
                "allow",
                None,
                Some(format!("Approved by scoped lawgiver approval `{apr_id}`.")),
                None,
            )
        } else if let Some(f) = deny_findings.first().copied() {
            let deny_count = match record_denial(req.cwd, req.session_id, &f.law_id) {
                Ok(count) => count,
                Err(err) => {
                    return write_hook_runtime_error(
                        HookErrorTarget {
                            format: req.format,
                            is_batch,
                            calls,
                        },
                        "session_state_error",
                        err,
                        req.started,
                        perf.finish(),
                        stdout,
                    );
                }
            };
            let mut reason_text = format_blocking_reason(f);
            let mut ctx_text = format_additional_context(f);
            if deny_count >= REPEAT_DENY_ESCALATION_THRESHOLD {
                let note = format!(
                    "Repeated denial ({deny_count}x for `{}` in this session): stop retrying this action, ask the user for guidance, or request a scoped approval via `lawgiver approve`.",
                    f.law_id
                );
                reason_text.push(' ');
                reason_text.push_str(&note);
                ctx_text = Some(match ctx_text {
                    Some(existing) => format!("{existing} {note}"),
                    None => note,
                });
            }
            (
                "block",
                "deny",
                Some(reason_text),
                ctx_text,
                Some(format_permission_feedback(f)),
            )
        } else if let Some(f) = ask_findings.first().copied() {
            (
                "ask",
                "ask",
                Some(format_blocking_reason(f)),
                format_additional_context(f),
                Some(format_permission_feedback(f)),
            )
        } else if let Some(f) = warn_findings.first().copied() {
            let warn_ctx = format_blocking_reason(f);
            ("warn", "allow", None, Some(warn_ctx), None)
        } else {
            ("allow", "allow", None, None, None)
        };

    match req.format {
        HookFormat::Copilot => {
            // Copilot CLI host protocol expects exit 0 and compact JSON on stdout:
            // - PermissionRequest: `{"kind":"no-result"}` or `{"kind":"reject","feedback":"..."}`
            // - Batched PreToolUse: `{ "<deniedCallId>": "<reason>" }` (`{}` if all allowed)
            // - Single PreToolUse: `{"permissionDecision":"allow"|"ask"|"deny", ...}`
            if is_stop_event(is_batch, calls) {
                if decision == "block" {
                    let host = StopDecisionEnvelope {
                        decision: "block",
                        reason,
                    };
                    let _ = writeln!(
                        stdout,
                        "{}",
                        serde_json::to_string(&host)
                            .unwrap_or_else(|_| "{\"decision\":\"block\"}".into())
                    );
                } else {
                    let _ = writeln!(stdout, "{{}}");
                }
            } else if is_permission_request(is_batch, calls) {
                let host = if decision == "block" {
                    PermissionDecision {
                        kind: "reject",
                        feedback: permission_feedback,
                    }
                } else {
                    PermissionDecision {
                        kind: "no-result",
                        feedback: None,
                    }
                };
                let _ = writeln!(
                    stdout,
                    "{}",
                    serde_json::to_string(&host).unwrap_or_else(|_| "{\"kind\":\"reject\"}".into())
                );
            } else if is_batch {
                let denied_map: BTreeMap<&str, &str> = call_decisions
                    .iter()
                    .filter_map(|(id, dec)| {
                        if dec.permission_decision == "deny" {
                            Some((
                                id.as_str(),
                                dec.permission_decision_reason
                                    .as_deref()
                                    .unwrap_or("Blocked by lawgiver hook law."),
                            ))
                        } else {
                            None
                        }
                    })
                    .collect();
                let _ = writeln!(
                    stdout,
                    "{}",
                    serde_json::to_string(&denied_map).unwrap_or_else(|_| "{}".into())
                );
            } else {
                let host = CallDecision {
                    permission_decision,
                    permission_decision_reason: reason,
                    additional_context,
                };
                let _ = writeln!(
                    stdout,
                    "{}",
                    serde_json::to_string(&host)
                        .unwrap_or_else(|_| "{\"permissionDecision\":\"deny\"}".into())
                );
            }
            RunOutcome { exit_code: 0 }
        }
        HookFormat::Claude => {
            // Claude Code and Codex CLI share the `hookSpecificOutput` protocol with exit 0.
            // On clean allow, emit `{}` rather than forcing `permissionDecision: "allow"` so
            // normal host permission prompts are never bypassed.
            if decision == "allow" && additional_context.is_none() {
                let _ = writeln!(stdout, "{{}}");
            } else if is_stop_event(is_batch, calls) {
                if decision == "block" {
                    let host = StopDecisionEnvelope {
                        decision: "block",
                        reason,
                    };
                    let _ = writeln!(
                        stdout,
                        "{}",
                        serde_json::to_string(&host)
                            .unwrap_or_else(|_| "{\"decision\":\"block\"}".into())
                    );
                } else {
                    let _ = writeln!(stdout, "{{}}");
                }
            } else if is_permission_request(is_batch, calls) {
                if decision == "block" {
                    let host = ClaudePermEnvelope {
                        hook_specific_output: ClaudePermOutput {
                            hook_event_name: "PermissionRequest",
                            decision: ClaudePermDecision {
                                behavior: "deny",
                                message: permission_feedback.or(reason),
                            },
                        },
                    };
                    let _ = writeln!(
                        stdout,
                        "{}",
                        serde_json::to_string(&host).unwrap_or_else(|_| {
                            "{\"hookSpecificOutput\":{\"hookEventName\":\"PermissionRequest\",\"decision\":{\"behavior\":\"deny\"}}}".into()
                        })
                    );
                } else {
                    let _ = writeln!(stdout, "{{}}");
                }
            } else {
                let claude_perm = match decision {
                    "block" => Some("deny"),
                    "ask" => Some("ask"),
                    _ => None,
                };
                let host = ClaudePreToolEnvelope {
                    hook_specific_output: ClaudePreToolOutput {
                        hook_event_name: "PreToolUse",
                        permission_decision: claude_perm,
                        permission_decision_reason: reason,
                        additional_context,
                    },
                };
                let _ = writeln!(
                    stdout,
                    "{}",
                    serde_json::to_string(&host).unwrap_or_else(|_| {
                        "{\"hookSpecificOutput\":{\"hookEventName\":\"PreToolUse\",\"permissionDecision\":\"deny\"}}".into()
                    })
                );
            }
            RunOutcome { exit_code: 0 }
        }
        HookFormat::Json => {
            let exit_code = if decision == "block" { 2 } else { 0 };
            let env = HookEnvelope {
                ok: exit_code == 0,
                command: "hook",
                data: HookData {
                    decision,
                    reason,
                    additional_context,
                    findings,
                    decisions: call_decisions,
                },
                timing_ms: elapsed_ms(started),
                perf: perf.finish(),
            };
            let _ = writeln!(
                stdout,
                "{}",
                serde_json::to_string(&env)
                    .unwrap_or_else(|_| "{\"ok\":false,\"command\":\"hook\"}".into())
            );
            RunOutcome { exit_code }
        }
    }
}

fn format_blocking_reason(f: &Finding) -> String {
    match &f.fix {
        Some(fix) if !fix.is_empty() => format!("[{}] {} Fix: {}", f.law_id, f.message, fix),
        _ => format!("[{}] {}", f.law_id, f.message),
    }
}

fn format_additional_context(f: &Finding) -> Option<String> {
    f.context
        .as_deref()
        .filter(|s| !s.is_empty())
        .or_else(|| f.fix.as_deref().filter(|s| !s.is_empty()))
        .map(str::to_owned)
}

fn format_permission_feedback(f: &Finding) -> String {
    match f.context.as_deref().filter(|s| !s.is_empty()) {
        Some(ctx) => format!("[{}] {} {}", f.law_id, f.message, ctx),
        None => format_blocking_reason(f),
    }
}
