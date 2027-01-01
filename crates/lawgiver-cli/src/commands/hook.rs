use std::cell::OnceCell;
use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::io::{BufRead, BufReader, Read, Write};
use std::path::{Path, PathBuf};
use std::time::Instant;

use lawgiver_core::facts::{
    FactValue, RawFact, RawValue, REL_GIT_CHANGED_FILE, REL_GIT_CHANGED_LINE, REL_HOOK_COMMAND,
    REL_HOOK_EVENT, REL_HOOK_PATH, REL_SESSION_EDITED, REL_SESSION_EVENT,
    REL_SESSION_EVENT_COMMAND, REL_SESSION_EVENT_PATH, REL_SESSION_TEST_RUN, REL_SHELL_CMD,
};
use lawgiver_core::finding::{Finding, HookDecision, Severity};
use lawgiver_datalog::ast::{LawProgram, Literal, Term};
use lawgiver_datalog::eval::{evaluate_law_with_cache, EvalCache};
use lawgiver_extract::extract_git_diff_facts_with_options;
use lawgiver_extract::hook::{
    extract_hook_calls, extract_hook_calls_with_base, ExtractedHookCall, SessionEvent,
};
use lawgiver_laws::dedup::deduplicate_findings;
use lawgiver_laws::loader::{
    collect_law_and_config_manifest, load_workspace_laws, LoadOptions, LoadedWorkspaceLaws,
};
use serde::Serialize;

use crate::args::{GlobalOpts, HookFormat, HookOpts};
use crate::commands::approve::consume_matching_approval;
use crate::commands::{raw_to_finding, write_err};
use crate::envelope::elapsed_ms;
use crate::perf::{duration_ms, LawTiming, PerfCollector, PerfMode, PerfTrace};
use crate::session::{
    append_hook_audit_entry, append_shadow_findings, load_session_store_checked, observe_session,
    record_denials, HookAuditEntry, SessionEntry, REPEAT_DENY_ESCALATION_THRESHOLD,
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

/// Claude Code / Codex CLI `hookSpecificOutput` envelope for tool and session events.
#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
struct ClaudeEventEnvelope {
    hook_specific_output: ClaudeEventOutput,
}

#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
struct ClaudeEventOutput {
    hook_event_name: String,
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

/// Build the answer for an event other than `PermissionRequest` and `Stop`. Hosts reject an
/// answer that names another event, and only `PreToolUse` accepts a permission decision.
fn claude_event_output(
    calls: &[ExtractedHookCall],
    permission_decision: Option<&'static str>,
    reason: Option<String>,
    additional_context: Option<String>,
) -> ClaudeEventOutput {
    let event = calls
        .first()
        .map_or("PreToolUse", |call| call.event_name.as_str());
    if event == "PreToolUse" {
        return ClaudeEventOutput {
            hook_event_name: event.to_owned(),
            permission_decision,
            permission_decision_reason: reason,
            additional_context,
        };
    }
    let mut context: Vec<String> = Vec::new();
    for part in [reason, additional_context].into_iter().flatten() {
        if !context.iter().any(|known| known.contains(&part)) {
            context.push(part);
        }
    }
    ClaudeEventOutput {
        hook_event_name: event.to_owned(),
        permission_decision: None,
        permission_decision_reason: None,
        additional_context: (!context.is_empty()).then(|| context.join("\n")),
    }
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
    let host = ClaudeEventEnvelope {
        hook_specific_output: ClaudeEventOutput {
            hook_event_name: "PreToolUse".to_owned(),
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
        HookFormat::Claude | HookFormat::Codex => {
            write_claude_error_denial(is_batch, calls, reason, stdout)
        }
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
        HookFormat::Copilot | HookFormat::Claude | HookFormat::Codex => {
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

    let phase_start = Instant::now();
    let workspace = match load_workspace_laws(&build_hook_load_options(&opts, cwd)) {
        Ok(w) => w,
        Err(err) => {
            return match opts.format {
                HookFormat::Copilot | HookFormat::Claude | HookFormat::Codex => {
                    write_host_error_denial(
                        opts.format,
                        is_batch,
                        &calls,
                        format!("Lawgiver hook law load failed (fail-closed): {err}"),
                        stdout,
                    )
                }
                HookFormat::Json => write_err(
                    "hook",
                    "law_load_error",
                    err.to_string(),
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

    let session_start = Instant::now();
    let session_id = extract_session_id(&payload);
    let workspace_root = || cwd;
    if let Err(err) = apply_session_lifecycle(
        &workspace_root,
        &session_id,
        &payload,
        &mut calls,
        &workspace,
    ) {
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
    perf.record_phase("session", session_start.elapsed(), None);
    for call in calls.iter_mut() {
        workspace.inject_law_params(&mut call.db);
    }
    let mut eval_cache = EvalCache::new();
    let req = HookEvalRequest {
        workspace_root: &workspace_root,
        session_id: &session_id,
        is_batch,
        calls: &calls,
        workspace: &workspace,
        format: opts.format,
        started,
    };
    evaluate_and_write(&req, &mut eval_cache, perf, stdout)
}

/// NDJSON stream mode (`lawgiver hook -S`): retains `EvalCache` (compiled regexes + `ancestor_has`
/// probes) and the selected policy across stdin lines. Reloads when that policy's files change.
/// Payload `workingDirectory`/`cwd` selects the workspace for evaluation and state, not policy.
fn run_stream<W: Write>(
    opts: HookOpts,
    global: &GlobalOpts,
    cwd: &Path,
    stdout: &mut W,
) -> RunOutcome {
    let load_opts = build_hook_load_options(&opts, cwd);
    let mut manifest = collect_law_and_config_manifest(&load_opts);
    let mut worker = HookWorker::load(&opts, global, cwd);
    worker.run_stream(cwd, stdout, |loaded| {
        let current_manifest = collect_law_and_config_manifest(&load_opts);
        if manifest != current_manifest {
            *loaded = load_workspace_laws(&load_opts).map_err(|e| e.to_string());
            manifest = current_manifest;
        }
    })
}

type PolicyLoad = Result<LoadedWorkspaceLaws, String>;
type PolicyUpdates = Box<dyn FnMut() -> Option<PolicyLoad> + Send>;

/// A hook evaluator that retains explicit policy and evaluation caches.
pub struct HookWorker {
    loaded: PolicyLoad,
    updates: Option<PolicyUpdates>,
    eval_cache: EvalCache,
    format: HookFormat,
    perf: PerfMode,
}

impl HookWorker {
    pub fn load(opts: &HookOpts, global: &GlobalOpts, cwd: &Path) -> Self {
        Self {
            loaded: load_workspace_laws(&build_hook_load_options(opts, cwd))
                .map_err(|err| err.to_string()),
            updates: None,
            eval_cache: EvalCache::new(),
            format: opts.format,
            perf: global.perf,
        }
    }

    pub fn with_policy_updates(
        opts: &HookOpts,
        global: &GlobalOpts,
        updates: impl FnMut() -> Option<PolicyLoad> + Send + 'static,
    ) -> Self {
        Self {
            loaded: Err("hook policy has not loaded".into()),
            updates: Some(Box::new(updates)),
            eval_cache: EvalCache::new(),
            format: opts.format,
            perf: global.perf,
        }
    }

    pub fn stream<W: Write>(&mut self, cwd: &Path, stdout: &mut W) -> RunOutcome {
        self.run_stream(cwd, stdout, |_| {})
    }

    /// Evaluate one payload, applying any available policy updates first.
    pub fn evaluate_request<W: Write>(
        &mut self,
        payload: &str,
        cwd: &Path,
        stdout: &mut W,
    ) -> RunOutcome {
        self.evaluate(payload, cwd, Some(cwd), stdout, |_| {})
    }

    fn run_stream<W: Write>(
        &mut self,
        cwd: &Path,
        stdout: &mut W,
        mut refresh: impl FnMut(&mut Result<LoadedWorkspaceLaws, String>),
    ) -> RunOutcome {
        if let (HookFormat::Json, None, Err(err)) = (self.format, &self.updates, &self.loaded) {
            return write_err(
                "hook",
                "law_load_error",
                err.clone(),
                None,
                Instant::now(),
                None,
                stdout,
            );
        }
        let stdin = std::io::stdin();
        let mut reader = BufReader::new(stdin.lock());
        let mut line = String::new();

        loop {
            line.clear();
            if let Err(err) = reader.read_line(&mut line) {
                let started = Instant::now();
                if self.format == HookFormat::Json {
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
                    self.format,
                    false,
                    &[],
                    format!("Lawgiver hook stream read failed (fail-closed): {err}"),
                    stdout,
                );
                break;
            }
            if line.is_empty() {
                break;
            }
            if !line.trim().is_empty() {
                self.evaluate(line.trim(), cwd, None, stdout, &mut refresh);
                let _ = stdout.flush();
            }
        }

        RunOutcome { exit_code: 0 }
    }

    fn evaluate<W: Write>(
        &mut self,
        trimmed: &str,
        cwd: &Path,
        command_cwd: Option<&Path>,
        stdout: &mut W,
        refresh: impl FnOnce(&mut Result<LoadedWorkspaceLaws, String>),
    ) -> RunOutcome {
        let req_started = Instant::now();
        let mut perf = PerfCollector::new(self.perf, req_started);

        let extract_start = Instant::now();
        let (is_batch, mut calls) = match extract_hook_calls_with_base(trimmed, None, command_cwd) {
            Ok(v) => v,
            Err(err) => {
                return match self.format {
                    HookFormat::Copilot | HookFormat::Claude | HookFormat::Codex => {
                        write_host_error_denial(
                            self.format,
                            false,
                            &[],
                            format!("Lawgiver hook invalid JSON payload (fail-closed): {err}"),
                            stdout,
                        )
                    }
                    HookFormat::Json => write_err(
                        "hook",
                        "invalid_json",
                        format!("Invalid hook JSON payload: {err}"),
                        Some("Send one valid JSON hook object per line.".into()),
                        req_started,
                        perf.finish(),
                        stdout,
                    ),
                };
            }
        };

        refresh(&mut self.loaded);
        if let Some(updated) = self.updates.as_mut().and_then(|updates| updates()) {
            self.loaded = updated;
            self.eval_cache = EvalCache::new();
        }

        let workspace = match &self.loaded {
            Ok(w) => w,
            Err(err) => {
                return write_hook_runtime_error(
                    HookErrorTarget {
                        format: self.format,
                        is_batch,
                        calls: &calls,
                    },
                    "law_load_error",
                    format!("Lawgiver hook law load failed (fail-closed): {err}"),
                    req_started,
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
        perf.counts.active_laws = workspace.law_set.laws.len();
        perf.counts.deduped_laws =
            workspace.law_set.report.collapsed_by_id + workspace.law_set.report.collapsed_by_ast;
        perf.record_phase("extract_hook", extract_start.elapsed(), None);

        let session_start = Instant::now();
        let session_id = extract_session_id(trimmed);
        let effective_cwd = OnceCell::new();
        let workspace_root = || {
            command_cwd.unwrap_or_else(|| {
                effective_cwd
                    .get_or_init(|| resolve_payload_workspace_root(trimmed, cwd))
                    .as_path()
            })
        };
        if let Err(err) =
            apply_session_lifecycle(&workspace_root, &session_id, trimmed, &mut calls, workspace)
        {
            return write_hook_runtime_error(
                HookErrorTarget {
                    format: self.format,
                    is_batch,
                    calls: &calls,
                },
                "session_state_error",
                err,
                req_started,
                perf.finish(),
                stdout,
            );
        }
        perf.record_phase("session", session_start.elapsed(), None);
        for call in calls.iter_mut() {
            workspace.inject_law_params(&mut call.db);
        }
        let req = HookEvalRequest {
            workspace_root: &workspace_root,
            session_id: &session_id,
            is_batch,
            calls: &calls,
            workspace,
            format: self.format,
            started: req_started,
        };
        self.eval_cache.set_ancestor_base(command_cwd);
        evaluate_and_write(&req, &mut self.eval_cache, perf, stdout)
    }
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

fn command_status(node: &serde_json::Value) -> &'static str {
    let mut success = false;
    let mut unknown = false;
    for obj in [
        Some(node),
        node.get("tool_response"),
        node.get("toolResponse"),
        node.get("toolResult"),
    ]
    .into_iter()
    .flatten()
    {
        for flag in ["is_error", "isError"] {
            if obj.get(flag).and_then(|v| v.as_bool()) == Some(true) {
                return "fail";
            }
        }
        for key in ["exit_code", "exitCode"] {
            if let Some(code) = obj.get(key) {
                match code.as_i64() {
                    Some(0) => success = true,
                    Some(_) => return "fail",
                    None => unknown = true,
                }
            }
        }
        for key in ["status", "resultType"] {
            if let Some(value) = obj.get(key) {
                match value
                    .as_str()
                    .unwrap_or_default()
                    .to_ascii_lowercase()
                    .as_str()
                {
                    "fail" | "failed" | "failure" | "error" => return "fail",
                    "ok" | "success" | "succeeded" => success = true,
                    _ => unknown = true,
                }
            }
        }
    }
    if success && !unknown {
        "ok"
    } else {
        "unknown"
    }
}

fn observation(call: &ExtractedHookCall, node: &serde_json::Value) -> SessionEvent {
    let values = |relation| {
        call.db
            .relation(relation)
            .into_iter()
            .flatten()
            .filter_map(|row| row.get(1)?.as_str(&call.db.interner))
    };
    // Batch response indices identify slots in one payload, never calls across payloads.
    let id = [
        "tool_use_id",
        "toolUseId",
        "toolCallId",
        "tool_call_id",
        "callId",
        "id",
    ]
    .iter()
    .find_map(|key| node.get(key)?.as_str().filter(|s| !s.trim().is_empty()));
    let status = match call.event_name.as_str() {
        "PreToolUse" => "pending",
        "PostToolUseFailure" => "fail",
        "PostToolUse" => command_status(node),
        _ => "unknown",
    };
    SessionEvent {
        sequence: 0,
        event: call.event_name.clone(),
        tool: values(REL_HOOK_EVENT)
            .next()
            .unwrap_or("unknown")
            .to_owned(),
        call_id: id.unwrap_or_default().to_owned(),
        paths: values(REL_HOOK_PATH)
            .map(|p| p.replace('\\', "/"))
            .collect(),
        commands: values(REL_HOOK_COMMAND).map(str::to_owned).collect(),
        status: status.to_owned(),
    }
}

// A literal event guard on every violation clause can rule out the entire law.
// Keep recording events even when this call cannot use the accumulated history.
fn can_use_history(program: &LawProgram, event: &str) -> bool {
    program.clauses.iter().any(|clause| {
        clause.head.predicate == "violation"
            && !clause.body.iter().any(|literal| {
                matches!(literal, Literal::Pos(atom) if atom.predicate == REL_HOOK_EVENT
                && matches!(atom.terms.first(), Some(Term::Str(required)) if required != event))
            })
    })
}

fn observes_event(program: &LawProgram, event: &str) -> bool {
    program.clauses.iter().flat_map(|c| &c.body).any(|literal| {
        matches!(literal, Literal::Pos(atom) | Literal::Neg(atom)
            if atom.predicate == REL_SESSION_EVENT
            && !matches!(atom.terms.get(2), Some(Term::Str(name)) if name != event))
    })
}

fn apply_session_lifecycle<'a>(
    workspace_root: &dyn Fn() -> &'a Path,
    session_id: &str,
    raw_json: &str,
    calls: &mut [ExtractedHookCall],
    workspace: &LoadedWorkspaceLaws,
) -> Result<(), String> {
    let mut ordered = false;
    let mut legacy = false;
    let mut inject_history = false;
    let mut need_git_diff = false;
    for l in &workspace.law_set.laws {
        let refs = l.program.edb_relations();
        need_git_diff |= refs.contains(REL_GIT_CHANGED_FILE) || refs.contains(REL_GIT_CHANGED_LINE);
        legacy |= refs.contains(REL_SESSION_EDITED) || refs.contains(REL_SESSION_TEST_RUN);
        if refs.contains(REL_SESSION_EVENT)
            || refs.contains(REL_SESSION_EVENT_PATH)
            || refs.contains(REL_SESSION_EVENT_COMMAND)
        {
            ordered = true;
            inject_history |= calls
                .iter()
                .any(|call| can_use_history(&l.program, &call.event_name));
        }
    }
    let mut observations = Vec::new();
    if ordered
        || calls.iter().any(|call| {
            call.event_name == "SessionStart"
                || (legacy
                    && matches!(
                        call.event_name.as_str(),
                        "PostToolUse" | "PostToolUseFailure"
                    ))
        })
    {
        let payload: serde_json::Value =
            serde_json::from_str(raw_json).map_err(|e| e.to_string())?;
        let batch = payload
            .get("toolCalls")
            .or_else(|| payload.get("tool_calls"))
            .and_then(|v| v.as_array());
        let batch_failed = batch.is_some() && command_status(&payload) == "fail";
        for (i, call) in calls.iter().enumerate() {
            let mut event = observation(call, batch.and_then(|b| b.get(i)).unwrap_or(&payload));
            if batch_failed && event.event == "PostToolUse" {
                event.status = "fail".to_owned();
            }
            // A payload without paths or commands can contribute only a session_event.
            // Keep it for variable, wildcard and negated uses as well as matching literals.
            let observe_event = ordered
                && (!event.paths.is_empty()
                    || !event.commands.is_empty()
                    || workspace
                        .law_set
                        .laws
                        .iter()
                        .any(|law| observes_event(&law.program, &event.event)));
            if observe_event
                || event.event == "SessionStart"
                || !event.commands.is_empty()
                || (is_edit_tool_name(&event.tool) && !event.paths.is_empty())
            {
                observations.push(event);
            }
        }
    }
    let session_entry = if observations.is_empty() {
        if legacy || inject_history {
            load_session_store_checked(workspace_root())?
                .sessions
                .remove(session_id)
        } else {
            None
        }
    } else {
        Some(observe_session(workspace_root(), session_id, |entry| {
            for event in observations {
                if event.event == "SessionStart" {
                    *entry = SessionEntry::default();
                }
                if event.event == "PostToolUse" && is_edit_tool_name(&event.tool) {
                    entry.edited_files.extend(event.paths.iter().cloned());
                }
                if matches!(event.event.as_str(), "PostToolUse" | "PostToolUseFailure") {
                    // Legacy session_test_run treats an unspecified PostToolUse outcome as ok.
                    let legacy = if event.status == "fail" { "fail" } else { "ok" };
                    for cmd in &event.commands {
                        entry.record_command(cmd, legacy);
                    }
                }
                if ordered {
                    entry.push_event(event)?;
                } else {
                    entry.events.clear();
                }
            }
            Ok(())
        })?)
    };

    for call in calls.iter_mut() {
        if let Some(entry) = &session_entry {
            if inject_history {
                for event in &entry.events {
                    event.emit(session_id, &mut call.db);
                }
            }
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
            extract_git_diff_facts_with_options(workspace_root(), None, &[], &mut call.db)
                .map_err(|err| err.to_string())?;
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

fn extract_payload_working_dir(raw_json: &str) -> Option<PathBuf> {
    let val = serde_json::from_str::<serde_json::Value>(raw_json).ok()?;
    for key in ["workingDirectory", "working_directory", "cwd"] {
        if let Some(s) = val.get(key).and_then(|v| v.as_str()) {
            let trimmed = s.trim();
            if !trimmed.is_empty() {
                return Some(PathBuf::from(trimmed));
            }
        }
    }
    for container_key in ["toolArgs", "tool_input", "arguments", "input"] {
        if let Some(container) = val.get(container_key) {
            if let Some(obj) = container.as_object() {
                if let Some(s) = obj.get("cwd").and_then(|v| v.as_str()) {
                    let trimmed = s.trim();
                    if !trimmed.is_empty() {
                        return Some(PathBuf::from(trimmed));
                    }
                }
            } else if let Some(raw_args) = container.as_str() {
                if let Ok(parsed) = serde_json::from_str::<serde_json::Value>(raw_args) {
                    if let Some(s) = parsed.get("cwd").and_then(|v| v.as_str()) {
                        let trimmed = s.trim();
                        if !trimmed.is_empty() {
                            return Some(PathBuf::from(trimmed));
                        }
                    }
                }
            }
        }
    }
    None
}

/// Resolves the target workspace root for a hook payload using its `workingDirectory`/`cwd`.
fn resolve_payload_workspace_root(raw_json: &str, fallback_cwd: &Path) -> PathBuf {
    let Some(candidate) = extract_payload_working_dir(raw_json) else {
        return fallback_cwd.to_path_buf();
    };
    let start_dir = if candidate.is_absolute() {
        candidate
    } else {
        fallback_cwd.join(candidate)
    };
    let existing_dir = if start_dir.is_dir() {
        start_dir
    } else if start_dir.is_file() {
        match start_dir.parent() {
            Some(p) if p.is_dir() => p.to_path_buf(),
            _ => return fallback_cwd.to_path_buf(),
        }
    } else {
        return fallback_cwd.to_path_buf();
    };

    for ancestor in existing_dir.ancestors() {
        if crate::session::has_worktree_marker(ancestor) {
            return ancestor.to_path_buf();
        }
    }
    existing_dir
}

fn build_hook_load_options(opts: &HookOpts, cwd: &Path) -> LoadOptions {
    LoadOptions {
        repo_root: cwd.to_path_buf(),
        config_path: None,
        hook_laws_dir: Some(cwd.join(&opts.policy_dir)),
        filter_laws: opts.laws.clone(),
    }
}

struct HookEvalRequest<'a> {
    workspace_root: &'a dyn Fn() -> &'a Path,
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
                        HookFormat::Copilot | HookFormat::Claude | HookFormat::Codex => {
                            write_host_error_denial(
                                req.format,
                                is_batch,
                                calls,
                                format!("Lawgiver hook law evaluation failed (fail-closed): {msg}"),
                                stdout,
                            )
                        }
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
                let call_denies: Vec<&Finding> = call_findings
                    .iter()
                    .filter(|f| effective_hook_decision(f) == HookDecision::Deny)
                    .collect();
                let call_asks: Vec<&Finding> = call_findings
                    .iter()
                    .filter(|f| effective_hook_decision(f) == HookDecision::Ask)
                    .collect();
                let call_warns: Vec<&Finding> = call_findings
                    .iter()
                    .filter(|f| effective_hook_decision(f) == HookDecision::Warn)
                    .collect();
                let dec = if !call_denies.is_empty() {
                    CallDecision {
                        permission_decision: "deny",
                        permission_decision_reason: Some(format_blocking_reasons(&call_denies)),
                        additional_context: format_additional_contexts(&call_denies, &call_warns),
                    }
                } else if !call_asks.is_empty() {
                    CallDecision {
                        permission_decision: "ask",
                        permission_decision_reason: Some(format_blocking_reasons(&call_asks)),
                        additional_context: format_additional_contexts(&call_asks, &call_warns),
                    }
                } else if !call_warns.is_empty() {
                    CallDecision {
                        permission_decision: "allow",
                        permission_decision_reason: None,
                        additional_context: format_warning_contexts(&call_warns),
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

    // Record shadow findings in the user's worktree log without blocking or prompting.
    let event_name = calls
        .first()
        .map(|c| c.event_name.as_str())
        .unwrap_or("PreToolUse");
    let shadow_findings: Vec<&Finding> = findings
        .iter()
        .filter(|f| f.severity == Severity::Shadow)
        .collect();
    if !shadow_findings.is_empty() {
        if let Err(err) = append_shadow_findings(
            (req.workspace_root)(),
            req.session_id,
            event_name,
            &shadow_findings,
        ) {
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
    let locked_law_ids: BTreeSet<&str> = req
        .workspace
        .law_set
        .laws
        .iter()
        .filter(|l| l.locked)
        .map(|l| l.program.id.as_str())
        .collect();
    let approved_by = if !actionable.is_empty() {
        consume_matching_approval(
            (req.workspace_root)(),
            &actionable,
            &locked_law_ids,
            &observed_cmds,
            &observed_paths,
        )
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
        if let Some(ref apr_id) = approved_by {
            let mut ctx_parts = vec![format!("Approved by scoped lawgiver approval `{apr_id}`.")];
            if let Some(warn_ctx) = format_warning_contexts(&warn_findings) {
                ctx_parts.push(warn_ctx);
            }
            ("allow", "allow", None, Some(ctx_parts.join("\n")), None)
        } else if !deny_findings.is_empty() {
            let mut seen_law_ids: BTreeSet<&str> = BTreeSet::new();
            let law_ids: Vec<_> = deny_findings
                .iter()
                .map(|f| f.law_id.as_str())
                .filter(|id| seen_law_ids.insert(id))
                .collect();
            let persist_started = Instant::now();
            let deny_counts = match record_denials((req.workspace_root)(), req.session_id, &law_ids)
            {
                Ok(counts) => counts,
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
            perf.record_phase("hook.persist_denials", persist_started.elapsed(), None);
            let mut escalated_notes: Vec<String> = Vec::new();
            for (law_id, deny_count) in law_ids.into_iter().zip(deny_counts) {
                if deny_count >= REPEAT_DENY_ESCALATION_THRESHOLD {
                    escalated_notes.push(format!(
                        "Repeated denial ({deny_count}x for `{law_id}` in this session): stop retrying this action, ask the user for guidance, or request a scoped approval via `lawgiver approve`."
                    ));
                }
            }
            let mut reason_text = format_blocking_reasons(&deny_findings);
            let mut ctx_text = format_additional_contexts(&deny_findings, &warn_findings);
            for note in escalated_notes {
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
                Some(format_permission_feedbacks(&deny_findings)),
            )
        } else if !ask_findings.is_empty() {
            (
                "ask",
                "ask",
                Some(format_blocking_reasons(&ask_findings)),
                format_additional_contexts(&ask_findings, &warn_findings),
                Some(format_permission_feedbacks(&ask_findings)),
            )
        } else if !warn_findings.is_empty() {
            (
                "warn",
                "allow",
                None,
                format_warning_contexts(&warn_findings),
                None,
            )
        } else {
            ("allow", "allow", None, None, None)
        };

    // Codex rejects `ask` for `PreToolUse` and then runs the command, so deny instead.
    // For `PermissionRequest`, Codex already prompts the user.
    let (decision, permission_decision, reason) = if req.format == HookFormat::Codex
        && decision == "ask"
        && event_name == "PreToolUse"
    {
        let note = "Codex hooks cannot ask for confirmation, so Lawgiver blocks this action. Ask the user. They can allow it with `lawgiver approve`.";
        let reason = reason.map_or_else(|| note.to_owned(), |text| format!("{text} {note}"));
        ("block", "deny", Some(reason))
    } else {
        (decision, permission_decision, reason)
    };

    if workspace.config.hooks.audit_log
        && (decision != "allow" || approved_by.is_some() || !findings.is_empty())
    {
        let tool_name = calls
            .first()
            .and_then(|c| {
                c.db.relation(REL_HOOK_EVENT)
                    .and_then(|rows| rows.iter().next())
                    .and_then(|row| row.get(1))
                    .and_then(|val| match val {
                        FactValue::Sym(sym) => Some(c.db.interner.resolve(*sym).to_owned()),
                        _ => None,
                    })
            })
            .unwrap_or_else(|| "unknown".into());
        let audit_entry = HookAuditEntry {
            session_id: req.session_id,
            repo_root: (req.workspace_root)(),
            event: event_name,
            tool: &tool_name,
            decision,
            approved_by: approved_by.as_deref(),
            findings: &findings,
            duration_ms: elapsed_ms(started),
        };
        let _ = append_hook_audit_entry(
            workspace.config.hooks.audit_log_path.as_deref(),
            &audit_entry,
        );
    }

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
        HookFormat::Claude | HookFormat::Codex => {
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
            } else if decision == "ask" && event_name != "PreToolUse" {
                // The action already ran, so there is nothing left to confirm.
                let _ = writeln!(stdout, "{{}}");
            } else {
                let claude_perm = match decision {
                    "block" => Some("deny"),
                    "ask" => Some("ask"),
                    _ => None,
                };
                let host = ClaudeEventEnvelope {
                    hook_specific_output: claude_event_output(
                        calls,
                        claude_perm,
                        reason,
                        additional_context,
                    ),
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

fn push_unique(items: &mut Vec<String>, candidate: String) {
    if !candidate.is_empty() && !items.iter().any(|existing| existing == &candidate) {
        items.push(candidate);
    }
}

fn format_blocking_reason(f: &Finding) -> String {
    match &f.fix {
        Some(fix) if !fix.is_empty() => format!("[{}] {} Fix: {}", f.law_id, f.message, fix),
        _ => format!("[{}] {}", f.law_id, f.message),
    }
}

fn format_blocking_reasons(findings: &[&Finding]) -> String {
    let mut parts = Vec::with_capacity(findings.len());
    for f in findings {
        push_unique(&mut parts, format_blocking_reason(f));
    }
    parts.join("\n")
}

fn format_additional_context(f: &Finding) -> Option<String> {
    f.context
        .as_deref()
        .filter(|s| !s.is_empty())
        .or_else(|| f.fix.as_deref().filter(|s| !s.is_empty()))
        .map(str::to_owned)
}

fn format_additional_contexts(primary: &[&Finding], extra_warnings: &[&Finding]) -> Option<String> {
    let mut parts = Vec::new();
    for f in primary {
        if let Some(ctx) = format_additional_context(f) {
            push_unique(&mut parts, ctx);
        }
    }
    for w in extra_warnings {
        push_unique(&mut parts, format_warning_entry(w));
    }
    if parts.is_empty() {
        None
    } else {
        Some(parts.join("\n"))
    }
}

fn format_warning_entry(f: &Finding) -> String {
    let base = format_blocking_reason(f);
    match f.context.as_deref().filter(|s| !s.is_empty()) {
        Some(ctx) if !base.contains(ctx) => format!("{base} {ctx}"),
        _ => base,
    }
}

fn format_warning_contexts(warnings: &[&Finding]) -> Option<String> {
    let mut parts = Vec::new();
    for w in warnings {
        push_unique(&mut parts, format_warning_entry(w));
    }
    if parts.is_empty() {
        None
    } else {
        Some(parts.join("\n"))
    }
}

fn format_permission_feedback(f: &Finding) -> String {
    match f.context.as_deref().filter(|s| !s.is_empty()) {
        Some(ctx) => format!("[{}] {} {}", f.law_id, f.message, ctx),
        None => format_blocking_reason(f),
    }
}

fn format_permission_feedbacks(findings: &[&Finding]) -> String {
    let mut parts = Vec::with_capacity(findings.len());
    for f in findings {
        push_unique(&mut parts, format_permission_feedback(f));
    }
    parts.join("\n")
}
