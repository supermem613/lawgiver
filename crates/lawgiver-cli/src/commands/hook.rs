use std::collections::BTreeMap;
use std::fs;
use std::io::{BufRead, BufReader, Read, Write};
use std::path::{Path, PathBuf};
use std::time::Instant;

use lawgiver_core::finding::{Finding, Severity};
use lawgiver_datalog::eval::{evaluate_law_with_cache, EvalCache};
use lawgiver_extract::hook::{extract_hook_calls, ExtractedHookCall};
use lawgiver_laws::dedup::deduplicate_findings;
use lawgiver_laws::loader::{load_workspace_laws, LoadOptions, LoadedWorkspaceLaws};
use serde::Serialize;

use crate::args::{GlobalOpts, HookFormat, HookOpts};
use crate::commands::{raw_to_finding, write_err};
use crate::envelope::elapsed_ms;
use crate::perf::{duration_ms, LawTiming, PerfCollector, PerfTrace};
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
    permission_decision: &'static str,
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

fn is_permission_request(is_batch: bool, calls: &[ExtractedHookCall]) -> bool {
    !is_batch
        && calls
            .first()
            .is_some_and(|c| c.event_name == "PermissionRequest")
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
        serde_json::to_string(&host)
            .unwrap_or_else(|_| "{\"permissionDecision\":\"deny\"}".into())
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
            permission_decision: "deny",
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
    match format {
        HookFormat::Claude => write_claude_error_denial(is_batch, calls, reason, stdout),
        _ => write_copilot_error_denial(is_batch, calls, reason, stdout),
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

    let (is_batch, calls) = match extract_hook_calls(&payload, None) {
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

    let mut eval_cache = EvalCache::new();
    let req = HookEvalRequest {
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
        let (is_batch, calls) = match extract_hook_calls(trimmed, None) {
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

        let req = HookEvalRequest {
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

fn load_hook_laws(opts: &HookOpts, cwd: &Path) -> Result<LoadedWorkspaceLaws, String> {
    let load_opts = LoadOptions {
        repo_root: cwd.to_path_buf(),
        config_path: opts.config.as_deref().map(|p| {
            let pb = PathBuf::from(p);
            if pb.is_absolute() { pb } else { cwd.join(pb) }
        }),
        user_dir: None,
        include_user_laws: !opts.no_user_laws,
        filter_laws: opts.laws.clone(),
    };
    load_workspace_laws(&load_opts).map_err(|e| e.to_string())
}

struct HookEvalRequest<'a> {
    is_batch: bool,
    calls: &'a [ExtractedHookCall],
    workspace: &'a LoadedWorkspaceLaws,
    format: HookFormat,
    started: Instant,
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
                let blocking = call_findings.iter().find(|f| f.severity == Severity::Error);
                let dec = match blocking {
                    Some(f) => CallDecision {
                        permission_decision: "deny",
                        permission_decision_reason: Some(format_blocking_reason(f)),
                        additional_context: format_additional_context(f),
                    },
                    None => CallDecision {
                        permission_decision: "allow",
                        permission_decision_reason: None,
                        additional_context: None,
                    },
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

    let blocking = findings.iter().find(|f| f.severity == Severity::Error);
    let (decision, permission_decision, reason, additional_context, permission_feedback) =
        match blocking {
            Some(f) => (
                "block",
                "deny",
                Some(format_blocking_reason(f)),
                format_additional_context(f),
                Some(format_permission_feedback(f)),
            ),
            None => ("allow", "allow", None, None, None),
        };

    match req.format {
        HookFormat::Copilot => {
            // Copilot CLI host protocol expects exit 0 and compact JSON on stdout:
            // - PermissionRequest: `{"kind":"no-result"}` or `{"kind":"reject","feedback":"..."}`
            // - Batched PreToolUse: `{ "<deniedCallId>": "<reason>" }` (`{}` if all allowed)
            // - Single PreToolUse: `{"permissionDecision":"allow"}` or
            //   `{"permissionDecision":"deny","permissionDecisionReason":"...","additionalContext":"..."}`
            if is_permission_request(is_batch, calls) {
                let host = match permission_feedback {
                    Some(fb) => PermissionDecision {
                        kind: "reject",
                        feedback: Some(fb),
                    },
                    None => PermissionDecision {
                        kind: "no-result",
                        feedback: None,
                    },
                };
                let _ = writeln!(
                    stdout,
                    "{}",
                    serde_json::to_string(&host)
                        .unwrap_or_else(|_| "{\"kind\":\"reject\"}".into())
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
            // On allow, emit `{}` rather than forcing `permissionDecision: "allow"` so normal
            // host permission prompts are never bypassed.
            if decision == "allow" {
                let _ = writeln!(stdout, "{{}}");
            } else if is_permission_request(is_batch, calls) {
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
                let host = ClaudePreToolEnvelope {
                    hook_specific_output: ClaudePreToolOutput {
                        hook_event_name: "PreToolUse",
                        permission_decision: "deny",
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
