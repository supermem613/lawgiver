use std::collections::BTreeSet;
use std::fs;
use std::io::Read;
use std::path::Path;

use lawgiver_core::facts::{
    FactDatabase, FactValue, RawFact, RawValue, RelationDomain, REL_HOOK_ARG, REL_HOOK_COMMAND,
    REL_HOOK_EVENT, REL_HOOK_PATH, REL_HOOK_TARGET_DIR, REL_POWERSHELL_ARG, REL_POWERSHELL_COMMAND,
    REL_SESSION_EDITED, REL_SESSION_EVENT, REL_SESSION_EVENT_COMMAND, REL_SESSION_EVENT_PATH,
    REL_SESSION_TEST_RUN, REL_SHELL_ARG, REL_SHELL_CMD, REL_SHELL_IO, REL_SHELL_OPAQUE,
    REL_SHELL_TARGET_DIR,
};
use lawgiver_core::CoreError;
use serde_json::Value;

use crate::shell::{
    extract_shell_facts_with_dirs, extract_structured_exec_facts, is_abs_path, join_lexical,
    normalize_lexical_path, resolve_candidate_dir,
};
use crate::ExtractorInfo;

mod powershell;

pub const HOOK_EXTRACTOR_ID: &str = "hook-copilot";

// Caps for recursive JSON flattening and `{ "file": "<path>" }` argument inspection.
// Typical MCP/hook payloads have < 30 nested fields and < 20 KiB PR/work-item descriptions;
// 256 fields, depth 8, and 256 KiB leave >10x headroom while bounding hook latency.
const MAX_JSON_FLATTEN_DEPTH: usize = 8;
const MAX_JSON_FLATTEN_FIELDS: usize = 256;
const MAX_HOOK_FILE_ARG_BYTES: usize = 262_144;

pub fn hook_extractor_info() -> ExtractorInfo {
    ExtractorInfo {
        id: HOOK_EXTRACTOR_ID.into(),
        domain: RelationDomain::Hook,
        language: "hook".into(),
        version: "7".into(),
        extensions: Vec::new(),
        emits: vec![
            REL_HOOK_EVENT.into(),
            REL_HOOK_COMMAND.into(),
            REL_HOOK_PATH.into(),
            REL_HOOK_ARG.into(),
            REL_HOOK_TARGET_DIR.into(),
            REL_POWERSHELL_COMMAND.into(),
            REL_POWERSHELL_ARG.into(),
            REL_SHELL_CMD.into(),
            REL_SHELL_ARG.into(),
            REL_SHELL_IO.into(),
            REL_SHELL_OPAQUE.into(),
            REL_SHELL_TARGET_DIR.into(),
            REL_SESSION_EDITED.into(),
            REL_SESSION_TEST_RUN.into(),
            REL_SESSION_EVENT.into(),
            REL_SESSION_EVENT_PATH.into(),
            REL_SESSION_EVENT_COMMAND.into(),
        ],
        external: false,
    }
}

/// An ordered observation supplied by the session store, not by the raw tool payload.
#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SessionEvent {
    pub sequence: i64,
    pub event: String,
    pub tool: String,
    pub call_id: String,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub paths: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub commands: Vec<String>,
    pub status: String,
}

impl SessionEvent {
    pub fn emit(&self, session: &str, db: &mut FactDatabase) {
        let sid = FactValue::Sym(db.interner.intern(session));
        let seq = FactValue::Int(self.sequence);
        let event = FactValue::Sym(db.interner.intern(&self.event));
        let tool = FactValue::Sym(db.interner.intern(&self.tool));
        let id = FactValue::Sym(db.interner.intern(&self.call_id));
        db.insert_tuple(REL_SESSION_EVENT, vec![sid, seq, event, tool, id]);
        for path in &self.paths {
            let path = FactValue::Sym(db.interner.intern(path));
            db.insert_tuple(REL_SESSION_EVENT_PATH, vec![sid, seq, path]);
        }
        for command in &self.commands {
            let cmd = FactValue::Sym(db.interner.intern(command));
            let status = FactValue::Sym(db.interner.intern(&self.status));
            db.insert_tuple(REL_SESSION_EVENT_COMMAND, vec![sid, seq, cmd, status]);
        }
    }
}

/// One extracted tool call from a Copilot CLI hook payload (preserving optional batch `id`).
pub struct ExtractedHookCall {
    pub id: Option<String>,
    pub event_name: String,
    pub db: FactDatabase,
}

/// Extracts a single or batched Copilot CLI hook JSON payload into one `ExtractedHookCall`
/// per tool call, preserving call IDs so batch callers can receive per-call decisions.
pub fn extract_hook_calls(
    raw_json: &str,
    event_override: Option<&str>,
) -> Result<(bool, Vec<ExtractedHookCall>), CoreError> {
    extract_hook_calls_with_base(raw_json, event_override, None)
}

/// Same as `extract_hook_calls`, with an optional base directory used to resolve relative
/// `workingDirectory` values (for example during isolated `lawgiver test` runs).
pub fn extract_hook_calls_with_base(
    raw_json: &str,
    event_override: Option<&str>,
    base_dir_override: Option<&Path>,
) -> Result<(bool, Vec<ExtractedHookCall>), CoreError> {
    let parsed: Value = serde_json::from_str(raw_json).map_err(|err| CoreError::Extract {
        path: "<hook-stdin>".into(),
        message: format!("invalid hook JSON payload: {err}"),
    })?;

    let event_name = resolve_event_name(&parsed, event_override);
    let root_working_dir = first_str(&parsed, &["workingDirectory", "working_directory", "cwd"]);

    if let Some(calls) = parsed
        .get("toolCalls")
        .or_else(|| parsed.get("tool_calls"))
        .and_then(Value::as_array)
    {
        let mut out = Vec::with_capacity(calls.len());
        for (idx, call) in calls.iter().enumerate() {
            let id = first_str(call, &["id", "toolCallId", "tool_call_id", "callId"])
                .unwrap_or_else(|| idx.to_string());
            let mut db = FactDatabase::new();
            extract_single_tool_call(
                &event_name,
                call,
                root_working_dir.as_deref(),
                base_dir_override,
                &mut db,
            );
            out.push(ExtractedHookCall {
                id: Some(id),
                event_name: event_name.clone(),
                db,
            });
        }
        return Ok((true, out));
    }

    let id = first_str(&parsed, &["id", "toolCallId", "tool_call_id", "callId"]);
    let mut db = FactDatabase::new();
    extract_single_tool_call(
        &event_name,
        &parsed,
        root_working_dir.as_deref(),
        base_dir_override,
        &mut db,
    );
    Ok((false, vec![ExtractedHookCall { id, event_name, db }]))
}

/// Extracts canonical Copilot CLI / agent hook JSON payloads into a single merged `FactDatabase`.
pub fn extract_hook_payload(
    raw_json: &str,
    event_override: Option<&str>,
) -> Result<FactDatabase, CoreError> {
    extract_hook_payload_with_base(raw_json, event_override, None)
}

/// Same as `extract_hook_payload`, with an optional base directory for relative `workingDirectory`.
pub fn extract_hook_payload_with_base(
    raw_json: &str,
    event_override: Option<&str>,
    base_dir_override: Option<&Path>,
) -> Result<FactDatabase, CoreError> {
    let parsed: Value = serde_json::from_str(raw_json).map_err(|err| CoreError::Extract {
        path: "<hook-stdin>".into(),
        message: format!("invalid hook JSON payload: {err}"),
    })?;

    let event_name = resolve_event_name(&parsed, event_override);
    let root_working_dir = first_str(&parsed, &["workingDirectory", "working_directory", "cwd"]);
    let mut db = FactDatabase::new();

    if let Some(calls) = parsed
        .get("toolCalls")
        .or_else(|| parsed.get("tool_calls"))
        .and_then(Value::as_array)
    {
        for call in calls {
            extract_single_tool_call(
                &event_name,
                call,
                root_working_dir.as_deref(),
                base_dir_override,
                &mut db,
            );
        }
    } else {
        extract_single_tool_call(
            &event_name,
            &parsed,
            root_working_dir.as_deref(),
            base_dir_override,
            &mut db,
        );
    }

    Ok(db)
}

fn normalize_event_name(raw: &str) -> String {
    match raw.trim() {
        "preToolUse" | "pre_tool_use" | "PreToolUse" => "PreToolUse".into(),
        "postToolUse" | "post_tool_use" | "PostToolUse" => "PostToolUse".into(),
        "postToolUseFailure" | "post_tool_use_failure" | "PostToolUseFailure" => {
            "PostToolUseFailure".into()
        }
        "permissionRequest" | "permission_request" | "PermissionRequest" => {
            "PermissionRequest".into()
        }
        "sessionStart" | "session_start" | "SessionStart" => "SessionStart".into(),
        "agentStop" | "agent_stop" | "stop" | "Stop" => "Stop".into(),
        other => other.to_owned(),
    }
}

fn resolve_event_name(parsed: &Value, event_override: Option<&str>) -> String {
    if let Some(ev) = event_override {
        return normalize_event_name(ev);
    }
    if let Some(ev) = first_str(parsed, &["hook_event_name", "hookEventName", "event"]) {
        return normalize_event_name(&ev);
    }
    let has_tool = first_str(parsed, &["tool_name", "toolName"]).is_some();
    if !has_tool
        && (parsed.get("fullCommandText").is_some()
            || parsed.get("full_command_text").is_some()
            || parsed.get("possiblePaths").is_some()
            || parsed.get("possible_paths").is_some())
    {
        return "PermissionRequest".into();
    }
    "PreToolUse".into()
}

fn extract_single_tool_call(
    event_name: &str,
    node: &Value,
    root_working_dir: Option<&str>,
    base_dir_override: Option<&Path>,
    db: &mut FactDatabase,
) {
    let tool_name = first_str(node, &["tool_name", "toolName", "tool", "name", "kind"])
        .unwrap_or_else(|| "unknown".into());

    db.insert_raw(&RawFact::new(
        REL_HOOK_EVENT,
        vec![RawValue::str(event_name), RawValue::str(&tool_name)],
    ));

    let session_id = first_str(
        node,
        &[
            "session_id",
            "sessionId",
            "conversation_id",
            "conversationId",
        ],
    )
    .unwrap_or_else(|| "default".into());
    if let Some(arr) = node
        .get("session_edited")
        .or_else(|| node.get("sessionEdited"))
        .and_then(Value::as_array)
    {
        for item in arr {
            if let Some(path) = item.as_str() {
                db.insert_raw(&RawFact::new(
                    REL_SESSION_EDITED,
                    vec![
                        RawValue::str(&session_id),
                        RawValue::str(path.replace('\\', "/")),
                    ],
                ));
            }
        }
    }
    if let Some(arr) = node
        .get("session_test_run")
        .or_else(|| node.get("sessionTestRun"))
        .and_then(Value::as_array)
    {
        for item in arr {
            if let Some(obj) = item.as_object() {
                let cmd = obj
                    .get("command")
                    .and_then(Value::as_str)
                    .unwrap_or_default();
                let status = obj.get("status").and_then(Value::as_str).unwrap_or("ok");
                if !cmd.is_empty() {
                    db.insert_raw(&RawFact::new(
                        REL_SESSION_TEST_RUN,
                        vec![
                            RawValue::str(&session_id),
                            RawValue::str(cmd),
                            RawValue::str(status),
                        ],
                    ));
                }
            }
        }
    }

    let raw_input = node
        .get("tool_input")
        .or_else(|| node.get("toolInput"))
        .or_else(|| node.get("toolArgs"))
        .or_else(|| node.get("tool_args"))
        .or_else(|| node.get("input"))
        .or_else(|| node.get("args"))
        .or_else(|| node.get("arguments"));

    let has_nested_input = raw_input.is_some();

    // Copilot CLI commonly passes `toolArgs` as a JSON-encoded string; decode it when possible.
    let decoded_owned: Option<Value> = raw_input
        .and_then(Value::as_str)
        .and_then(|s| serde_json::from_str::<Value>(s).ok());
    let input_obj: &Value = decoded_owned.as_ref().or(raw_input).unwrap_or(node);

    let cmd = first_str(
        input_obj,
        &[
            "command",
            "cmd",
            "script",
            "fullCommandText",
            "full_command_text",
        ],
    )
    .or_else(|| first_str(node, &["fullCommandText", "full_command_text"]));

    let possible_paths = collect_possible_paths(node, input_obj);
    for p in &possible_paths {
        db.insert_raw(&RawFact::new(
            REL_HOOK_PATH,
            vec![
                RawValue::str(&tool_name),
                RawValue::str(p.replace('\\', "/")),
            ],
        ));
    }

    let base_dir = resolve_outer_base_dir(event_name, node, root_working_dir, base_dir_override);
    let effective_base_dir =
        resolve_effective_tool_dir(has_nested_input, input_obj, base_dir.as_deref());
    let file_base_dir = effective_base_dir
        .as_deref()
        .or_else(|| base_dir_override.and_then(Path::to_str));
    let fallback_dirs: Vec<String> = possible_paths
        .iter()
        .filter_map(|p| resolve_candidate_dir(base_dir.as_deref(), p))
        .collect();

    let mut decoded_structured_exec: Option<(&str, Vec<String>)> = None;
    if let Some(ref c) = cmd {
        db.insert_raw(&RawFact::new(
            REL_HOOK_COMMAND,
            vec![RawValue::str(&tool_name), RawValue::str(c)],
        ));
        powershell::extract_powershell_facts(&tool_name, c, db);
        extract_shell_facts_with_dirs(
            &tool_name,
            c,
            effective_base_dir.as_deref(),
            &fallback_dirs,
            db,
        );
    } else if let Some(exec_tool) = input_obj.get("tool").and_then(Value::as_str) {
        if !exec_tool.trim().is_empty() {
            let exec_args =
                extract_structured_exec_args(&tool_name, input_obj.get("args"), file_base_dir, db);
            extract_structured_exec_facts(
                &tool_name,
                exec_tool,
                &exec_args,
                effective_base_dir.as_deref(),
                &fallback_dirs,
                db,
            );
            powershell::extract_powershell_structured_facts(&tool_name, exec_tool, &exec_args, db);
            decoded_structured_exec = Some((exec_tool, exec_args));
        }
    }

    for key in ["path", "file_path", "filePath", "target"] {
        if let Some(val) = input_obj.get(key).and_then(Value::as_str) {
            db.insert_raw(&RawFact::new(
                REL_HOOK_PATH,
                vec![
                    RawValue::str(&tool_name),
                    RawValue::str(val.replace('\\', "/")),
                ],
            ));
        }
    }

    if let Some(map) = input_obj.as_object() {
        let mut flattened_count = 0usize;
        for (k, v) in map {
            let rendered = match v {
                Value::String(s) => s.clone(),
                Value::Number(n) => n.to_string(),
                Value::Bool(b) => b.to_string(),
                other => other.to_string(),
            };
            db.insert_raw(&RawFact::new(
                REL_HOOK_ARG,
                vec![
                    RawValue::str(&tool_name),
                    RawValue::str(k),
                    RawValue::str(rendered),
                ],
            ));
            if matches!(v, Value::Object(_) | Value::Array(_)) {
                emit_flattened_json_args(
                    &tool_name,
                    k,
                    v,
                    0,
                    file_base_dir,
                    &mut flattened_count,
                    db,
                );
            }
        }
    }

    if has_nested_input {
        if let Some(kind) = node.get("kind").and_then(Value::as_str) {
            if input_obj.get("kind").is_none() {
                db.insert_raw(&RawFact::new(
                    REL_HOOK_ARG,
                    vec![
                        RawValue::str(&tool_name),
                        RawValue::str("kind"),
                        RawValue::str(kind),
                    ],
                ));
            }
        }
    }

    let target_dirs = collect_target_dirs(&TargetDirInput {
        event_name,
        node,
        input_obj,
        has_nested_input,
        root_working_dir,
        base_dir_override,
        cmd: cmd.as_deref(),
        structured_exec: decoded_structured_exec
            .as_ref()
            .map(|(tool, args)| (*tool, args.as_slice())),
        possible_paths: &possible_paths,
    });
    for dir in target_dirs {
        db.insert_raw(&RawFact::new(
            REL_HOOK_TARGET_DIR,
            vec![RawValue::str(&tool_name), RawValue::str(dir)],
        ));
    }
}

fn resolve_outer_base_dir(
    event_name: &str,
    node: &Value,
    root_working_dir: Option<&str>,
    base_dir_override: Option<&Path>,
) -> Option<String> {
    let raw_base = first_str(node, &["workingDirectory", "working_directory", "cwd"])
        .or_else(|| root_working_dir.map(str::to_owned));

    match raw_base {
        Some(raw) if !raw.trim().is_empty() => {
            let trimmed = raw.trim();
            if is_abs_path(trimmed) {
                Some(normalize_lexical_path(trimmed))
            } else if let Some(override_root) = base_dir_override {
                let joined = join_lexical(&override_root.to_string_lossy(), trimmed);
                Some(normalize_lexical_path(&joined))
            } else {
                Some(normalize_lexical_path(trimmed))
            }
        }
        _ => {
            if event_name != "PermissionRequest" {
                base_dir_override.map(|p| normalize_lexical_path(&p.to_string_lossy()))
            } else {
                None
            }
        }
    }
}

fn resolve_effective_tool_dir(
    has_nested_input: bool,
    input_obj: &Value,
    base_dir: Option<&str>,
) -> Option<String> {
    if has_nested_input {
        if let Some(tool_cwd) =
            first_str(input_obj, &["cwd", "workingDirectory", "working_directory"])
        {
            if let Some(resolved) = resolve_candidate_dir(base_dir, &tool_cwd) {
                return Some(resolved);
            }
        }
    }
    base_dir.map(str::to_owned)
}

fn extract_structured_exec_args(
    tool_name: &str,
    args_val: Option<&Value>,
    effective_base_dir: Option<&str>,
    db: &mut FactDatabase,
) -> Vec<String> {
    let Some(val) = args_val else {
        return Vec::new();
    };
    match val {
        Value::String(s) => vec![s.clone()],
        Value::Object(map) => {
            if let Some(file_path) = map.get("file").and_then(Value::as_str) {
                if let Some(content) =
                    read_bounded_file_arg(tool_name, file_path, effective_base_dir, db)
                {
                    return vec![content];
                }
            }
            Vec::new()
        }
        Value::Array(items) => {
            let mut out = Vec::with_capacity(items.len());
            for item in items {
                match item {
                    Value::String(s) => out.push(s.clone()),
                    Value::Number(n) => out.push(n.to_string()),
                    Value::Bool(b) => out.push(b.to_string()),
                    Value::Object(map) => {
                        if let Some(file_path) = map.get("file").and_then(Value::as_str) {
                            if let Some(content) =
                                read_bounded_file_arg(tool_name, file_path, effective_base_dir, db)
                            {
                                out.push(content);
                            } else {
                                out.push(file_path.to_owned());
                            }
                        }
                    }
                    _ => {}
                }
            }
            out
        }
        _ => Vec::new(),
    }
}

fn emit_flattened_json_args(
    tool_name: &str,
    prefix: &str,
    val: &Value,
    depth: usize,
    effective_base_dir: Option<&str>,
    count: &mut usize,
    db: &mut FactDatabase,
) {
    if depth >= MAX_JSON_FLATTEN_DEPTH || *count >= MAX_JSON_FLATTEN_FIELDS {
        return;
    }
    match val {
        Value::Object(map) => {
            // Inspect `{ "file": "<path>" }` references (for example `atrium-run` file-backed args/stdin).
            if map.len() == 1 {
                if let Some(file_path) = map.get("file").and_then(Value::as_str) {
                    let norm_path = file_path.replace('\\', "/");
                    db.insert_raw(&RawFact::new(
                        REL_HOOK_PATH,
                        vec![RawValue::str(tool_name), RawValue::str(&norm_path)],
                    ));
                    if let Some(content) =
                        read_bounded_file_arg(tool_name, file_path, effective_base_dir, db)
                    {
                        *count += 1;
                        db.insert_raw(&RawFact::new(
                            REL_HOOK_ARG,
                            vec![
                                RawValue::str(tool_name),
                                RawValue::str(format!("{prefix}.@file_content")),
                                RawValue::str(content),
                            ],
                        ));
                    }
                }
            }
            for (k, child) in map {
                if *count >= MAX_JSON_FLATTEN_FIELDS {
                    break;
                }
                let next_key = format!("{prefix}.{k}");
                match child {
                    Value::String(s) => {
                        *count += 1;
                        db.insert_raw(&RawFact::new(
                            REL_HOOK_ARG,
                            vec![
                                RawValue::str(tool_name),
                                RawValue::str(&next_key),
                                RawValue::str(s),
                            ],
                        ));
                    }
                    Value::Number(n) => {
                        *count += 1;
                        db.insert_raw(&RawFact::new(
                            REL_HOOK_ARG,
                            vec![
                                RawValue::str(tool_name),
                                RawValue::str(&next_key),
                                RawValue::str(n.to_string()),
                            ],
                        ));
                    }
                    Value::Bool(b) => {
                        *count += 1;
                        db.insert_raw(&RawFact::new(
                            REL_HOOK_ARG,
                            vec![
                                RawValue::str(tool_name),
                                RawValue::str(&next_key),
                                RawValue::str(b.to_string()),
                            ],
                        ));
                    }
                    Value::Object(_) | Value::Array(_) => {
                        emit_flattened_json_args(
                            tool_name,
                            &next_key,
                            child,
                            depth + 1,
                            effective_base_dir,
                            count,
                            db,
                        );
                    }
                    Value::Null => {}
                }
            }
        }
        Value::Array(items) => {
            for (idx, child) in items.iter().enumerate() {
                if *count >= MAX_JSON_FLATTEN_FIELDS {
                    break;
                }
                let next_key = format!("{prefix}[{idx}]");
                match child {
                    Value::String(s) => {
                        *count += 1;
                        db.insert_raw(&RawFact::new(
                            REL_HOOK_ARG,
                            vec![
                                RawValue::str(tool_name),
                                RawValue::str(&next_key),
                                RawValue::str(s),
                            ],
                        ));
                    }
                    Value::Number(n) => {
                        *count += 1;
                        db.insert_raw(&RawFact::new(
                            REL_HOOK_ARG,
                            vec![
                                RawValue::str(tool_name),
                                RawValue::str(&next_key),
                                RawValue::str(n.to_string()),
                            ],
                        ));
                    }
                    Value::Bool(b) => {
                        *count += 1;
                        db.insert_raw(&RawFact::new(
                            REL_HOOK_ARG,
                            vec![
                                RawValue::str(tool_name),
                                RawValue::str(&next_key),
                                RawValue::str(b.to_string()),
                            ],
                        ));
                    }
                    Value::Object(_) | Value::Array(_) => {
                        emit_flattened_json_args(
                            tool_name,
                            &next_key,
                            child,
                            depth + 1,
                            effective_base_dir,
                            count,
                            db,
                        );
                    }
                    Value::Null => {}
                }
            }
        }
        _ => {}
    }
}

fn read_bounded_file_arg(
    tool_name: &str,
    raw_path: &str,
    effective_base_dir: Option<&str>,
    db: &mut FactDatabase,
) -> Option<String> {
    let resolved = resolve_candidate_dir(effective_base_dir, raw_path)
        .unwrap_or_else(|| raw_path.trim().to_owned());
    let file_path = Path::new(&resolved);
    let mut file = fs::File::open(file_path).ok()?;
    let mut buf = Vec::new();
    let mut limited = (&mut file).take((MAX_HOOK_FILE_ARG_BYTES + 1) as u64);
    if limited.read_to_end(&mut buf).is_err() {
        return None;
    }
    let truncated = buf.len() > MAX_HOOK_FILE_ARG_BYTES;
    if truncated {
        buf.truncate(MAX_HOOK_FILE_ARG_BYTES);
        db.insert_raw(&RawFact::new(
            REL_SHELL_OPAQUE,
            vec![
                RawValue::str(tool_name),
                RawValue::str("file_arg_truncated"),
                RawValue::str(&resolved),
            ],
        ));
    }
    Some(String::from_utf8_lossy(&buf).into_owned())
}

struct TargetDirInput<'a> {
    event_name: &'a str,
    node: &'a Value,
    input_obj: &'a Value,
    has_nested_input: bool,
    root_working_dir: Option<&'a str>,
    base_dir_override: Option<&'a Path>,
    cmd: Option<&'a str>,
    structured_exec: Option<(&'a str, &'a [String])>,
    possible_paths: &'a [String],
}

fn collect_possible_paths(node: &Value, input_obj: &Value) -> Vec<String> {
    let mut out = Vec::new();
    for source in [node, input_obj] {
        for key in ["possiblePaths", "possible_paths"] {
            if let Some(arr) = source.get(key).and_then(Value::as_array) {
                for item in arr {
                    if let Some(s) = item.as_str() {
                        let trimmed = s.trim();
                        if !trimmed.is_empty() && !out.iter().any(|existing| existing == trimmed) {
                            out.push(trimmed.to_owned());
                        }
                    }
                }
            }
        }
    }
    out
}

fn collect_target_dirs(ctx: &TargetDirInput<'_>) -> BTreeSet<String> {
    let mut dirs = BTreeSet::new();

    let raw_base = first_str(ctx.node, &["workingDirectory", "working_directory", "cwd"])
        .or_else(|| ctx.root_working_dir.map(str::to_owned));

    let base_dir: Option<String> = match raw_base {
        Some(raw) if !raw.trim().is_empty() => {
            let trimmed = raw.trim();
            if is_abs_path(trimmed) {
                Some(normalize_lexical_path(trimmed))
            } else if let Some(override_root) = ctx.base_dir_override {
                let joined = join_lexical(&override_root.to_string_lossy(), trimmed);
                Some(normalize_lexical_path(&joined))
            } else {
                Some(normalize_lexical_path(trimmed))
            }
        }
        _ => {
            if ctx.event_name != "PermissionRequest" {
                ctx.base_dir_override
                    .map(|p| normalize_lexical_path(&p.to_string_lossy()))
            } else {
                None
            }
        }
    };

    // An explicit tool-level `cwd` / `workingDirectory` (for example `atrium-run` or a shell tool
    // with `cwd`) overrides the outer session working directory as the effective base for both
    // shell command analysis and structured-exec `-C` analysis.
    let mut effective_base = base_dir.clone();
    if ctx.has_nested_input {
        if let Some(tool_cwd) = first_str(
            ctx.input_obj,
            &["cwd", "workingDirectory", "working_directory"],
        ) {
            if let Some(resolved) = resolve_candidate_dir(base_dir.as_deref(), &tool_cwd) {
                effective_base = Some(resolved);
            }
        }
    }

    if let Some(command) = ctx.cmd {
        crate::shell::collect_shell_target_dirs(command, effective_base.as_deref(), &mut dirs);
    } else if let Some((exec_tool, exec_args)) = ctx.structured_exec {
        if let Some(dir) = crate::shell::resolve_structured_exec_target_dir(
            exec_tool,
            exec_args,
            effective_base.as_deref(),
        ) {
            dirs.insert(dir);
            return dirs;
        }
    } else if let Some(ref base) = effective_base {
        dirs.insert(base.clone());
    }

    for p in ctx.possible_paths {
        if let Some(resolved) = resolve_candidate_dir(base_dir.as_deref(), p) {
            dirs.insert(resolved);
        }
    }

    dirs
}

fn first_str(value: &Value, keys: &[&str]) -> Option<String> {
    for key in keys {
        if let Some(s) = value.get(*key).and_then(Value::as_str) {
            return Some(s.to_owned());
        }
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    fn powershell_commands(db: &FactDatabase) -> Vec<(String, i64, String, String)> {
        let Some(rows) = db.relation(REL_POWERSHELL_COMMAND) else {
            return Vec::new();
        };
        rows.iter()
            .filter_map(|row| match (&row[0], &row[1], &row[2], &row[3]) {
                (
                    lawgiver_core::facts::FactValue::Sym(tool),
                    lawgiver_core::facts::FactValue::Int(segment),
                    lawgiver_core::facts::FactValue::Sym(executable),
                    lawgiver_core::facts::FactValue::Sym(status),
                ) => Some((
                    db.interner.resolve(*tool).to_owned(),
                    *segment,
                    db.interner.resolve(*executable).to_owned(),
                    db.interner.resolve(*status).to_owned(),
                )),
                _ => None,
            })
            .collect()
    }

    fn powershell_args(db: &FactDatabase) -> Vec<(String, i64, i64, String, String)> {
        let Some(rows) = db.relation(REL_POWERSHELL_ARG) else {
            return Vec::new();
        };
        rows.iter()
            .filter_map(|row| match (&row[0], &row[1], &row[2], &row[3], &row[4]) {
                (
                    lawgiver_core::facts::FactValue::Sym(tool),
                    lawgiver_core::facts::FactValue::Int(segment),
                    lawgiver_core::facts::FactValue::Int(index),
                    lawgiver_core::facts::FactValue::Sym(kind),
                    lawgiver_core::facts::FactValue::Sym(value),
                ) => Some((
                    db.interner.resolve(*tool).to_owned(),
                    *segment,
                    *index,
                    db.interner.resolve(*kind).to_owned(),
                    db.interner.resolve(*value).to_owned(),
                )),
                _ => None,
            })
            .collect()
    }

    #[test]
    fn powershell_command_static_named_parameters_and_targets() {
        let payload = r#"{
            "hookEventName": "PreToolUse",
            "toolName": "powershell",
            "toolArgs": {
                "command": "Get-ChildItem C:\\Repo -Recurse -Filter *.txt -Path \"D:\\Repo With Space\""
            }
        }"#;
        let db = extract_hook_payload(payload, None).expect("extract powershell");

        assert_eq!(
            powershell_commands(&db),
            vec![(
                "powershell".into(),
                0,
                "get-childitem".into(),
                "static".into()
            )]
        );
        assert_eq!(
            powershell_args(&db),
            vec![
                ("powershell".into(), 0, 0, "value".into(), "C:\\Repo".into()),
                (
                    "powershell".into(),
                    0,
                    1,
                    "parameter".into(),
                    "recurse".into()
                ),
                (
                    "powershell".into(),
                    0,
                    2,
                    "parameter".into(),
                    "filter".into()
                ),
                ("powershell".into(), 0, 3, "value".into(), "*.txt".into()),
                ("powershell".into(), 0, 4, "parameter".into(), "path".into()),
                (
                    "powershell".into(),
                    0,
                    5,
                    "value".into(),
                    "D:\\Repo With Space".into()
                ),
            ]
        );
    }

    #[test]
    fn powershell_command_colon_parameters_pipes_and_shell_fast_path() {
        let payload = r#"{
            "hookEventName": "PreToolUse",
            "toolName": "pwsh",
            "toolArgs": {
                "command": "Get-Process -Name:pwsh -Id 42 | Where-Object -Property:Name -eq pwsh"
            }
        }"#;
        let db = extract_hook_payload(payload, None).expect("extract pwsh");
        assert_eq!(
            powershell_commands(&db),
            vec![
                ("pwsh".into(), 0, "get-process".into(), "static".into()),
                ("pwsh".into(), 1, "where-object".into(), "static".into()),
            ]
        );
        assert_eq!(
            powershell_args(&db),
            vec![
                ("pwsh".into(), 0, 0, "parameter".into(), "name".into()),
                ("pwsh".into(), 0, 1, "value".into(), "pwsh".into()),
                ("pwsh".into(), 0, 2, "parameter".into(), "id".into()),
                ("pwsh".into(), 0, 3, "value".into(), "42".into()),
                ("pwsh".into(), 1, 0, "parameter".into(), "property".into()),
                ("pwsh".into(), 1, 1, "value".into(), "Name".into()),
                ("pwsh".into(), 1, 2, "parameter".into(), "eq".into()),
                ("pwsh".into(), 1, 3, "value".into(), "pwsh".into()),
            ]
        );

        let bash = r#"{"toolName":"bash","toolArgs":{"command":"git status"}}"#;
        let bash_db = extract_hook_payload(bash, None).expect("extract bash fast path");
        assert!(powershell_commands(&bash_db).is_empty());
        assert!(powershell_args(&bash_db).is_empty());

        let cmdlet =
            r#"{"toolName":"bash","toolArgs":{"command":"Get-ChildItem -Recurse C:\\Repo"}}"#;
        let cmdlet_db = extract_hook_payload(cmdlet, None).expect("extract direct cmdlet");
        assert_eq!(
            powershell_commands(&cmdlet_db),
            vec![("bash".into(), 0, "get-childitem".into(), "static".into())]
        );
    }

    #[test]
    fn powershell_command_ignores_quoted_mentions_comments_and_separates_segments() {
        let payload = r#"{
            "toolName": "powershell",
            "toolArgs": {
                "command": "Write-Host \"Get-ChildItem -Recurse\" # Get-Process -Name pwsh\r\nSet-Location C:\\Root; Set-Location \"C:\\Child Repo\""
            }
        }"#;
        let db = extract_hook_payload(payload, None).expect("extract quoted/commented");
        assert_eq!(
            powershell_commands(&db),
            vec![
                ("powershell".into(), 0, "write-host".into(), "static".into()),
                (
                    "powershell".into(),
                    1,
                    "set-location".into(),
                    "static".into()
                ),
                (
                    "powershell".into(),
                    2,
                    "set-location".into(),
                    "static".into()
                ),
            ]
        );
        assert_eq!(
            powershell_args(&db),
            vec![
                (
                    "powershell".into(),
                    0,
                    0,
                    "value".into(),
                    "Get-ChildItem -Recurse".into()
                ),
                ("powershell".into(), 1, 0, "value".into(), "C:\\Root".into()),
                (
                    "powershell".into(),
                    2,
                    0,
                    "value".into(),
                    "C:\\Child Repo".into()
                ),
            ]
        );

        let block = r#"{"toolName":"pwsh","toolArgs":{"command":"<# Get-Process -Name pwsh #> Remove-Item C:\\Temp"}}"#;
        let block_db = extract_hook_payload(block, None).expect("extract block comment");
        assert_eq!(
            powershell_commands(&block_db),
            vec![("pwsh".into(), 0, "remove-item".into(), "static".into())]
        );
    }

    #[test]
    fn powershell_chain_and_pipeline_continuations_preserve_each_command() {
        for separator in ["&&", "||", "| # pipeline\n"] {
            let payload = serde_json::json!({
                "toolName": "pwsh",
                "toolArgs": {"command": format!("Get-Item . {separator} Write-Output ok")}
            });
            let db = extract_hook_payload(&payload.to_string(), None).unwrap();
            assert_eq!(
                powershell_commands(&db),
                [
                    ("pwsh".into(), 0, "get-item".into(), "static".into()),
                    ("pwsh".into(), 1, "write-output".into(), "static".into()),
                ],
                "{separator}"
            );
        }
    }

    #[test]
    fn powershell_command_dynamic_and_unsupported_are_unknown() {
        for command in [
            "$cmd -Name pwsh",
            "Get-Item $env:Target",
            "Get-Item (Join-Path C:\\Repo child)",
            "Get-Item C:\\Repo |",
        ] {
            let payload = format!(
                r#"{{"toolName":"pwsh","toolArgs":{{"command":{:?}}}}}"#,
                command
            );
            let db = extract_hook_payload(&payload, None).expect("extract dynamic");
            let commands = powershell_commands(&db);
            assert_eq!(
                commands.first().map(|row| row.3.as_str()),
                Some("unknown"),
                "command: {command}"
            );
        }
    }

    fn target_dirs_of(db: &FactDatabase) -> Vec<String> {
        let Some(rows) = db.relation(REL_HOOK_TARGET_DIR) else {
            return Vec::new();
        };
        rows.iter()
            .filter_map(|row| match row.get(1) {
                Some(lawgiver_core::facts::FactValue::Sym(id)) => {
                    Some(db.interner.resolve(*id).to_owned())
                }
                _ => None,
            })
            .collect()
    }

    #[test]
    fn extracts_copilot_hook_command_and_path() {
        let payload = r#"{
            "hookEventName": "PreToolUse",
            "toolName": "powershell",
            "workingDirectory": "C:\\Users\\marcusm\\repos\\sample",
            "toolInput": {
                "command": "git push --force origin main",
                "path": "C:\\repo\\golden_paths.json"
            }
        }"#;
        let db = extract_hook_payload(payload, None).expect("extract hook");
        assert!(db.relation(REL_HOOK_EVENT).is_some());
        assert!(db.relation(REL_HOOK_COMMAND).is_some());
        assert!(db.relation(REL_HOOK_PATH).is_some());
        assert_eq!(target_dirs_of(&db), vec!["C:/Users/marcusm/repos/sample"]);
    }

    #[test]
    fn extracts_copilot_tool_args_string_and_tool_calls_array() {
        let single_str_args = r#"{
            "hookEventName": "PreToolUse",
            "toolName": "powershell",
            "toolArgs": "{\"command\":\"git push --force origin main\"}"
        }"#;
        let db1 = extract_hook_payload(single_str_args, None).expect("extract toolArgs string");
        assert_eq!(db1.relation(REL_HOOK_COMMAND).map(|r| r.len()), Some(1));

        let batch = r#"{
            "hookEventName": "PreToolUse",
            "toolCalls": [
                {"toolName": "edit", "toolArgs": {"path": "golden_paths.json"}},
                {"toolName": "powershell", "toolArgs": "{\"command\":\"git status\"}"}
            ]
        }"#;
        let db2 = extract_hook_payload(batch, None).expect("extract toolCalls");
        assert_eq!(db2.relation(REL_HOOK_PATH).map(|r| r.len()), Some(1));
        assert_eq!(db2.relation(REL_HOOK_COMMAND).map(|r| r.len()), Some(1));
    }

    #[test]
    fn resolves_cd_git_c_and_tool_cwd_without_false_outer_dir() {
        // `cd` into a sibling repo overrides outer workingDirectory for the subsequent command.
        let cd_payload = r#"{
            "hookEventName": "PreToolUse",
            "toolName": "powershell",
            "workingDirectory": "C:\\repos\\sample",
            "toolArgs": {"command": "cd ..\\plain && git status"}
        }"#;
        let db_cd = extract_hook_payload(cd_payload, None).expect("extract cd");
        assert_eq!(target_dirs_of(&db_cd), vec!["C:/repos/plain"]);

        // `git -C` overrides the effective directory for that command segment.
        let git_c_payload = r#"{
            "hookEventName": "PreToolUse",
            "toolName": "powershell",
            "workingDirectory": "C:\\repos\\sample",
            "toolArgs": {"command": "git -C \"C:\\repos\\other repo\" status"}
        }"#;
        let db_c = extract_hook_payload(git_c_payload, None).expect("extract git -C");
        assert_eq!(target_dirs_of(&db_c), vec!["C:/repos/other repo"]);

        // `atrium-run` explicit `cwd` overrides outer workingDirectory.
        let atrium_payload = r#"{
            "hookEventName": "PreToolUse",
            "toolName": "atrium-run",
            "workingDirectory": "C:\\repos\\sample",
            "toolArgs": {"tool": "git", "cwd": "C:\\repos\\plain", "args": ["status"]}
        }"#;
        let db_atrium = extract_hook_payload(atrium_payload, None).expect("extract atrium");
        assert_eq!(target_dirs_of(&db_atrium), vec!["C:/repos/plain"]);
    }

    #[test]
    fn extracts_permission_request_with_absolute_targets_only() {
        let perm = r#"{
            "kind": "shell",
            "fullCommandText": "cd relative-dir && git -C C:\\repos\\sample status",
            "possiblePaths": ["C:\\repos\\sample\\Cargo.toml", "relative\\ignored.txt"]
        }"#;
        let (is_batch, calls) = extract_hook_calls(perm, None).expect("extract perm");
        assert!(!is_batch);
        assert_eq!(calls.len(), 1);
        assert_eq!(calls[0].event_name, "PermissionRequest");
        assert_eq!(
            calls[0].db.relation(REL_HOOK_COMMAND).map(|r| r.len()),
            Some(1)
        );
        let mut dirs = target_dirs_of(&calls[0].db);
        dirs.sort();
        assert_eq!(dirs, vec!["C:/repos/sample", "C:/repos/sample/Cargo.toml"]);
    }

    #[test]
    fn emits_segment_scoped_shell_target_dir_without_cross_segment_bleed() {
        let payload = r#"{
            "hookEventName": "PreToolUse",
            "toolName": "powershell",
            "workingDirectory": "C:\\repos\\soda",
            "toolArgs": {
                "command": "ls; cd C:\\repos\\plain && git status"
            }
        }"#;
        let db = extract_hook_payload(payload, None).expect("extract multi-seg");
        let cmds = db.relation(REL_SHELL_CMD).expect("shell_cmd");
        let dirs = db.relation(REL_SHELL_TARGET_DIR).expect("shell_target_dir");

        // Find the segment index of `git status`.
        let git_seg = cmds
            .iter()
            .find_map(|row| match (row.get(1), row.get(2)) {
                (
                    Some(lawgiver_core::facts::FactValue::Int(seg)),
                    Some(lawgiver_core::facts::FactValue::Sym(bin)),
                ) if db.interner.resolve(*bin) == "git" => Some(*seg),
                _ => None,
            })
            .expect("git segment");

        let git_dirs: Vec<String> = dirs
            .iter()
            .filter_map(|row| match (row.get(1), row.get(2)) {
                (
                    Some(lawgiver_core::facts::FactValue::Int(seg)),
                    Some(lawgiver_core::facts::FactValue::Sym(dir)),
                ) if *seg == git_seg => Some(db.interner.resolve(*dir).to_owned()),
                _ => None,
            })
            .collect();
        assert_eq!(git_dirs, vec!["C:/repos/plain"]);
    }

    #[test]
    fn extracts_structured_exec_nested_args_and_bounded_file_arg() {
        let tmp = tempfile::NamedTempFile::new().expect("temp file");
        fs::write(tmp.path(), "PR body\n<!-- BEGIN pr-telemetry -->").expect("write temp");
        let tmp_str = tmp.path().to_string_lossy().replace('\\', "\\\\");

        let payload = format!(
            r#"{{
                "hookEventName": "PreToolUse",
                "toolName": "atrium-run",
                "workingDirectory": "C:\\repos\\plain",
                "toolArgs": {{
                    "tool": "git",
                    "cwd": "C:\\repos\\plain",
                    "args": ["-C", "C:\\repos\\soda", "commit", "-F", {{"file": "{tmp_str}"}}],
                    "meta": {{"labels": ["infra", "agentic-cli"]}}
                }}
            }}"#
        );
        let db = extract_hook_payload(&payload, None).expect("extract structured exec");

        // Structured exec emits shell_cmd("atrium-run", 0, "git", "commit", 0).
        let has_git_commit = db.relation(REL_SHELL_CMD).is_some_and(|rows| {
            rows.iter().any(|row| {
                matches!(
                    (row.get(2), row.get(3)),
                    (
                        Some(lawgiver_core::facts::FactValue::Sym(b)),
                        Some(lawgiver_core::facts::FactValue::Sym(s))
                    ) if db.interner.resolve(*b) == "git" && db.interner.resolve(*s) == "commit"
                )
            })
        });
        assert!(has_git_commit, "structured exec must emit shell_cmd");

        // `-C C:\repos\soda` overrides `cwd: C:\repos\plain` for both target dir relations.
        assert_eq!(target_dirs_of(&db), vec!["C:/repos/soda"]);

        // Recursive JSON flattening emits `meta.labels[1] = "agentic-cli"`.
        let has_label = db.relation(REL_HOOK_ARG).is_some_and(|rows| {
            rows.iter().any(|row| {
                matches!(
                    (row.get(1), row.get(2)),
                    (
                        Some(lawgiver_core::facts::FactValue::Sym(k)),
                        Some(lawgiver_core::facts::FactValue::Sym(v))
                    ) if db.interner.resolve(*k) == "meta.labels[1]"
                        && db.interner.resolve(*v) == "agentic-cli"
                )
            })
        });
        assert!(
            has_label,
            "nested JSON array must be flattened into hook_arg"
        );

        // File-backed argument content is surfaced in shell_arg and hook_arg.
        let has_file_content = db.relation(REL_SHELL_ARG).is_some_and(|rows| {
            rows.iter().any(|row| {
                matches!(
                    row.get(3),
                    Some(lawgiver_core::facts::FactValue::Sym(v))
                        if db.interner.resolve(*v).contains("BEGIN pr-telemetry")
                )
            })
        });
        assert!(
            has_file_content,
            "file-backed arg content must be extracted"
        );
    }

    #[test]
    fn preserves_branch_uncertainty_and_command_specific_c_flag_positions() {
        // 1. `cd /plain || git status`: `git status` runs only if `cd` fails -> stays in `/soda`.
        let or_payload = r#"{"toolName":"bash","cwd":"/repos/soda","toolArgs":{"command":"cd ../plain || git status"}}"#;
        let db_or = extract_hook_payload(or_payload, None).expect("extract or");
        assert_eq!(target_dirs_of(&db_or), vec!["/repos/soda"]);

        // 2. `cd /plain; git status`: `cd` may succeed or fail -> preserves both `/repos/plain` and `/repos/soda`.
        let seq_payload = r#"{"toolName":"bash","cwd":"/repos/soda","toolArgs":{"command":"cd ../plain; git status"}}"#;
        let db_seq = extract_hook_payload(seq_payload, None).expect("extract seq");
        let mut seq_dirs = target_dirs_of(&db_seq);
        seq_dirs.sort();
        assert_eq!(seq_dirs, vec!["/repos/plain", "/repos/soda"]);

        // 3. `git commit -C HEAD`: `-C` after subcommand is reuse-message, NOT a directory override.
        let commit_payload = r#"{"toolName":"bash","cwd":"/repos/soda","toolArgs":{"command":"git commit -C HEAD"}}"#;
        let db_commit = extract_hook_payload(commit_payload, None).expect("extract git commit -C");
        assert_eq!(target_dirs_of(&db_commit), vec!["/repos/soda"]);

        // 4. `git -C ../plain commit -C HEAD`: global `-C` before subcommand applies; subcommand `-C` is ignored.
        let both_payload = r#"{"toolName":"bash","cwd":"/repos/soda","toolArgs":{"command":"git -C ../plain commit -C HEAD"}}"#;
        let db_both = extract_hook_payload(both_payload, None).expect("extract git -C commit -C");
        assert_eq!(target_dirs_of(&db_both), vec!["/repos/plain"]);

        // 5. Mixed AND-OR chain `cd ../plain && false || git status`: `git status` can run from
        //    `/repos/plain` (if `cd` succeeded and `false` failed) OR `/repos/soda` (if `cd` failed).
        let mixed_payload = r#"{"toolName":"bash","cwd":"/repos/soda","toolArgs":{"command":"cd ../plain && false || git status"}}"#;
        let db_mixed = extract_hook_payload(mixed_payload, None).expect("extract mixed chain");
        let mut mixed_dirs = target_dirs_of(&db_mixed);
        mixed_dirs.sort();
        assert_eq!(mixed_dirs, vec!["/repos/plain", "/repos/soda"]);

        // 6. `||` followed by `&&`: `cd ../a || cd ../b && git status` can reach `git status`
        //    from `/repos/a` (if `cd ../a` succeeded and short-circuited `|| cd ../b`) OR `/repos/b`.
        let or_and_payload = r#"{"toolName":"bash","cwd":"/repos/soda","toolArgs":{"command":"cd ../a || cd ../b && git status"}}"#;
        let db_or_and = extract_hook_payload(or_and_payload, None).expect("extract or-and chain");
        let git_seg = db_or_and
            .relation(REL_SHELL_CMD)
            .expect("shell_cmd")
            .iter()
            .find_map(|row| match (row.get(1), row.get(2)) {
                (
                    Some(lawgiver_core::facts::FactValue::Int(seg)),
                    Some(lawgiver_core::facts::FactValue::Sym(bin)),
                ) if db_or_and.interner.resolve(*bin) == "git" => Some(*seg),
                _ => None,
            })
            .expect("git segment");
        let mut git_seg_dirs: Vec<String> = db_or_and
            .relation(REL_SHELL_TARGET_DIR)
            .expect("shell_target_dir")
            .iter()
            .filter_map(|row| match (row.get(1), row.get(2)) {
                (
                    Some(lawgiver_core::facts::FactValue::Int(seg)),
                    Some(lawgiver_core::facts::FactValue::Sym(dir)),
                ) if *seg == git_seg => Some(db_or_and.interner.resolve(*dir).to_owned()),
                _ => None,
            })
            .collect();
        git_seg_dirs.sort();
        assert_eq!(git_seg_dirs, vec!["/repos/a", "/repos/b"]);

        // 7. Structured exec (`atrium-run`) uses the same command-specific `-C` position rules.
        let struct_commit = r#"{"toolName":"atrium-run","cwd":"/repos/soda","toolArgs":{"tool":"git","args":["commit","-C","HEAD"]}}"#;
        let db_struct =
            extract_hook_payload(struct_commit, None).expect("extract structured commit");
        assert_eq!(target_dirs_of(&db_struct), vec!["/repos/soda"]);

        // 8. Final pipeline stage `cd` runs in a subshell (POSIX/bash default) so a subsequent
        //    command after the pipeline still sees the pre-pipeline working directory.
        let pipe_cd = r#"{"toolName":"bash","cwd":"/repos/soda","toolArgs":{"command":"echo ok | cd ../plain && git status"}}"#;
        let db_pipe = extract_hook_payload(pipe_cd, None).expect("extract pipe cd");
        let pipe_git_seg = db_pipe
            .relation(REL_SHELL_CMD)
            .expect("shell_cmd")
            .iter()
            .find_map(|row| match (row.get(1), row.get(2)) {
                (
                    Some(lawgiver_core::facts::FactValue::Int(seg)),
                    Some(lawgiver_core::facts::FactValue::Sym(bin)),
                ) if db_pipe.interner.resolve(*bin) == "git" => Some(*seg),
                _ => None,
            })
            .expect("git segment");
        let pipe_git_dirs: Vec<String> = db_pipe
            .relation(REL_SHELL_TARGET_DIR)
            .expect("shell_target_dir")
            .iter()
            .filter_map(|row| match (row.get(1), row.get(2)) {
                (
                    Some(lawgiver_core::facts::FactValue::Int(seg)),
                    Some(lawgiver_core::facts::FactValue::Sym(dir)),
                ) if *seg == pipe_git_seg => Some(db_pipe.interner.resolve(*dir).to_owned()),
                _ => None,
            })
            .collect();
        assert_eq!(pipe_git_dirs, vec!["/repos/soda"]);

        // 9. Shell command with tool-level `cwd` analyzes `cd` from that base for both relations.
        let tool_cwd_cmd = r#"{"toolName":"bash","workingDirectory":"/repos/other","toolArgs":{"cwd":"/repos/soda","command":"cd ../plain && git status"}}"#;
        let db_tool_cwd = extract_hook_payload(tool_cwd_cmd, None).expect("extract tool cwd cmd");
        assert_eq!(target_dirs_of(&db_tool_cwd), vec!["/repos/plain"]);
    }
}
