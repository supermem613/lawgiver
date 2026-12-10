use std::collections::BTreeSet;
use std::path::Path;

use lawgiver_core::facts::{
    FactDatabase, RawFact, RawValue, RelationDomain, REL_HOOK_ARG, REL_HOOK_COMMAND,
    REL_HOOK_EVENT, REL_HOOK_PATH, REL_HOOK_TARGET_DIR, REL_SESSION_EDITED, REL_SESSION_TEST_RUN,
    REL_SHELL_ARG, REL_SHELL_CMD, REL_SHELL_IO, REL_SHELL_OPAQUE,
};
use lawgiver_core::CoreError;
use serde_json::Value;

use crate::shell::extract_shell_facts;
use crate::ExtractorInfo;

pub const HOOK_EXTRACTOR_ID: &str = "hook-copilot";

pub fn hook_extractor_info() -> ExtractorInfo {
    ExtractorInfo {
        id: HOOK_EXTRACTOR_ID.into(),
        domain: RelationDomain::Hook,
        language: "hook".into(),
        version: "5".into(),
        extensions: Vec::new(),
        emits: vec![
            REL_HOOK_EVENT.into(),
            REL_HOOK_COMMAND.into(),
            REL_HOOK_PATH.into(),
            REL_HOOK_ARG.into(),
            REL_HOOK_TARGET_DIR.into(),
            REL_SHELL_CMD.into(),
            REL_SHELL_ARG.into(),
            REL_SHELL_IO.into(),
            REL_SHELL_OPAQUE.into(),
            REL_SESSION_EDITED.into(),
            REL_SESSION_TEST_RUN.into(),
        ],
        external: false,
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
    Ok((
        false,
        vec![ExtractedHookCall {
            id,
            event_name,
            db,
        }],
    ))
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
        &["session_id", "sessionId", "conversation_id", "conversationId"],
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
    let input_obj: &Value = decoded_owned
        .as_ref()
        .or(raw_input)
        .unwrap_or(node);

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

    if let Some(ref c) = cmd {
        db.insert_raw(&RawFact::new(
            REL_HOOK_COMMAND,
            vec![RawValue::str(&tool_name), RawValue::str(c)],
        ));
        extract_shell_facts(&tool_name, c, db);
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

    if let Some(map) = input_obj.as_object() {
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
        possible_paths: &possible_paths,
    });
    for dir in target_dirs {
        db.insert_raw(&RawFact::new(
            REL_HOOK_TARGET_DIR,
            vec![RawValue::str(&tool_name), RawValue::str(dir)],
        ));
    }
}

struct TargetDirInput<'a> {
    event_name: &'a str,
    node: &'a Value,
    input_obj: &'a Value,
    has_nested_input: bool,
    root_working_dir: Option<&'a str>,
    base_dir_override: Option<&'a Path>,
    cmd: Option<&'a str>,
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

    // An explicit tool-level `cwd` / `workingDirectory` (for example `atrium-run` with `cwd`)
    // overrides the outer session working directory for this call.
    if ctx.has_nested_input {
        if let Some(tool_cwd) = first_str(
            ctx.input_obj,
            &["cwd", "workingDirectory", "working_directory"],
        ) {
            if let Some(resolved) = resolve_candidate_dir(base_dir.as_deref(), &tool_cwd) {
                dirs.insert(resolved);
                return dirs;
            }
        }
    }

    if let Some(command) = ctx.cmd {
        collect_shell_target_dirs(command, base_dir.as_deref(), &mut dirs);
    } else if let Some(ref base) = base_dir {
        dirs.insert(base.clone());
    }

    for p in ctx.possible_paths {
        if let Some(resolved) = resolve_candidate_dir(base_dir.as_deref(), p) {
            dirs.insert(resolved);
        }
    }

    dirs
}

/// Scans shell command segments in order, tracking `cd`/`chdir`/`sl`/`pushd`/`Set-Location`
/// directory changes and `-C <dir>` flags so each executed command segment emits its real
/// effective target directory rather than over-reporting an overridden outer directory.
fn collect_shell_target_dirs(command: &str, base_dir: Option<&str>, out: &mut BTreeSet<String>) {
    let mut current_dir: Option<String> = base_dir.map(normalize_lexical_path);
    let mut saw_non_chdir = false;

    for segment in split_shell_segments(command) {
        let words = split_shell_words(&segment);
        if words.is_empty() {
            continue;
        }
        let head = words[0].to_ascii_lowercase();
        if matches!(
            head.as_str(),
            "cd" | "chdir" | "sl" | "pushd" | "set-location"
        ) {
            if let Some(target) = extract_chdir_target(&words[1..]) {
                if let Some(next_dir) = resolve_candidate_dir(current_dir.as_deref(), target) {
                    current_dir = Some(next_dir);
                }
            }
            continue;
        }

        saw_non_chdir = true;
        let mut segment_has_c_flag = false;
        let mut idx = 1usize;
        while idx < words.len() {
            if words[idx] == "-C" {
                if let Some(dir_arg) = words.get(idx + 1) {
                    segment_has_c_flag = true;
                    if let Some(resolved) = resolve_candidate_dir(current_dir.as_deref(), dir_arg) {
                        out.insert(resolved);
                    }
                    idx += 2;
                    continue;
                }
            }
            idx += 1;
        }

        if !segment_has_c_flag {
            if let Some(ref cur) = current_dir {
                out.insert(cur.clone());
            }
        }
    }

    if !saw_non_chdir {
        if let Some(cur) = current_dir {
            out.insert(cur);
        }
    }
}

fn extract_chdir_target(args: &[String]) -> Option<&str> {
    let mut idx = 0usize;
    while idx < args.len() {
        let tok = args[idx].as_str();
        let lower = tok.to_ascii_lowercase();
        if lower == "-path" || lower == "-literalpath" {
            return args.get(idx + 1).map(String::as_str);
        }
        if lower == "/d" || tok == "--" || lower == "-l" || lower == "-p" {
            idx += 1;
            continue;
        }
        if tok.starts_with('-') {
            idx += 1;
            continue;
        }
        return Some(tok);
    }
    None
}

fn split_shell_segments(command: &str) -> Vec<String> {
    let mut segments = Vec::new();
    let mut current = String::new();
    let mut in_single = false;
    let mut in_double = false;
    let chars: Vec<char> = command.chars().collect();
    let mut i = 0usize;

    while i < chars.len() {
        let ch = chars[i];
        if !in_single && !in_double {
            if ch == '\'' {
                in_single = true;
                current.push(ch);
                i += 1;
                continue;
            }
            if ch == '"' {
                in_double = true;
                current.push(ch);
                i += 1;
                continue;
            }
            if matches!(ch, ';' | '\n' | '\r' | '|' | '&' | '(' | ')' | '{' | '}' | '`') {
                if !current.trim().is_empty() {
                    segments.push(std::mem::take(&mut current));
                } else {
                    current.clear();
                }
                i += 1;
                continue;
            }
        } else if in_single && ch == '\'' {
            in_single = false;
            current.push(ch);
            i += 1;
            continue;
        } else if in_double && ch == '"' {
            in_double = false;
            current.push(ch);
            i += 1;
            continue;
        }

        current.push(ch);
        i += 1;
    }

    if !current.trim().is_empty() {
        segments.push(current);
    }
    segments
}

fn split_shell_words(segment: &str) -> Vec<String> {
    let mut words = Vec::new();
    let mut current = String::new();
    let mut in_single = false;
    let mut in_double = false;
    let mut has_token = false;

    for ch in segment.chars() {
        if !in_single && !in_double {
            if ch.is_whitespace() {
                if has_token {
                    words.push(std::mem::take(&mut current));
                    has_token = false;
                }
                continue;
            }
            if ch == '\'' {
                in_single = true;
                has_token = true;
                continue;
            }
            if ch == '"' {
                in_double = true;
                has_token = true;
                continue;
            }
            current.push(ch);
            has_token = true;
        } else if in_single {
            if ch == '\'' {
                in_single = false;
            } else {
                current.push(ch);
            }
        } else if ch == '"' {
            in_double = false;
        } else {
            current.push(ch);
        }
    }

    if has_token {
        words.push(current);
    }
    words
}

fn is_abs_path(raw: &str) -> bool {
    let s = raw.trim();
    if s.starts_with('/') || s.starts_with('\\') {
        return true;
    }
    let bytes = s.as_bytes();
    bytes.len() >= 3
        && bytes[0].is_ascii_alphabetic()
        && bytes[1] == b':'
        && (bytes[2] == b'/' || bytes[2] == b'\\')
}

fn resolve_candidate_dir(base_dir: Option<&str>, candidate: &str) -> Option<String> {
    let trimmed = candidate.trim();
    if trimmed.is_empty() {
        return None;
    }
    if is_abs_path(trimmed) {
        return Some(normalize_lexical_path(trimmed));
    }
    let base = base_dir?;
    Some(normalize_lexical_path(&join_lexical(base, trimmed)))
}

fn join_lexical(base: &str, rel: &str) -> String {
    let b = base.replace('\\', "/");
    let r = rel.replace('\\', "/");
    if b.ends_with('/') {
        format!("{b}{r}")
    } else {
        format!("{b}/{r}")
    }
}

fn normalize_lexical_path(raw: &str) -> String {
    let replaced = raw.trim().replace('\\', "/");
    let (prefix, rest) = if let Some(stripped) = replaced.strip_prefix("//") {
        // UNC prefix: //server/share/...
        let mut parts = stripped.splitn(3, '/');
        let server = parts.next().unwrap_or("");
        let share = parts.next().unwrap_or("");
        let tail = parts.next().unwrap_or("");
        (format!("//{server}/{share}"), tail)
    } else if replaced.len() >= 2
        && replaced.as_bytes()[0].is_ascii_alphabetic()
        && replaced.as_bytes()[1] == b':'
    {
        let drive = &replaced[..2];
        let after = replaced[2..].trim_start_matches('/');
        (format!("{drive}/"), after)
    } else if let Some(after) = replaced.strip_prefix('/') {
        ("/".to_owned(), after)
    } else {
        (String::new(), replaced.as_str())
    };

    let is_rooted = !prefix.is_empty();
    let mut stack: Vec<&str> = Vec::new();
    for seg in rest.split('/') {
        if seg.is_empty() || seg == "." {
            continue;
        }
        if seg == ".." {
            if let Some(&last) = stack.last() {
                if last != ".." {
                    stack.pop();
                    continue;
                }
            }
            if !is_rooted {
                stack.push("..");
            }
        } else {
            stack.push(seg);
        }
    }

    if prefix.is_empty() {
        if stack.is_empty() {
            ".".into()
        } else {
            stack.join("/")
        }
    } else if prefix == "/" {
        format!("/{}", stack.join("/"))
    } else if prefix.ends_with('/') {
        format!("{prefix}{}", stack.join("/"))
    } else if stack.is_empty() {
        prefix
    } else {
        format!("{prefix}/{}", stack.join("/"))
    }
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
            "workingDirectory": "C:\\Users\\marcusm\\repos\\soda",
            "toolInput": {
                "command": "git push --force origin main",
                "path": "C:\\repo\\golden_paths.json"
            }
        }"#;
        let db = extract_hook_payload(payload, None).expect("extract hook");
        assert!(db.relation(REL_HOOK_EVENT).is_some());
        assert!(db.relation(REL_HOOK_COMMAND).is_some());
        assert!(db.relation(REL_HOOK_PATH).is_some());
        assert_eq!(target_dirs_of(&db), vec!["C:/Users/marcusm/repos/soda"]);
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
            "workingDirectory": "C:\\repos\\soda",
            "toolArgs": {"command": "cd ..\\plain && git status"}
        }"#;
        let db_cd = extract_hook_payload(cd_payload, None).expect("extract cd");
        assert_eq!(target_dirs_of(&db_cd), vec!["C:/repos/plain"]);

        // `git -C` overrides the effective directory for that command segment.
        let git_c_payload = r#"{
            "hookEventName": "PreToolUse",
            "toolName": "powershell",
            "workingDirectory": "C:\\repos\\soda",
            "toolArgs": {"command": "git -C \"C:\\repos\\other repo\" status"}
        }"#;
        let db_c = extract_hook_payload(git_c_payload, None).expect("extract git -C");
        assert_eq!(target_dirs_of(&db_c), vec!["C:/repos/other repo"]);

        // `atrium-run` explicit `cwd` overrides outer workingDirectory.
        let atrium_payload = r#"{
            "hookEventName": "PreToolUse",
            "toolName": "atrium-run",
            "workingDirectory": "C:\\repos\\soda",
            "toolArgs": {"tool": "git", "cwd": "C:\\repos\\plain", "args": ["status"]}
        }"#;
        let db_atrium = extract_hook_payload(atrium_payload, None).expect("extract atrium");
        assert_eq!(target_dirs_of(&db_atrium), vec!["C:/repos/plain"]);
    }

    #[test]
    fn extracts_permission_request_with_absolute_targets_only() {
        let perm = r#"{
            "kind": "shell",
            "fullCommandText": "cd relative-dir && git -C C:\\repos\\soda status",
            "possiblePaths": ["C:\\repos\\soda\\Cargo.toml", "relative\\ignored.txt"]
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
        assert_eq!(
            dirs,
            vec!["C:/repos/soda", "C:/repos/soda/Cargo.toml"]
        );
    }
}
