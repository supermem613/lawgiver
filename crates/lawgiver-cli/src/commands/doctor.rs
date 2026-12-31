use std::io::Write;
use std::path::{Path, PathBuf};
use std::time::Instant;

use lawgiver_core::extractor::{ExtractInput, Extractor, FactSink};
use lawgiver_core::facts::{RawValue, REL_TEXT_CODE_SPAN, REL_TEXT_FENCE};
use lawgiver_core::finding::{LawLayer, Severity};
use lawgiver_core::schema::ArtifactVersions;
use lawgiver_datalog::eval::{evaluate_law_with_cache, EvalCache};
use lawgiver_extract::hook::extract_hook_calls_with_base;
use lawgiver_extract::text::TextExtractor;
use lawgiver_laws::loader::{load_workspace_laws_for_scan, LoadOptions, LoadedWorkspaceLaws};
use serde::Serialize;

use crate::args::{DoctorOpts, GlobalOpts};
use crate::commands::approve::{approvals_path, load_approvals_checked};
use crate::commands::baseline::{load_baseline_snapshot, DEFAULT_BASELINE_PATH};
use crate::commands::{build_registry, resolve_cache_dir, write_ok};
use crate::perf::PerfCollector;
use crate::session::{
    load_session_store_checked, session_state_path, shadow_log_path, shadow_scan_log_path,
    validate_shadow_log, validate_shadow_scan_log,
};
use crate::{RunOutcome, VERSION};

#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
struct CheckItem {
    name: String,
    ok: bool,
    detail: String,
}

#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
struct DoctorOutput {
    version: &'static str,
    artifact_versions: ArtifactVersions,
    healthy: bool,
    repo_root: String,
    cache_dir: String,
    user_laws_dir: String,
    checks: Vec<CheckItem>,
}

pub fn run<W: Write>(
    opts: DoctorOpts,
    global: &GlobalOpts,
    cwd: &Path,
    started: Instant,
    stdout: &mut W,
) -> RunOutcome {
    let mut perf = PerfCollector::new(global.perf, started);
    let phase_start = Instant::now();
    let mut checks = Vec::new();
    let mut healthy = true;

    // 1. Verify workspace + user law loading.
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
        filter_laws: Vec::new(),
    };

    let (cache_dir, user_dir, extractors_count, active_laws_count, loaded_ws) =
        match load_workspace_laws_for_scan(&load_opts, opts.allow_repo_extractors) {
            Ok(w) => {
                let ext_count = match build_registry(
                    cwd,
                    &w.user_dir,
                    &w.config,
                    &w.untrusted_repo_extractors,
                    opts.allow_repo_extractors,
                ) {
                    Ok((reg, skipped)) => {
                        let list = reg.list();
                        let detail = if skipped.is_empty() {
                            format!("{} registered extractors", list.len())
                        } else {
                            format!(
                                "{} registered extractors ({} untrusted repo extractor(s) skipped; pass -X to trust: {})",
                                list.len(),
                                skipped.len(),
                                skipped.join(", ")
                            )
                        };
                        checks.push(CheckItem {
                            name: "extractors".into(),
                            ok: true,
                            detail,
                        });
                        list.len()
                    }
                    Err(err) => {
                        healthy = false;
                        checks.push(CheckItem {
                            name: "extractors".into(),
                            ok: false,
                            detail: err,
                        });
                        0
                    }
                };
                let cdir = resolve_cache_dir(
                    opts.cache_dir.as_deref(),
                    w.config.cache_dir.as_deref(),
                    cwd,
                );
                let user_count = w
                    .law_set
                    .laws
                    .iter()
                    .filter(|l| l.layer == LawLayer::User)
                    .count();
                let repo_count = w
                    .law_set
                    .laws
                    .iter()
                    .filter(|l| l.layer == LawLayer::Repo)
                    .count();
                let active_count = w.law_set.laws.len();
                checks.push(CheckItem {
                    name: "workspace_laws".into(),
                    ok: true,
                    detail: format!(
                        "{active_count} active laws ({user_count} user, {repo_count} repo)"
                    ),
                });
                checks.push(check_laws_read_facts(&w));
                let udir = w.user_dir.clone();
                (cdir, udir, ext_count, active_count, Some(w))
            }
            Err(err) => {
                healthy = false;
                checks.push(CheckItem {
                    name: "workspace_laws".into(),
                    ok: false,
                    detail: err.to_string(),
                });
                let cdir = resolve_cache_dir(opts.cache_dir.as_deref(), None, cwd);
                let udir = lawgiver_laws::config::default_user_dir();
                (cdir, udir, 0, 0, None)
            }
        };

    // 2. Verify cache directory writability.
    let cache_ok = std::fs::create_dir_all(&cache_dir).is_ok();
    if !cache_ok {
        healthy = false;
    }
    checks.push(CheckItem {
        name: "cache_dir".into(),
        ok: cache_ok,
        detail: if cache_ok {
            format!("writable at {}", cache_dir.display())
        } else {
            format!("cannot create {}", cache_dir.display())
        },
    });

    // 3. Cross-check guidance Markdown commands against active hook error laws (Ratchet W110 parity).
    if let Some(ws) = loaded_ws.as_ref() {
        let conflicts = check_guidance_hook_conflicts(cwd, ws);
        let ok = conflicts.is_empty();
        if !ok {
            healthy = false;
        }
        checks.push(CheckItem {
            name: "guidance_hook_conflicts".into(),
            ok,
            detail: if ok {
                "0 conflicts between guidance files and active hook laws".into()
            } else {
                format!("{} conflict(s): {}", conflicts.len(), conflicts.join("; "))
            },
        });
    }

    // 4. Validate persisted `.lawgiver/` state artifact schema versions when present.
    let (checked_count, artifact_errors) = check_persisted_artifacts(cwd);
    if !artifact_errors.is_empty() {
        healthy = false;
    }
    checks.push(CheckItem {
        name: "artifact_schemas".into(),
        ok: artifact_errors.is_empty(),
        detail: if artifact_errors.is_empty() {
            format!("{checked_count} persisted artifact(s) valid")
        } else {
            format!(
                "{} incompatible artifact(s): {}",
                artifact_errors.len(),
                artifact_errors.join("; ")
            )
        },
    });

    perf.counts.active_laws = active_laws_count;
    perf.record_phase(
        "doctor",
        phase_start.elapsed(),
        Some(format!("{extractors_count} extractors")),
    );

    let exit_code = if healthy { 0 } else { 2 };
    write_ok(
        "doctor",
        DoctorOutput {
            version: VERSION,
            artifact_versions: ArtifactVersions::current(),
            healthy,
            repo_root: cwd.to_string_lossy().to_string(),
            cache_dir: cache_dir.to_string_lossy().to_string(),
            user_laws_dir: user_dir.join("laws").to_string_lossy().to_string(),
            checks,
        },
        started,
        perf.finish(),
        exit_code,
        stdout,
    )
}

/// Names laws whose result cannot depend on the workspace. This only warns: such a law still works.
fn check_laws_read_facts(ws: &LoadedWorkspaceLaws) -> CheckItem {
    let without_facts: Vec<&str> = ws
        .law_set
        .laws
        .iter()
        .filter(|law| law.program.edb_relations().is_empty())
        .map(|law| law.program.id.as_str())
        .collect();
    CheckItem {
        name: "laws_read_facts".into(),
        ok: true,
        detail: if without_facts.is_empty() {
            "every active law reads facts".into()
        } else {
            format!(
                "warning: {} law(s) read no facts, so their result never changes: {}",
                without_facts.len(),
                without_facts.join(", ")
            )
        },
    }
}

fn check_persisted_artifacts(cwd: &Path) -> (usize, Vec<String>) {
    let mut checked = 0usize;
    let mut errors = Vec::new();

    let baseline = cwd.join(DEFAULT_BASELINE_PATH);
    if baseline.is_file() {
        checked += 1;
        if let Err(err) = load_baseline_snapshot(&baseline) {
            errors.push(err);
        }
    }

    let approvals = approvals_path(cwd);
    if approvals.is_file() {
        checked += 1;
        if let Err(err) = load_approvals_checked(cwd) {
            errors.push(err);
        }
    }

    let session_state = session_state_path(cwd);
    if session_state.is_file() {
        checked += 1;
        if let Err(err) = load_session_store_checked(cwd) {
            errors.push(err);
        }
    }

    let shadow_log = shadow_log_path(cwd);
    if shadow_log.is_file() {
        checked += 1;
        if let Err(err) = validate_shadow_log(cwd) {
            errors.push(err);
        }
    }
    let shadow_scan_log = shadow_scan_log_path(cwd);
    if shadow_scan_log.is_file() {
        checked += 1;
        if let Err(err) = validate_shadow_scan_log(cwd) {
            errors.push(err);
        }
    }

    (checked, errors)
}

fn check_guidance_hook_conflicts(cwd: &Path, ws: &LoadedWorkspaceLaws) -> Vec<String> {
    let hook_laws: Vec<_> = ws
        .law_set
        .laws
        .iter()
        .filter(|law| {
            law.enabled
                && law.program.severity == Severity::Error
                && law.program.lang.as_deref() == Some("hook")
        })
        .collect();
    if hook_laws.is_empty() {
        return Vec::new();
    }

    let guidance_files = collect_guidance_files(cwd);
    if guidance_files.is_empty() {
        return Vec::new();
    }

    let extractor = TextExtractor::new();
    let mut conflicts = Vec::new();
    let mut eval_cache = EvalCache::default();

    for (rel, abs) in guidance_files {
        let Ok(content) = std::fs::read_to_string(&abs) else {
            continue;
        };
        let lines: Vec<&str> = content.lines().collect();
        let input = ExtractInput {
            rel_path: &rel,
            abs_path: &abs,
            source: &content,
            content_hash: "",
        };
        let mut facts = FactSink::new(&|rel| rel == REL_TEXT_CODE_SPAN || rel == REL_TEXT_FENCE);
        if extractor.extract(&input, &mut facts).is_err() {
            continue;
        }

        let mut candidates: Vec<(i64, String)> = Vec::new();
        for fact in facts.into_facts() {
            if fact.relation == REL_TEXT_CODE_SPAN {
                if let (Some(RawValue::Int(line)), Some(RawValue::Str(span))) =
                    (fact.args.get(1), fact.args.get(2))
                {
                    let line_text = lines
                        .get((*line as usize).saturating_sub(1))
                        .copied()
                        .unwrap_or("");
                    if !is_prohibition_line(line_text)
                        && span.contains(' ')
                        && !is_replaced_command(&lines, *line as usize, span)
                    {
                        candidates.push((*line, span.clone()));
                    }
                }
            } else if fact.relation == REL_TEXT_FENCE {
                if let (
                    Some(RawValue::Int(start_line)),
                    Some(RawValue::Str(lang)),
                    Some(RawValue::Str(body)),
                ) = (fact.args.get(1), fact.args.get(3), fact.args.get(4))
                {
                    if is_shell_fence_lang(lang) {
                        for (offset, raw_line) in body.lines().enumerate() {
                            let cmd = raw_line.trim();
                            if cmd.is_empty() || cmd.starts_with('#') {
                                continue;
                            }
                            candidates.push((*start_line + 1 + offset as i64, cmd.to_string()));
                        }
                    }
                }
            }
        }

        for (line, cmd) in candidates {
            let payload = serde_json::json!({
                "tool_name": "bash",
                "tool_input": { "command": cmd }
            });
            let Ok((_, calls)) =
                extract_hook_calls_with_base(&payload.to_string(), Some("PreToolUse"), Some(cwd))
            else {
                continue;
            };
            for call in &calls {
                for law in &hook_laws {
                    if let Ok(findings) =
                        evaluate_law_with_cache(&law.program, &call.db, &mut eval_cache)
                    {
                        if !findings.is_empty() {
                            let entry = format!(
                                "{rel}:{line} recommends `{cmd}` which violates hook law {}",
                                law.program.id
                            );
                            if !conflicts.contains(&entry) {
                                conflicts.push(entry);
                            }
                        }
                    }
                }
            }
        }
    }

    conflicts
}

fn collect_guidance_files(root: &Path) -> Vec<(String, PathBuf)> {
    let mut out = Vec::new();
    let mut stack = vec![root.to_path_buf()];
    while let Some(dir) = stack.pop() {
        let Ok(entries) = std::fs::read_dir(&dir) else {
            continue;
        };
        for entry in entries.flatten() {
            let path = entry.path();
            let name = entry.file_name().to_string_lossy().to_string();
            if path.is_dir() {
                if matches!(
                    name.as_str(),
                    ".git"
                        | ".sd"
                        | ".lawgiver"
                        | "target"
                        | "node_modules"
                        | "dist"
                        | "build"
                        | ".next"
                        | "out"
                        | "coverage"
                        | ".turbo"
                        | ".venv"
                        | "__pycache__"
                ) {
                    continue;
                }
                stack.push(path);
            } else if path.is_file() {
                let rel = path
                    .strip_prefix(root)
                    .unwrap_or(&path)
                    .to_string_lossy()
                    .replace('\\', "/");
                if is_guidance_path(&rel) {
                    out.push((rel, path));
                }
            }
        }
    }
    out.sort_by(|a, b| a.0.cmp(&b.0));
    out
}

fn is_guidance_path(rel: &str) -> bool {
    let file_name = rel.rsplit('/').next().unwrap_or(rel);
    matches!(file_name, "CLAUDE.md" | "AGENTS.md" | "SKILL.md")
        || rel == ".github/copilot-instructions.md"
}

fn is_shell_fence_lang(lang: &str) -> bool {
    matches!(
        lang.to_ascii_lowercase().as_str(),
        "" | "sh" | "bash" | "zsh" | "shell" | "pwsh" | "powershell" | "cmd" | "console"
    )
}

fn is_prohibition_line(line: &str) -> bool {
    let lower = line.to_ascii_lowercase();
    lower.contains("never")
        || lower.contains("do not")
        || lower.contains("don't")
        || lower.contains("avoid")
        || lower.contains("forbid")
        || lower.contains("prohibit")
        || lower.contains("blocked")
}

/// True when `span` is in a table that has an "instead" column, and is not in that column.
/// Such a table names the command to replace, so only the "instead" column is a recommendation.
fn is_replaced_command(lines: &[&str], line: usize, span: &str) -> bool {
    let Some(row) = line.checked_sub(1).filter(|row| *row < lines.len()) else {
        return false;
    };
    let Some(delimiter) = (1..row)
        .rev()
        .take_while(|index| lines[*index].contains('|'))
        .find(|index| is_table_delimiter(lines[*index]))
    else {
        return false;
    };
    let Some(column) = table_cells(lines[delimiter - 1])
        .iter()
        .position(|cell| cell.to_ascii_lowercase().contains("instead"))
    else {
        return false;
    };
    !table_cells(lines[row])
        .get(column)
        .is_some_and(|cell| cell.contains(span))
}

fn is_table_delimiter(line: &str) -> bool {
    line.contains('|')
        && table_cells(line).iter().all(|cell| {
            let dashes = cell.trim_matches(':');
            !dashes.is_empty() && dashes.chars().all(|c| c == '-')
        })
}

/// Splits a table row on its unescaped pipes. Escapes stay in the cell text, as in code span facts.
fn table_cells(line: &str) -> Vec<&str> {
    let row = line.trim();
    let row = row.strip_prefix('|').unwrap_or(row);
    let mut cells = Vec::new();
    let mut start = 0;
    let mut escaped = false;
    for (index, c) in row.char_indices() {
        if c == '|' && !escaped {
            cells.push(row[start..index].trim());
            start = index + 1;
        }
        escaped = c == '\\' && !escaped;
    }
    if start < row.len() {
        cells.push(row[start..].trim());
    }
    cells
}
