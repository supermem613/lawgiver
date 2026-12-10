use std::io::Write;
use std::path::{Path, PathBuf};
use std::time::Instant;

use lawgiver_core::extractor::{ExtractInput, Extractor};
use lawgiver_core::facts::{RawValue, REL_MD_CODE_SPAN, REL_MD_FENCE};
use lawgiver_core::finding::{LawLayer, Severity};
use lawgiver_datalog::eval::{evaluate_law_with_cache, EvalCache};
use lawgiver_extract::hook::extract_hook_calls_with_base;
use lawgiver_extract::text::TextExtractor;
use lawgiver_laws::loader::{load_workspace_laws, LoadOptions, LoadedWorkspaceLaws};
use serde::Serialize;

use crate::args::{DoctorOpts, GlobalOpts};
use crate::commands::{build_registry, resolve_cache_dir, write_ok};
use crate::perf::PerfCollector;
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
            if pb.is_absolute() { pb } else { cwd.join(pb) }
        }),
        user_dir: None,
        include_user_laws: !opts.no_user_laws,
        filter_laws: Vec::new(),
    };

    let (cache_dir, user_dir, extractors_count, active_laws_count, loaded_ws) =
        match load_workspace_laws(&load_opts) {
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
                format!(
                    "{} conflict(s): {}",
                    conflicts.len(),
                    conflicts.join("; ")
                )
            },
        });
    }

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
        let Ok(facts) = extractor.extract(&input) else {
            continue;
        };

        let mut candidates: Vec<(i64, String)> = Vec::new();
        for fact in facts {
            if fact.relation == REL_MD_CODE_SPAN {
                if let (Some(RawValue::Int(line)), Some(RawValue::Str(span))) =
                    (fact.args.get(1), fact.args.get(2))
                {
                    let line_text = lines
                        .get((*line as usize).saturating_sub(1))
                        .copied()
                        .unwrap_or("");
                    if !is_prohibition_line(line_text) && span.contains(' ') {
                        candidates.push((*line, span.clone()));
                    }
                }
            } else if fact.relation == REL_MD_FENCE {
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
                    ".git" | "target" | "node_modules" | "dist" | "build" | ".lawgiver"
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

